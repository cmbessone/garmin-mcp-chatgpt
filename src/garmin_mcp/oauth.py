"""Single-user OAuth 2.1 gateway for ChatGPT's MCP connector."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlsplit

SCOPE = "garmin:read"
CLIENT_ID = "https://chatgpt.com/oauth/client.json"
PUBLIC_CLIENT_ID = "https://chatgpt.com/oauth/public-client.json"
CLIENT_IDS = {CLIENT_ID, PUBLIC_CLIENT_ID}
REDIRECT_URI = "https://chatgpt.com/connector_platform_oauth_redirect"
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
CHATGPT_JWKS_URI = "https://chatgpt.com/oauth/jwks.json"


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class OAuthGateway:
    """ASGI wrapper that serves OAuth endpoints and protects the MCP app."""

    def __init__(self, app, issuer: str, login_secret: str, *, client_assertion_verifier=None):
        parsed = urlsplit(issuer)
        if parsed.scheme != "https" or not parsed.netloc or parsed.path not in ("", "/"):
            raise ValueError("issuer must be an HTTPS origin without a path")
        if not login_secret:
            raise ValueError("OAuth login secret is required")
        self.app = app
        self.issuer = issuer.rstrip("/")
        self.resource = self.issuer + "/mcp"
        self._login_key = login_secret.encode()
        self._client_assertion_verifier = client_assertion_verifier
        self._jwks_client = None
        self._used_assertions: dict[str, float] = {}
        self.signing_key = hmac.new(self._login_key, b"garmin-mcp-oauth-v1", hashlib.sha256).digest()
        self.pending: dict[str, dict] = {}
        self.codes: dict[str, dict] = {}
        self.failures: list[float] = []

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path, method = scope.get("path", ""), scope.get("method", "GET").upper()
        if method == "GET" and path == "/.well-known/oauth-protected-resource/mcp":
            await self._json(send, 200, {"resource": self.resource, "authorization_servers": [self.issuer],
                                        "scopes_supported": [SCOPE], "bearer_methods_supported": ["header"]})
        elif method == "GET" and path == "/.well-known/oauth-authorization-server":
            await self._json(send, 200, {
                "issuer": self.issuer, "authorization_endpoint": self.issuer + "/authorize",
                "token_endpoint": self.issuer + "/token", "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code"], "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
                "scopes_supported": [SCOPE],
                "client_id_metadata_document_supported": True,
                "authorization_response_iss_parameter_supported": True,
            })
        elif path == "/authorize" and method == "GET":
            await self._authorize(scope, send)
        elif path == "/authorize" and method == "POST":
            body = await self._body(receive, send)
            if body is not None:
                await self._login(body, send)
        elif path == "/token" and method == "POST":
            body = await self._body(receive, send)
            if body is not None:
                await self._token(body, send)
        elif path == "/mcp":
            headers = dict(scope.get("headers", []))
            auth = headers.get(b"authorization", b"").decode("latin1")
            claims = self._verify(auth[7:]) if auth.startswith("Bearer ") else None
            if not claims or SCOPE not in claims.get("scope", "").split():
                metadata = self.issuer + "/.well-known/oauth-protected-resource/mcp"
                body = b"Unauthorized"
                await send({"type": "http.response.start", "status": 401, "headers": [
                    (b"content-type", b"text/plain"), (b"content-length", str(len(body)).encode()),
                    (b"cache-control", b"no-store"),
                    (b"www-authenticate", f'Bearer resource_metadata="{metadata}", scope="{SCOPE}"'.encode()),
                ]})
                await send({"type": "http.response.body", "body": body})
            else:
                await self.app(scope, receive, send)
        else:
            await self._json(send, 404, {"error": "not_found"})

    async def _authorize(self, scope, send):
        try:
            p = self._parse(scope.get("query_string", b"").decode("ascii"))
            values = {key: self._one(p, key) for key in (
                "response_type", "client_id", "redirect_uri", "state", "code_challenge",
                "code_challenge_method", "scope", "resource")}
            if values["response_type"] != "code" or values["client_id"] not in CLIENT_IDS:
                raise ValueError("unauthorized_client")
            if values["redirect_uri"] != REDIRECT_URI or values["code_challenge_method"] != "S256":
                raise ValueError("invalid_request")
            if not (43 <= len(values["code_challenge"]) <= 128 and 1 <= len(values["state"]) <= 2048):
                raise ValueError("invalid_request")
            if not re.fullmatch(r"[A-Za-z0-9_-]{43}", values["code_challenge"]):
                raise ValueError("invalid_request")
            if values["scope"] != SCOPE or values["resource"] != self.resource:
                raise ValueError("invalid_scope")
        except (ValueError, UnicodeError) as exc:
            await self._json(send, 400, {"error": str(exc) or "invalid_request"})
            return
        self._clean()
        if len(self.pending) >= 1000:
            await self._json(send, 429, {"error": "temporarily_unavailable"})
            return
        txn = secrets.token_urlsafe(32)
        self.pending[txn] = {**values, "expires": time.time() + 600}
        body = ("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' "
                "content='width=device-width,initial-scale=1'><title>Authorize Garmin MCP</title>"
                "<main><h1>Connect Garmin data to ChatGPT</h1><p>Enter the private login secret "
                "configured for your Garmin MCP service.</p><form method='post' action='/authorize'>"
                f"<input type='hidden' name='transaction' value='{html.escape(txn, quote=True)}'>"
                "<label>Login secret <input type='password' name='password' required "
                "autocomplete='current-password'></label><button type='submit'>Authorize read-only "
                "Garmin access</button></form></main></html>")
        await self._response(send, 200, body.encode(), b"text/html; charset=utf-8")

    async def _login(self, body: bytes, send):
        try:
            p = self._parse(body.decode("ascii"))
            txn, password = self._one(p, "transaction"), self._one(p, "password")
        except (ValueError, UnicodeError):
            await self._json(send, 400, {"error": "invalid_request"})
            return
        now = time.time()
        self.failures = [stamp for stamp in self.failures if stamp > now - 60]
        if len(self.failures) >= 10:
            await self._json(send, 429, {"error": "temporarily_unavailable"})
            return
        if not hmac.compare_digest(password.encode(), self._login_key):
            self.failures.append(now)
            await self._response(send, 401, b"Login was not accepted.", b"text/plain; charset=utf-8")
            return
        self.failures.clear()
        request = self.pending.pop(txn, None)
        if not request or request["expires"] < now:
            await self._json(send, 400, {"error": "invalid_request"})
            return
        code = secrets.token_urlsafe(32)
        self.codes[code] = {**request, "expires": now + 120}
        query = urlencode({"code": code, "state": request["state"], "iss": self.issuer})
        await self._redirect(send, request["redirect_uri"] + "?" + query)

    async def _token(self, body: bytes, send):
        try:
            p = self._parse(body.decode("ascii"))
            grant = self._one(p, "grant_type")
            if grant != "authorization_code":
                raise ValueError("unsupported_grant_type")
            client = self._one(p, "client_id")
            resource = self._one(p, "resource")
            code = self._one(p, "code")
            redirect = self._one(p, "redirect_uri")
            verifier = self._one(p, "code_verifier")
            assertion = p.get("client_assertion", [""])
            assertion_type = p.get("client_assertion_type", [""])
            if len(assertion) != 1 or len(assertion_type) != 1:
                raise ValueError("invalid_client")
            if client not in CLIENT_IDS or resource != self.resource:
                raise ValueError("invalid_client")
        except (ValueError, UnicodeError) as exc:
            await self._json(send, 400, {"error": str(exc) or "invalid_request"})
            return
        record = self.codes.pop(code, None)
        if not record or record["expires"] < time.time() or redirect != REDIRECT_URI:
            await self._json(send, 400, {"error": "invalid_grant"})
            return
        if record["client_id"] != client or record["resource"] != resource or record["redirect_uri"] != redirect:
            await self._json(send, 400, {"error": "invalid_grant"})
            return
        if client == CLIENT_ID:
            if assertion_type[0] != CLIENT_ASSERTION_TYPE or not assertion[0]:
                await self._json(send, 400, {"error": "invalid_client"})
                return
            try:
                claims = self._verify_client_assertion(assertion[0], client)
            except Exception:
                claims = None
            if not claims:
                await self._json(send, 400, {"error": "invalid_client"})
                return
            assertion_id = claims.get("jti")
            if (not isinstance(assertion_id, str) or not assertion_id or len(assertion_id) > 512
                    or assertion_id in self._used_assertions):
                await self._json(send, 400, {"error": "invalid_client"})
                return
            self._used_assertions[assertion_id] = float(claims["exp"])
            self._used_assertions = {key: expiry for key, expiry in self._used_assertions.items()
                                     if expiry > time.time()}
        elif assertion[0] or assertion_type[0]:
            await self._json(send, 400, {"error": "invalid_client"})
            return
        if not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier):
            await self._json(send, 400, {"error": "invalid_grant"})
            return
        challenge = _b64(hashlib.sha256(verifier.encode("ascii")).digest())
        if not hmac.compare_digest(challenge, record["code_challenge"]):
            await self._json(send, 400, {"error": "invalid_grant"})
            return
        now = int(time.time())
        token = self._sign({"iss": self.issuer, "aud": self.resource, "sub": "garmin-owner",
                            "scope": SCOPE, "iat": now, "exp": now + 3600, "jti": secrets.token_urlsafe(16)})
        await self._json(send, 200, {"access_token": token, "token_type": "Bearer", "expires_in": 3600,
                                     "scope": SCOPE})

    def _verify_client_assertion(self, assertion: str, client_id: str) -> dict | None:
        if self._client_assertion_verifier is not None:
            return self._client_assertion_verifier(assertion, client_id)
        import jwt

        if self._jwks_client is None:
            self._jwks_client = jwt.PyJWKClient(CHATGPT_JWKS_URI, cache_jwk_set=True, timeout=5)
        signing_key = self._jwks_client.get_signing_key_from_jwt(assertion)
        claims = jwt.decode(
            assertion,
            signing_key.key,
            algorithms=["RS256"],
            audience=self.issuer + "/token",
            issuer=client_id,
            leeway=30,
            options={"require": ["iss", "sub", "aud", "exp", "iat", "jti"]},
        )
        if claims.get("sub") != client_id:
            return None
        now = time.time()
        if (claims["exp"] > now + 300 or claims["exp"] <= now or claims["iat"] > now + 60
                or claims["exp"] - claims["iat"] > 300):
            return None
        return claims

    def _sign(self, claims):
        head = _b64(b'{"alg":"HS256","typ":"JWT"}')
        payload = _b64(json.dumps(claims, separators=(",", ":")).encode())
        signed = f"{head}.{payload}".encode()
        return f"{head}.{payload}.{_b64(hmac.new(self.signing_key, signed, hashlib.sha256).digest())}"

    def _verify(self, token):
        try:
            head, payload, signature = token.split(".")
            signed = f"{head}.{payload}".encode()
            expected = hmac.new(self.signing_key, signed, hashlib.sha256).digest()
            if not hmac.compare_digest(_unb64(signature), expected):
                return None
            if json.loads(_unb64(head)) != {"alg": "HS256", "typ": "JWT"}:
                return None
            claims = json.loads(_unb64(payload))
            if (claims.get("iss") != self.issuer or claims.get("aud") != self.resource
                    or claims.get("sub") != "garmin-owner" or claims.get("exp", 0) <= time.time()):
                return None
            return claims
        except (ValueError, TypeError, json.JSONDecodeError):
            return None

    def _clean(self):
        now = time.time()
        self.pending = {key: value for key, value in self.pending.items() if value["expires"] > now}
        self.codes = {key: value for key, value in self.codes.items() if value["expires"] > now}

    @staticmethod
    def _parse(value):
        return parse_qs(value, keep_blank_values=True, strict_parsing=True, max_num_fields=32)

    @staticmethod
    def _one(params, key):
        values = params.get(key, [])
        if len(values) != 1 or not values[0]:
            raise ValueError("invalid_request")
        return values[0]

    async def _body(self, receive, send):
        chunks, total = [], 0
        while True:
            event = await receive()
            if event["type"] != "http.request":
                continue
            chunk = event.get("body", b"")
            total += len(chunk)
            if total > 8192:
                await self._json(send, 413, {"error": "request_too_large"})
                return None
            chunks.append(chunk)
            if not event.get("more_body", False):
                return b"".join(chunks)

    @staticmethod
    async def _json(send, status, value):
        await OAuthGateway._response(send, status, json.dumps(value, separators=(",", ":")).encode(),
                                     b"application/json")

    @staticmethod
    async def _redirect(send, location):
        await send({"type": "http.response.start", "status": 303, "headers": [
            (b"location", location.encode()), (b"cache-control", b"no-store"), (b"content-length", b"0") ]})
        await send({"type": "http.response.body", "body": b""})

    @staticmethod
    async def _response(send, status, body, content_type):
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", content_type), (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"), (b"pragma", b"no-cache"),
            (b"x-content-type-options", b"nosniff"),
            (b"content-security-policy", b"default-src 'none'; form-action 'self'; base-uri 'none'") ]})
        await send({"type": "http.response.body", "body": body})
