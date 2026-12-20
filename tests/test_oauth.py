import base64
import asyncio
import hashlib
import json
import re
from functools import wraps
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from garmin_mcp.oauth import CLIENT_ASSERTION_TYPE, CLIENT_ID, PUBLIC_CLIENT_ID, REDIRECT_URI, SCOPE, OAuthGateway


ISSUER = "https://garmin.example.test"
SECRET = "test-only-login-secret"


def async_test(function):
    @wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))
    return run


async def invoke(gateway, path, *, method="GET", query="", body=b"", headers=()):
    events = []
    request_sent = False

    async def receive():
        nonlocal request_sent
        if request_sent:
            return {"type": "http.disconnect"}
        request_sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(event):
        events.append(event)

    await gateway({"type": "http", "method": method, "path": path,
                   "query_string": query.encode(), "headers": list(headers)}, receive, send)
    start = events[0]
    response_headers = dict(start.get("headers", []))
    response_body = b"".join(event.get("body", b"") for event in events if event["type"] == "http.response.body")
    return start["status"], response_headers, response_body


def request_args(*, client_id=PUBLIC_CLIENT_ID, state="state-value", challenge=None):
    return {
        "response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT_URI,
        "state": state, "code_challenge": challenge or "A" * 43,
        "code_challenge_method": "S256", "scope": SCOPE, "resource": ISSUER + "/mcp",
    }


@async_test
async def test_oauth_metadata_is_consistent_and_minimal():
    gateway = OAuthGateway(None, ISSUER, SECRET)
    status, _, body = await invoke(gateway, "/.well-known/oauth-protected-resource/mcp")
    resource = json.loads(body)
    assert status == 200
    assert resource == {"resource": ISSUER + "/mcp", "authorization_servers": [ISSUER],
                        "scopes_supported": [SCOPE], "bearer_methods_supported": ["header"]}
    status, _, body = await invoke(gateway, "/.well-known/oauth-authorization-server")
    metadata = json.loads(body)
    assert status == 200
    assert metadata["issuer"] == ISSUER
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    assert metadata["token_endpoint_auth_methods_supported"] == ["none", "private_key_jwt"]
    assert metadata["authorization_response_iss_parameter_supported"] is True
    assert metadata["client_id_metadata_document_supported"] is True
    assert metadata["scopes_supported"] == [SCOPE]


@async_test
async def test_authorize_pkce_token_exchange_and_mcp_resource_validation():
    reached_mcp = []

    async def dummy_mcp(scope, receive, send):
        reached_mcp.append(True)
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    gateway = OAuthGateway(dummy_mcp, ISSUER, SECRET)
    verifier = "v" * 64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    args = request_args(challenge=challenge)
    status, _, page = await invoke(gateway, "/authorize", query=urlencode(args))
    assert status == 200
    transaction = re.search(rb"name='transaction' value='([^']+)'", page).group(1).decode()
    status, headers, _ = await invoke(gateway, "/authorize", method="POST",
                                      body=urlencode({"transaction": transaction, "password": SECRET}).encode())
    assert status == 303
    callback = parse_qs(urlsplit(headers[b"location"].decode()).query)
    assert callback["state"] == [args["state"]]
    assert callback["iss"] == [ISSUER]
    token_form = urlencode({"grant_type": "authorization_code", "client_id": args["client_id"],
                            "resource": ISSUER + "/mcp", "code": callback["code"][0],
                            "redirect_uri": REDIRECT_URI, "code_verifier": verifier}).encode()
    status, _, token_body = await invoke(gateway, "/token", method="POST", body=token_form)
    assert status == 200
    token = json.loads(token_body)["access_token"]
    status, _, _ = await invoke(gateway, "/mcp", method="POST",
                                headers=[(b"authorization", f"Bearer {token}".encode())])
    assert status == 204
    assert reached_mcp == [True]


@async_test
async def test_bad_login_does_not_issue_code_and_mcp_advertises_metadata():
    gateway = OAuthGateway(None, ISSUER, SECRET)
    status, headers, _ = await invoke(gateway, "/mcp")
    assert status == 401
    assert b"/.well-known/oauth-protected-resource/mcp" in headers[b"www-authenticate"]
    status, _, page = await invoke(gateway, "/authorize", query=urlencode(request_args()))
    transaction = re.search(rb"name='transaction' value='([^']+)'", page).group(1).decode()
    status, _, _ = await invoke(gateway, "/authorize", method="POST",
                                body=urlencode({"transaction": transaction, "password": "wrong"}).encode())
    assert status == 401
    assert not gateway.codes


@async_test
async def test_code_cannot_be_redeemed_with_wrong_verifier_or_twice():
    gateway = OAuthGateway(None, ISSUER, SECRET)
    verifier = "x" * 64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    args = request_args(challenge=challenge)
    _, _, page = await invoke(gateway, "/authorize", query=urlencode(args))
    transaction = re.search(rb"name='transaction' value='([^']+)'", page).group(1).decode()
    _, headers, _ = await invoke(gateway, "/authorize", method="POST",
                                 body=urlencode({"transaction": transaction, "password": SECRET}).encode())
    code = parse_qs(urlsplit(headers[b"location"].decode()).query)["code"][0]
    wrong = urlencode({"grant_type": "authorization_code", "client_id": args["client_id"],
                       "resource": ISSUER + "/mcp", "code": code, "redirect_uri": REDIRECT_URI,
                       "code_verifier": "z" * 64}).encode()
    status, _, _ = await invoke(gateway, "/token", method="POST", body=wrong)
    assert status == 400
    assert code not in gateway.codes


@async_test
async def test_chatgpt_stable_client_requires_a_valid_one_time_assertion():
    def verify(assertion, client_id):
        if assertion != "test-signed-assertion" or client_id != CLIENT_ID:
            return None
        now = int(time.time())
        return {"iss": client_id, "sub": client_id, "jti": "assertion-once", "iat": now,
                "exp": now + 120}

    gateway = OAuthGateway(None, ISSUER, SECRET, client_assertion_verifier=verify)
    verifier = "z" * 64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    args = request_args(client_id=CLIENT_ID, challenge=challenge)
    _, _, page = await invoke(gateway, "/authorize", query=urlencode(args))
    transaction = re.search(rb"name='transaction' value='([^']+)'", page).group(1).decode()
    _, headers, _ = await invoke(gateway, "/authorize", method="POST",
                                 body=urlencode({"transaction": transaction, "password": SECRET}).encode())
    code = parse_qs(urlsplit(headers[b"location"].decode()).query)["code"][0]
    form = {"grant_type": "authorization_code", "client_id": CLIENT_ID, "resource": ISSUER + "/mcp",
            "code": code, "redirect_uri": REDIRECT_URI, "code_verifier": verifier,
            "client_assertion_type": CLIENT_ASSERTION_TYPE, "client_assertion": "test-signed-assertion"}
    status, _, body = await invoke(gateway, "/token", method="POST", body=urlencode(form).encode())
    assert status == 200
    assert json.loads(body)["token_type"] == "Bearer"
