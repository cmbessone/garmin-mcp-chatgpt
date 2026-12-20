# Garmin Connect Personal API MCP

Read-only MCP tools for personal Garmin Connect data, protected with a single-user OAuth 2.1 authorization-code flow for ChatGPT. The Garmin Personal API key is read only from `GARMIN_PERSONAL_API_KEY`; it is never written to source, logged, or returned by tools.

## MCP tools

- `list_activities(start=0, limit=20)` — recent activities, up to 100 per call.
- `daily_summary(day="YYYY-MM-DD")` — daily activity and wellness summary; today by default.
- `sleep(day="YYYY-MM-DD")` and `heart_rate(day="YYYY-MM-DD")` — daily data; today by default.
- `steps(start_date, end_date)` — daily step totals for an inclusive date range.

All data API requests are GET-only. OAuth grants only `garmin:read`; access tokens are signed, audience-bound to this MCP's `/mcp` URL, and expire in one hour. Authorization codes are one-use, expire after two minutes, and require PKCE S256. A successful login uses an in-memory transaction and does not persist credentials or codes; keep the Railway service at one replica. Restarting the service invalidates unfinished login attempts but not valid access tokens, as long as the login secret stays the same.

## Local setup

Create a Garmin Personal API key in Garmin Connect. Copy `.env.example` to `.env`, set `GARMIN_PERSONAL_API_KEY` and a separate random `MCP_OAUTH_LOGIN_SECRET`, then run:

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
set -a; source .env; set +a
garmin-mcp
```

The local MCP endpoint is `http://localhost:8000/mcp`. For local OAuth callback testing, the fixed ChatGPT redirect URI is still HTTPS, so use an HTTPS tunnel and set `PUBLIC_BASE_URL` to its stable HTTPS origin. Do not commit `.env` or real credentials.

## OAuth endpoints

For the production Railway service at `https://garmin-mcp-chatgpt-production.up.railway.app`:

| Purpose | Exact URL |
| --- | --- |
| MCP endpoint / resource | `https://garmin-mcp-chatgpt-production.up.railway.app/mcp` |
| Protected Resource Metadata (RFC 9728) | `https://garmin-mcp-chatgpt-production.up.railway.app/.well-known/oauth-protected-resource/mcp` |
| Authorization Server Metadata (RFC 8414) | `https://garmin-mcp-chatgpt-production.up.railway.app/.well-known/oauth-authorization-server` |
| Authorize | `https://garmin-mcp-chatgpt-production.up.railway.app/authorize` |
| Token | `https://garmin-mcp-chatgpt-production.up.railway.app/token` |
| ChatGPT stable CIMD client ID | `https://chatgpt.com/oauth/client.json` |
| ChatGPT public CIMD fallback | `https://chatgpt.com/oauth/public-client.json` |
| ChatGPT redirect URI | `https://chatgpt.com/connector_platform_oauth_redirect` |

The authorization server advertises `authorization_code`, PKCE `S256`, client authentication `none` and `private_key_jwt`, issuer identification (`iss`), and only the `garmin:read` scope. ChatGPT's two known CIMD IDs and exact redirect URI are allowlisted; there is no open client registration endpoint. The stable `client.json` ID uses an RS256 client assertion verified against ChatGPT's published JWKS at `https://chatgpt.com/oauth/jwks.json`; the `public-client.json` fallback uses `none`. The `/mcp` 401 response includes the RFC 9728 metadata URL in `WWW-Authenticate` for discovery.

## Railway setup and ChatGPT

The Railway service is `garmin-mcp-chatgpt` in `production`. Set these service variables in Railway's Variables UI:

- `GARMIN_PERSONAL_API_KEY`: your Garmin Personal API key.
- `MCP_OAUTH_LOGIN_SECRET`: a separate long random password you will enter in the browser during ChatGPT authorization. If you already use `MCP_ACCESS_TOKEN`, the server accepts it as a backwards-compatible fallback; prefer a distinct `MCP_OAUTH_LOGIN_SECRET` and remove the old variable after confirming the new one works.
- `PUBLIC_BASE_URL`: `https://garmin-mcp-chatgpt-production.up.railway.app` (this is the default; set it explicitly if Railway assigns a different domain).
- `PORT`: `8000`, matching the current Railway domain target port.

Do not put any of these values in the repository, deployment command, or logs. Keep the service at one replica because authorization codes and pending login transactions are short-lived in-memory state. The Garmin key is not involved in the OAuth login page: enter only the separate MCP login secret there.

In ChatGPT, open **Settings → Apps → Advanced settings → Add custom MCP server**, enter the MCP URL above, and select **OAuth**. ChatGPT discovers the metadata and uses the stable client ID and redirect URI above; there is no client ID or client secret to register manually. In the browser authorization page, enter the value of `MCP_OAUTH_LOGIN_SECRET` (or the legacy `MCP_ACCESS_TOKEN` fallback). If the ChatGPT UI shows a redirect URI for this connection, it must be the exact stable URI listed above.

## Tests

Run `pytest`. Tests cover Garmin HTTP behavior with mocks plus OAuth metadata, authorization, PKCE exchange, token replay, login rejection, and protected MCP requests. They do not need real Garmin or OAuth credentials.

## Deployment

The Docker image starts the authenticated ASGI gateway with Uvicorn on `0.0.0.0:$PORT`. Railway status should show a successful deployment and `/mcp` without a Bearer token should return 401, never 200. OAuth login is single-user; access tokens last one hour and ChatGPT can require the browser login again after expiration.
