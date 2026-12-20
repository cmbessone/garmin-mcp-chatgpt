"""MCP tools for read-only access to personal Garmin data."""

from datetime import date
import os
from urllib.parse import urlsplit

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
import uvicorn

from .client import GarminClient, GarminError
from .oauth import OAuthGateway

PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "https://garmin-mcp-chatgpt-production.up.railway.app").rstrip("/")
PUBLIC_HOST = urlsplit(PUBLIC_BASE_URL).netloc
mcp = FastMCP(
    "garmin-personal",
    json_response=True,
    stateless_http=True,
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[PUBLIC_HOST, f"{PUBLIC_HOST}:*", "localhost:*", "127.0.0.1:*", "[::1]:*"],
        allowed_origins=[f"https://{PUBLIC_HOST}", "http://localhost:*", "http://127.0.0.1:*", "http://[::1]:*"],
    ),
)
_client: GarminClient | None = None


def client() -> GarminClient:
    global _client
    if _client is None:
        _client = GarminClient()
    return _client


@mcp.tool()
def list_activities(start: int = 0, limit: int = 20) -> object:
    """List recent Garmin activities (maximum 100 per request)."""
    return client().activities(start, limit)


@mcp.tool()
def daily_summary(day: str = "") -> object:
    """Read daily activity and wellness summary for YYYY-MM-DD; defaults to today."""
    return client().daily_summary(day or date.today().isoformat())


@mcp.tool()
def sleep(day: str = "") -> object:
    """Read sleep data for YYYY-MM-DD; defaults to today."""
    return client().sleep(day or date.today().isoformat())


@mcp.tool()
def heart_rate(day: str = "") -> object:
    """Read daily heart-rate data for YYYY-MM-DD; defaults to today."""
    return client().heart_rate(day or date.today().isoformat())


@mcp.tool()
def steps(start_date: str, end_date: str) -> object:
    """Read daily step totals over an inclusive YYYY-MM-DD date range."""
    return client().steps(start_date, end_date)


def main() -> None:
    login_secret = os.getenv("MCP_OAUTH_LOGIN_SECRET") or os.getenv("MCP_ACCESS_TOKEN", "")
    if not login_secret:
        raise RuntimeError("Set MCP_OAUTH_LOGIN_SECRET (or the existing MCP_ACCESS_TOKEN) in the environment")
    app = OAuthGateway(mcp.streamable_http_app(), PUBLIC_BASE_URL, login_secret)
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))


if __name__ == "__main__":
    main()
