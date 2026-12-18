"""MCP tools for read-only access to personal Garmin data."""

from datetime import date
import hmac
import os

from mcp.server.fastmcp import FastMCP
import uvicorn

from .client import GarminClient, GarminError

mcp = FastMCP("garmin-personal", json_response=True, stateless_http=True)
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
    access_token = os.getenv("MCP_ACCESS_TOKEN", "").strip()
    if not access_token:
        raise RuntimeError("MCP_ACCESS_TOKEN is required to protect the HTTP endpoint")
    app = mcp.streamable_http_app()

    async def authenticated(scope, receive, send):
        if scope["type"] == "http":
            headers = dict(scope.get("headers", []))
            supplied = headers.get(b"authorization", b"").decode("latin1")
            expected = f"Bearer {access_token}"
            if not hmac.compare_digest(supplied, expected):
                body = b"Unauthorized"
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"text/plain"),
                                        (b"content-length", str(len(body)).encode())]})
                await send({"type": "http.response.body", "body": body})
                return
        await app(scope, receive, send)

    uvicorn.run(authenticated, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))


if __name__ == "__main__":
    main()
