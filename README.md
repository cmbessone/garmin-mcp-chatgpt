# Garmin Connect Personal API MCP

A small, read-only MCP server for your own Garmin Connect data. It uses Garmin's official Personal API token exchange and only sends GET requests for data. The Personal API key is read from `GARMIN_PERSONAL_API_KEY` and is never logged or returned by a tool. The short-lived bearer token is cached in memory for the life of the process.

## Tools

- `list_activities(start=0, limit=20)` — recent activities, up to 100 per call.
- `daily_summary(day="YYYY-MM-DD")` — daily activity and wellness summary; today by default.
- `sleep(day="YYYY-MM-DD")` and `heart_rate(day="YYYY-MM-DD")` — daily data; today by default.
- `steps(start_date, end_date)` — daily steps for an inclusive date range.

## Run locally

Create a Garmin Personal API key from Garmin Connect settings. Copy `.env.example` to `.env` and set `GARMIN_PERSONAL_API_KEY` in your local environment or secret manager. Set `MCP_ACCESS_TOKEN` to a separate long random secret; the HTTP server requires Bearer authentication. Do not commit `.env` or real secrets.

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
set -a; source .env; set +a
garmin-mcp
```

The server uses MCP Streamable HTTP at `http://localhost:8000/mcp` by default.

## Tests

`pytest` runs with mocked HTTP responses and does not require Garmin credentials or network access.

## Deploy to Railway

This repository includes a Dockerfile and `railway.json`; deployment is not performed or verified from this workspace.

1. Push this repository to a Git provider connected to Railway, then create a Railway project from that repository (or use `railway up`).
2. In Railway service Variables, add both `GARMIN_PERSONAL_API_KEY` and a separately generated `MCP_ACCESS_TOKEN` using Railway's secret variable UI. Do not place them in source files, build arguments, or committed configuration.
3. Deploy and configure the generated public domain. Connect an MCP client to `https://<your-domain>/mcp` using Streamable HTTP with `Authorization: Bearer <MCP_ACCESS_TOKEN>`.
4. Check Railway deploy logs and health status; requests to Garmin require outbound HTTPS access.

The server handles personal health data. Restrict access to the MCP endpoint to your own trusted client and rotate/revoke the Garmin key in Connect if it is exposed.
