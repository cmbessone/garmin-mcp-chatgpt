import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_docker_starts_authenticated_server_module_directly():
    dockerfile = (ROOT / "Dockerfile").read_text()
    command = next(line.removeprefix("CMD ") for line in dockerfile.splitlines() if line.startswith("CMD "))
    assert json.loads(command) == ["python", "-m", "garmin_mcp.server"]

    server = (ROOT / "src/garmin_mcp/server.py").read_text()
    assert 'uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))' in server
    assert "OAuthGateway" in server
    assert "TransportSecuritySettings(" in server
    assert "allowed_hosts=[PUBLIC_HOST, f\"{PUBLIC_HOST}:*\"" in server
