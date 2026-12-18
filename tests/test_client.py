import base64
import json
import time

import pytest
import requests
from unittest.mock import Mock

from garmin_mcp.client import GarminClient, GarminError, TOKEN_PATH


def jwt() -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"exp": time.time() + 3600}).encode()).decode().rstrip("=")
    return f"header.{payload}.signature"


class FakeResponse:
    def __init__(self, payload, status=200):
        self.payload, self.status_code = payload, status
        self.content = b"{}"

    def raise_for_status(self):
        if self.status_code >= 400:
            error = requests.HTTPError(str(self.status_code))
            error.response = self
            raise error

    def json(self):
        return self.payload


def test_bearer_token_is_acquired_and_cached_for_multiple_reads():
    token = jwt()
    session = Mock()
    session.post.return_value = FakeResponse({"access_token": token})
    session.get.return_value = FakeResponse({"sleep": 7})
    client = GarminClient("sample-key", session=session)
    assert client.sleep("2026-06-01") == {"sleep": 7}
    assert client.sleep("2026-06-01") == {"sleep": 7}
    assert session.post.call_count == 1
    assert session.post.call_args.kwargs["headers"]["Authorization"] == "ApiKey sample-key"


def test_missing_key_is_clear_and_does_not_echo_secret(monkeypatch):
    monkeypatch.delenv("GARMIN_PERSONAL_API_KEY", raising=False)
    with pytest.raises(GarminError, match="GARMIN_PERSONAL_API_KEY is required"):
        GarminClient()


def test_dates_and_range_are_validated_before_http():
    client = GarminClient("sample-key")
    with pytest.raises(GarminError, match="YYYY-MM-DD"):
        client.sleep("yesterday")
    with pytest.raises(GarminError, match="on or before"):
        client.steps("2026-06-02", "2026-06-01")


def test_http_errors_are_sanitized():
    session = Mock()
    session.post.return_value = FakeResponse({"access_token": jwt()})
    session.get.return_value = FakeResponse({"message": "private response details"}, status=403)
    with pytest.raises(GarminError, match="403") as exc:
        GarminClient("sample-key", session=session).activities()
    assert "private response details" not in str(exc.value)


def test_token_response_must_contain_jwt():
    session = Mock()
    session.post.return_value = FakeResponse({"access_token": "not-a-jwt"})
    with pytest.raises(GarminError, match="invalid or expired access token"):
        GarminClient("sample-key", session=session).activities()
