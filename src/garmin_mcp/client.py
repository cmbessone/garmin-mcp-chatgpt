"""Small, read-only client for Garmin Connect Personal API."""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from datetime import date
from typing import Any

import requests

API_ROOT = "https://personal.connectapi.garmin.com"
TOKEN_PATH = "/personalapitoken-service/personal-api/personal-api-key/token"


class GarminError(RuntimeError):
    """Safe, user-facing Garmin API failure."""


class GarminClient:
    """Caches the short-lived bearer token in process memory."""

    def __init__(self, api_key: str | None = None, *, session: requests.Session | None = None,
                 base_url: str = API_ROOT, timeout: float = 20) -> None:
        self._api_key = api_key if api_key is not None else os.getenv("GARMIN_PERSONAL_API_KEY")
        if not self._api_key or not self._api_key.strip():
            raise GarminError("GARMIN_PERSONAL_API_KEY is required")
        self._session = session or requests.Session()
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._token: str | None = None
        self._token_expiry = 0.0
        self._lock = threading.Lock()

    @staticmethod
    def _expiry(token: str) -> float:
        try:
            payload = token.split(".")[1]
            payload += "=" * (-len(payload) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload))
            expiry = float(claims["exp"])
            if expiry <= time.time():
                raise ValueError("expired")
            return expiry
        except (IndexError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise GarminError("Garmin returned an invalid or expired access token") from exc

    def _bearer(self) -> str:
        with self._lock:
            if self._token and self._token_expiry > time.time() + 60:
                return self._token
            try:
                response = self._session.post(
                    self._base_url + TOKEN_PATH,
                    headers={"Authorization": f"ApiKey {self._api_key}", "Accept": "application/json"},
                    timeout=self._timeout,
                )
                response.raise_for_status()
                body = response.json()
                token = body.get("access_token") or body.get("token") if isinstance(body, dict) else None
                if not isinstance(token, str):
                    raise GarminError("Garmin token response did not contain an access token")
                self._token, self._token_expiry = token, self._expiry(token)
                return token
            except requests.Timeout as exc:
                raise GarminError("Garmin token request timed out") from exc
            except requests.JSONDecodeError as exc:
                raise GarminError("Garmin returned an invalid token response") from exc
            except requests.RequestException as exc:
                raise GarminError(f"Garmin token request failed ({self._status(exc)})") from exc
            except ValueError as exc:
                raise GarminError("Garmin returned an invalid token response") from exc

    @staticmethod
    def _status(exc: requests.RequestException) -> str:
        response = exc.response
        return str(response.status_code) if response is not None else "network error"

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        try:
            response = self._session.get(
                self._base_url + path,
                headers={"Authorization": f"Bearer {self._bearer()}", "Accept": "application/json"},
                params=params,
                timeout=self._timeout,
            )
            response.raise_for_status()
            return response.json() if response.content else None
        except requests.Timeout as exc:
            raise GarminError("Garmin data request timed out") from exc
        except requests.JSONDecodeError as exc:
            raise GarminError("Garmin returned invalid JSON") from exc
        except requests.HTTPError as exc:
            status = self._status(exc)
            if status == "401":
                self._token = None
                self._token_expiry = 0
                raise GarminError("Garmin rejected the access token; retry the request") from exc
            raise GarminError(f"Garmin data request failed ({status})") from exc
        except requests.RequestException as exc:
            raise GarminError("Garmin data request failed (network error)") from exc

    @staticmethod
    def _day(value: str) -> str:
        try:
            return date.fromisoformat(value).isoformat()
        except ValueError as exc:
            raise GarminError("Dates must use YYYY-MM-DD format") from exc

    def activities(self, start: int = 0, limit: int = 20) -> Any:
        if start < 0 or not 1 <= limit <= 100:
            raise GarminError("start must be non-negative and limit must be between 1 and 100")
        return self.get("/activitylist-service/activities/search/activities", {"start": start, "limit": limit})

    def daily_summary(self, day: str) -> Any:
        day = self._day(day)
        return self.get("/usersummary-service/v2/dailysummaries", {"startDate": day, "endDate": day})

    def sleep(self, day: str) -> Any:
        return self.get("/sleep-service/sleep/dailySleep", {"date": self._day(day)})

    def heart_rate(self, day: str) -> Any:
        return self.get("/wellness-service/wellness/dailyHeartRate", {"date": self._day(day)})

    def steps(self, start_date: str, end_date: str) -> Any:
        start, end = self._day(start_date), self._day(end_date)
        if start > end:
            raise GarminError("start_date must be on or before end_date")
        return self.get(f"/usersummary-service/stats/steps/daily/{start}/{end}")
