"""A small client for the public GitHub REST API."""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import requests

API_ROOT = "https://api.github.com"
CACHE_TTL_SECONDS = 600
CACHE_MAX_KEYS = 400
_cache: dict[str, tuple[float, "ApiResponse"]] = {}
_cache_lock = threading.Lock()


class GitHubError(Exception):
    """The API could not be reached, or returned something we cannot use."""


class AuthError(GitHubError):
    """The configured token was rejected."""


class NotFoundError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class RateLimited(Exception):
    def __init__(self, reset_at: int | None):
        super().__init__(rate_limit_message(reset_at))
        self.reset_at = reset_at


class CanonicalName(Exception):
    """The caller used a non-canonical owner or repository name."""

    def __init__(self, owner: str, repo: str | None = None):
        self.owner = owner
        self.repo = repo


@dataclass
class ApiResponse:
    status: int
    data: Any


def rate_limit_message(reset_at: int | None) -> str:
    when = _format_wait(reset_at)
    window = f" Try again {when}." if when else " Try again after the window resets."
    return (
        "GitHub's rate limit was reached."
        + window
        + " Checks that could not be read are marked Unknown and left out of the score."
        " Set GITHUB_TOKEN to raise the hourly limit, then restart the app."
    )


def load_dotenv(path: str = ".env") -> None:
    """Load KEY=VALUE lines into the environment without overriding real env vars."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export ") :]
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


def token_from_env() -> str | None:
    raw = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    token = raw.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    return token or None


class GitHubClient:
    def __init__(self, token: str | None = None):
        self.token = token.strip() if token else None
        self.authenticated = bool(self.token)
        self.rate_limited = False
        self.reset_at: int | None = None
        self.remaining: int | None = None
        self.limit: int | None = None
        self._lock = threading.Lock()

    def get(self, path: str, params: dict[str, str] | None = None) -> ApiResponse:
        with self._lock:
            if self.rate_limited:
                raise RateLimited(self.reset_at)

        cached = _cache_get(_cache_key(path, params))
        if cached is not None:
            return cached

        try:
            response = requests.get(
                API_ROOT + path,
                headers=self._headers(),
                params=params,
                timeout=25,
            )
        except requests.Timeout as exc:
            raise GitHubError("GitHub took too long to respond. Try again in a moment.") from exc
        except requests.RequestException as exc:
            raise GitHubError("Could not reach the GitHub API. Check the network and try again.") from exc

        data = _parse_body(response)
        self._remember_budget(response)

        if response.status_code == 401:
            raise AuthError(
                "GitHub rejected the personal token. Check GITHUB_TOKEN, or unset it to use the "
                "public rate limit. A classic token with no scopes can read public repositories."
            )
        if _is_rate_limited(response.status_code, response.headers, data):
            reset_at = _reset_at(response.headers)
            with self._lock:
                self.rate_limited = True
                self.reset_at = reset_at
            raise RateLimited(reset_at)

        result = ApiResponse(status=response.status_code, data=data)
        if response.status_code in {200, 404, 409}:
            _cache_put(_cache_key(path, params), result)
        return result

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "security-scanner",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _remember_budget(self, response: requests.Response) -> None:
        remaining = _header_int(response.headers, "X-RateLimit-Remaining")
        limit = _header_int(response.headers, "X-RateLimit-Limit")
        reset_at = _header_int(response.headers, "X-RateLimit-Reset")
        with self._lock:
            if remaining is not None:
                self.remaining = remaining
            if limit is not None:
                self.limit = limit
            if reset_at is not None:
                self.reset_at = reset_at


def _cache_key(path: str, params: dict[str, str] | None) -> str:
    if not params:
        return path
    return path + "?" + urlencode(sorted(params.items()))


def _cache_get(key: str) -> ApiResponse | None:
    now = time.time()
    with _cache_lock:
        item = _cache.get(key)
        if item is None:
            return None
        stored_at, response = item
        if now - stored_at > CACHE_TTL_SECONDS:
            _cache.pop(key, None)
            return None
        return response


def _cache_put(key: str, response: ApiResponse) -> None:
    with _cache_lock:
        if len(_cache) >= CACHE_MAX_KEYS:
            _cache.clear()
        _cache[key] = (time.time(), response)


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()


def _parse_body(response: requests.Response) -> Any:
    if not response.content:
        return None
    try:
        return response.json()
    except ValueError:
        return None


def _is_rate_limited(status: int, headers: Any, data: Any) -> bool:
    if status == 429:
        return True
    message = ""
    if isinstance(data, dict):
        message = str(data.get("message") or "").lower()
    remaining = headers.get("X-RateLimit-Remaining")
    if status == 403 and remaining == "0":
        return True
    if status == 403 and ("rate limit" in message or "secondary rate limit" in message):
        return True
    return False


def _reset_at(headers: Any) -> int | None:
    retry_after = headers.get("Retry-After")
    if retry_after and str(retry_after).isdigit():
        return int(time.time()) + int(retry_after)
    return _header_int(headers, "X-RateLimit-Reset")


def _header_int(headers: Any, name: str) -> int | None:
    raw = headers.get(name)
    if raw is not None and str(raw).isdigit():
        return int(raw)
    return None


def _format_wait(reset_at: int | None) -> str:
    if not reset_at:
        return ""
    seconds = int(reset_at - time.time())
    if seconds <= 0:
        return "in under a minute"
    if seconds < 60:
        return "in under a minute"
    minutes = seconds // 60
    if minutes < 90:
        unit = "minute" if minutes == 1 else "minutes"
        return f"in about {minutes} {unit}"
    hours = minutes // 60
    unit = "hour" if hours == 1 else "hours"
    return f"in about {hours} {unit}"
