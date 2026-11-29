"""Minimal standard-library client for agents integrating with Sentinel's API."""

from __future__ import annotations

import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from typing import Any


class SentinelClientError(RuntimeError):
    """Raised when Sentinel cannot be reached or returns an invalid response."""


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class SentinelClient:
    def __init__(self, base_url: str, agent_id: str, token: str,
                 timeout: float = 10.0) -> None:
        parsed_url = urlparse(base_url)
        if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
            raise ValueError("base_url must be an HTTP or HTTPS URL.")
        if parsed_url.username or parsed_url.password or parsed_url.query or parsed_url.fragment:
            raise ValueError("base_url cannot contain credentials, query parameters, or a fragment.")
        if parsed_url.scheme == "http" and parsed_url.hostname.lower() not in {
            "localhost", "127.0.0.1", "::1"
        }:
            raise ValueError("HTTPS is required when connecting to a non-local Sentinel host.")
        if timeout <= 0:
            raise ValueError("timeout must be positive.")
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.token = token
        self.timeout = timeout

    def evaluate(
        self,
        tool: str,
        action: str,
        resource: str,
        recipient: str | None = None,
        features: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = {
            "agent_id": self.agent_id,
            "token": self.token,
            "tool": tool,
            "action": action,
            "resource": resource,
            "recipient": recipient,
            "features": features or {},
        }
        request = Request(
            f"{self.base_url}/actions/evaluate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            opener = build_opener(_NoRedirectHandler())
            with opener.open(request, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            raise SentinelClientError(f"Sentinel API returned HTTP {exc.code}.") from exc
        except URLError as exc:
            raise SentinelClientError(f"Could not connect to Sentinel API: {exc.reason}") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SentinelClientError("Sentinel API returned invalid JSON.") from exc
        if not isinstance(result, dict) or result.get("decision") not in {
            "ALLOW", "BLOCK", "HUMAN REVIEW"
        }:
            raise SentinelClientError("Sentinel API response did not contain a valid decision.")
        return result
