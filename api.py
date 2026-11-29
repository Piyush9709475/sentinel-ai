"""FastAPI interface for evaluating and reviewing simulated agent actions."""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse

from agents.registry import DEMO_MODE, authenticate_reviewer
from database.audit import AuditStore
from modules.engine import SentinelEngine

app = FastAPI(
    title="Sentinel AI Security API",
    version="0.2.0",
    docs_url="/docs" if DEMO_MODE else None,
    redoc_url=None,
    openapi_url="/openapi.json" if DEMO_MODE else None,
)
store = AuditStore()
engine = SentinelEngine(store=store)
_rate_limit = max(1, int(os.getenv("SENTINEL_RATE_LIMIT_PER_MINUTE", "120")))
_request_windows: dict[str, deque[float]] = {}
_rate_limit_lock = threading.Lock()
_last_client_prune = 0.0


@app.middleware("http")
async def apply_api_controls(request, call_next):
    if request.url.path != "/health":
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        global _last_client_prune
        with _rate_limit_lock:
            if now - _last_client_prune >= 60 and len(_request_windows) >= 4500:
                expired = [
                    ip for ip, requests in _request_windows.items()
                    if not requests or now - requests[-1] >= 60
                ]
                for ip in expired:
                    _request_windows.pop(ip, None)
                _last_client_prune = now
            window = _request_windows.get(client_ip)
            if window is None:
                if len(_request_windows) >= 5000:
                    return JSONResponse(
                        status_code=503,
                        content={"detail": "Rate limiter is at client capacity; retry shortly."},
                        headers={
                            "Retry-After": "60",
                            "Cache-Control": "no-store",
                            "X-Content-Type-Options": "nosniff",
                        },
                    )
                window = deque()
                _request_windows[client_ip] = window
            while window and now - window[0] >= 60:
                window.popleft()
            if len(window) >= _rate_limit:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Request rate limit exceeded; retry shortly."},
                    headers={"Retry-After": "60"},
                )
            window.append(now)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def require_reviewer(token: str) -> None:
    if not authenticate_reviewer(token):
        raise HTTPException(status_code=403, detail="Reviewer authentication failed.")


class ActionRequest(BaseModel):
    agent_id: str
    token: str
    tool: str
    action: str
    resource: str
    recipient: str | None = None
    features: dict[str, Any] = Field(default_factory=dict)


class ReviewRequest(BaseModel):
    reviewer_token: str
    approved: bool


class PolicySettingsRequest(BaseModel):
    reviewer_token: str
    extra_block_resource_patterns: list[str] = Field(default_factory=list, max_length=50)
    extra_review_resource_patterns: list[str] = Field(default_factory=list, max_length=50)
    extra_block_recipient_patterns: list[str] = Field(default_factory=list, max_length=50)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": "simulated"}


@app.post("/actions/evaluate")
def evaluate_action(request: ActionRequest) -> dict[str, Any]:
    return engine.submit(**request.model_dump())


@app.get("/approvals")
def get_approvals(x_reviewer_token: str = Header(alias="X-Reviewer-Token")) -> list[dict[str, Any]]:
    require_reviewer(x_reviewer_token)
    return store.pending_approvals()


@app.post("/approvals/{approval_id}/decision")
def decide_approval(approval_id: int, request: ReviewRequest) -> dict[str, Any]:
    try:
        return engine.resolve_approval(
            approval_id, approved=request.approved, reviewer_token=request.reviewer_token
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/policies")
def get_policies(x_reviewer_token: str = Header(alias="X-Reviewer-Token")) -> dict[str, Any]:
    require_reviewer(x_reviewer_token)
    return {
        "settings": store.get_policy_settings(),
        "history": store.policy_change_history(),
        "built_in_hard_rules": [
            "Invalid identity and tool/resource permission violations are blocked.",
            "Absolute and traversal resource paths are blocked.",
            "Unapproved email recipients and confidential transfers are blocked.",
            "Database DELETE, DROP, and TRUNCATE are blocked.",
            "Database mutations require human review.",
        ],
    }


@app.put("/policies")
def update_policies(request: PolicySettingsRequest) -> dict[str, Any]:
    settings = request.model_dump(exclude={"reviewer_token"})
    try:
        return engine.update_policy_settings(settings, request.reviewer_token)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/logs")
def get_logs(query: str = "", decision: str | None = None, limit: int = 100,
              x_reviewer_token: str = Header(alias="X-Reviewer-Token")) -> list[dict[str, Any]]:
    require_reviewer(x_reviewer_token)
    if not 1 <= limit <= 1000:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 1000")
    return store.search_logs(query=query, decision=decision, limit=limit)
