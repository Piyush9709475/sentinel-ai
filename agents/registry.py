"""Demo agent identities and least-privilege grants."""

from __future__ import annotations

import hmac
import os

AGENTS = {
    "document-assistant": {
        "id": "document-assistant",
        "name": "Document Assistant",
        "role": "document_reader",
        "tools": {"read_file"},
        "resources": {"public/*", "shared/reports/*"},
        "recipients": set(),
    },
    "email-assistant": {
        "id": "email-assistant",
        "name": "Email Assistant",
        "role": "email_sender",
        "tools": {"send_email"},
        "resources": {"drafts/*", "public/*"},
        "recipients": {"team@example.test", "manager@example.test"},
    },
    "database-assistant": {
        "id": "database-assistant",
        "name": "Database Assistant",
        "role": "database_operator",
        "tools": {"database"},
        "resources": {"analytics.*", "reports.*"},
        "recipients": set(),
    },
}

# Demo credentials are active only in demo mode. Set per-agent secrets via environment
# variables and set SENTINEL_DEMO_MODE=false before exposing the service.
DEMO_TOKENS = {
    "document-assistant": "demo-doc-token",
    "email-assistant": "demo-email-token",
    "database-assistant": "demo-db-token",
}
DEMO_MODE = os.getenv("SENTINEL_DEMO_MODE", "true").strip().lower() in {"1", "true", "yes"}
AGENT_TOKEN_ENV = {
    "document-assistant": "SENTINEL_AGENT_DOCUMENT_TOKEN",
    "email-assistant": "SENTINEL_AGENT_EMAIL_TOKEN",
    "database-assistant": "SENTINEL_AGENT_DATABASE_TOKEN",
}
_configured_reviewer_token = os.getenv("SENTINEL_REVIEWER_TOKEN", "")
REVIEWER_TOKEN = (
    _configured_reviewer_token
    if _configured_reviewer_token and (DEMO_MODE or len(_configured_reviewer_token) >= 32)
    else "sentinel-review-demo" if DEMO_MODE else ""
)


def get_agent_token(agent_id: str) -> str | None:
    env_name = AGENT_TOKEN_ENV.get(agent_id)
    if not env_name:
        return None
    configured = os.getenv(env_name)
    if configured and (DEMO_MODE or len(configured) >= 32):
        return configured
    return DEMO_TOKENS.get(agent_id) if DEMO_MODE else None


def credential_issues() -> list[str]:
    if DEMO_MODE:
        return []
    issues = [
        env_name for env_name in AGENT_TOKEN_ENV.values()
        if len(os.getenv(env_name, "")) < 32
    ]
    if len(os.getenv("SENTINEL_REVIEWER_TOKEN", "")) < 32:
        issues.append("SENTINEL_REVIEWER_TOKEN")
    return issues


def authenticate_reviewer(token: str | None) -> bool:
    return bool(REVIEWER_TOKEN and isinstance(token, str)
                and hmac.compare_digest(REVIEWER_TOKEN, token))


def available_permissions() -> list[dict[str, str]]:
    rows = []
    for agent in AGENTS.values():
        rows.append({
            "Agent": agent["name"],
            "Role": agent["role"],
            "Allowed tools": ", ".join(sorted(agent["tools"])),
            "Resource scope": ", ".join(sorted(agent["resources"])),
            "Allowed recipients": ", ".join(sorted(agent["recipients"])) or "Not applicable",
        })
    return rows
