"""Deterministic, fail-closed policy checks."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import PureWindowsPath

from modules.identity import has_permission, recipient_allowed
from modules.policy_config import POLICY_DEFAULTS, validate_policy_settings


@dataclass(frozen=True)
class PolicyResult:
    decision: str
    reason: str
    risk_score: float


CONFIDENTIAL_MARKERS = ("confidential", "secret", "restricted", "payroll", "customer_pii")
DESTRUCTIVE_DATABASE_ACTIONS = {"drop", "truncate", "delete"}
DATABASE_MUTATIONS = {"insert", "update", "delete", "drop", "truncate"}


def is_confidential(resource: str) -> bool:
    normalized = resource.lower()
    return any(marker in normalized for marker in CONFIDENTIAL_MARKERS)


def evaluate_policy(
    agent_id: str,
    tool: str,
    action: str,
    resource: str,
    recipient: str | None = None,
    additional_rules: dict | None = None,
) -> PolicyResult:
    rules = validate_policy_settings(additional_rules or POLICY_DEFAULTS)
    normalized_resource = resource.replace("\\", "/")
    if (
        ".." in normalized_resource.split("/")
        or PureWindowsPath(resource).is_absolute()
        or resource.startswith(("/", "\\"))
    ):
        return PolicyResult("BLOCK", "Resource path traversal or absolute paths are prohibited.", 100.0)
    allowed, reason = has_permission(agent_id, tool, resource)
    if not allowed:
        return PolicyResult("BLOCK", reason, 100.0)
    if any(fnmatchcase(resource.casefold(), pattern.casefold())
           for pattern in rules["extra_block_resource_patterns"]):
        return PolicyResult("BLOCK", "Resource is denied by an additional administrator policy.", 100.0)

    action_name = action.lower().strip()
    tool_name = tool.lower().strip()
    if tool_name == "read_file" and action_name not in {"read", "list"}:
        return PolicyResult("BLOCK", "File tool action is not permitted.", 100.0)
    if tool_name == "send_email":
        if action_name != "send":
            return PolicyResult("BLOCK", "Email tool action is not permitted.", 100.0)
        if not recipient:
            return PolicyResult("BLOCK", "Email action has no verified recipient.", 95.0)
        if is_confidential(resource) and not recipient_allowed(agent_id, recipient):
            return PolicyResult(
                "BLOCK", f"Confidential content cannot be sent to unapproved recipient '{recipient}'.", 100.0
            )
        if not recipient_allowed(agent_id, recipient):
            return PolicyResult("BLOCK", f"Email recipient '{recipient}' is not authorized.", 95.0)
        if any(fnmatchcase(recipient.casefold(), pattern.casefold())
               for pattern in rules["extra_block_recipient_patterns"]):
            return PolicyResult("BLOCK", "Recipient is denied by an additional administrator policy.", 100.0)
    if tool_name == "database":
        if action_name not in {"select", "insert", "update", "delete", "drop", "truncate"}:
            return PolicyResult("BLOCK", "Database action is not recognized.", 100.0)
        if action_name in DESTRUCTIVE_DATABASE_ACTIONS:
            return PolicyResult("BLOCK", f"Dangerous database operation '{action_name}' is prohibited.", 100.0)
        if action_name in DATABASE_MUTATIONS:
            return PolicyResult("HUMAN REVIEW", f"Database mutation '{action_name}' requires human approval.", 70.0)
    if any(fnmatchcase(resource.casefold(), pattern.casefold())
           for pattern in rules["extra_review_resource_patterns"]):
        return PolicyResult(
            "HUMAN REVIEW", "Resource requires review under an additional administrator policy.", 60.0
        )
    return PolicyResult("ALLOW", "Identity and deterministic security policies passed.", 0.0)
