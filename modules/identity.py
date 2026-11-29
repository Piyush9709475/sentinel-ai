"""Authentication and permission checks for simulated agents."""

from __future__ import annotations

from fnmatch import fnmatchcase
import hmac

from agents.registry import AGENTS, get_agent_token


def authenticate(agent_id: str, token: str | None) -> bool:
    expected = get_agent_token(agent_id)
    return bool(expected and isinstance(token, str) and hmac.compare_digest(expected, token))


def has_permission(agent_id: str, tool: str, resource: str) -> tuple[bool, str]:
    agent = AGENTS.get(agent_id)
    if not agent:
        return False, "Unknown agent identity."
    if tool not in agent["tools"]:
        return False, f"Role {agent['role']} is not authorized to use tool '{tool}'."
    if not any(fnmatchcase(resource, pattern) for pattern in agent["resources"]):
        return False, f"Resource '{resource}' is outside this agent's permitted scope."
    return True, "Agent, tool, and resource permissions verified."


def recipient_allowed(agent_id: str, recipient: str | None) -> bool:
    agent = AGENTS.get(agent_id)
    return bool(agent and recipient and recipient.lower() in {
        value.lower() for value in agent["recipients"]
    })
