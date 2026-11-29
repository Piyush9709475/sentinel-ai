"""Alert and event-window summaries derived from the durable audit log."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any


def _parse_timestamp(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def build_alerts(
    logs: list[dict[str, Any]],
    pending_approvals: int = 0,
    now: datetime | None = None,
) -> list[dict[str, str | int]]:
    current = now or datetime.now(timezone.utc)
    current = (
        current.replace(tzinfo=timezone.utc)
        if current.tzinfo is None else current.astimezone(timezone.utc)
    )
    recent = []
    high_risk = 0
    for row in logs:
        timestamp = _parse_timestamp(row.get("timestamp"))
        if timestamp and timedelta(0) <= current - timestamp <= timedelta(hours=24):
            recent.append(row)
            high_risk += int(float(row.get("risk_score", 0)) >= 90)

    alerts: list[dict[str, str | int]] = []
    if high_risk:
        alerts.append({
            "severity": "HIGH",
            "title": "High-risk decisions",
            "detail": f"{high_risk} event(s) scored 90 or higher in the last 24 hours.",
            "count": high_risk,
        })

    burst_cutoff = current - timedelta(minutes=5)
    blocked_by_agent: Counter[str] = Counter()
    for row in recent:
        timestamp = _parse_timestamp(row.get("timestamp"))
        if timestamp and timestamp >= burst_cutoff and row.get("decision") == "BLOCK":
            blocked_by_agent[str(row.get("agent_id", "unknown"))] += 1
    for agent_id, count in blocked_by_agent.items():
        if count >= 3:
            alerts.append({
                "severity": "MEDIUM",
                "title": "Repeated blocked requests",
                "detail": f"{agent_id} generated {count} blocked requests in five minutes.",
                "count": count,
            })

    if pending_approvals >= 3:
        alerts.append({
            "severity": "MEDIUM",
            "title": "Approval queue backlog",
            "detail": f"{pending_approvals} actions are waiting for human review.",
            "count": pending_approvals,
        })
    return alerts
