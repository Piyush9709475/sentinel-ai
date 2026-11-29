"""Hybrid decision engine; only an ALLOW decision reaches a simulated tool."""

from __future__ import annotations

from typing import Any

from agents.registry import authenticate_reviewer
from database.audit import AuditStore
from modules.anomaly import AnomalyDetector
from modules.graph import SentinelGraph
from modules.identity import authenticate, has_permission
from modules.policy import evaluate_policy
from modules.simulator import execute_simulated


class SentinelEngine:
    def __init__(self, store: AuditStore | None = None,
                 detector: AnomalyDetector | None = None,
                 graph: SentinelGraph | None = None) -> None:
        self.store = store or AuditStore()
        self.detector = detector or AnomalyDetector()
        self.graph = graph or SentinelGraph()

    def submit(self, agent_id: str, token: str, tool: str, action: str, resource: str,
               recipient: str | None = None, features: dict | None = None) -> dict[str, Any]:
        request = {
            "agent_id": agent_id, "tool": tool, "action": action,
            "resource": resource, "recipient": recipient, "features": features or {},
        }
        if not authenticate(agent_id, token):
            return self._record(request, "BLOCK", 100.0, "Invalid agent identity or token.")
        return self._evaluate_authenticated(request, create_approval=True)

    def _evaluate_authenticated(self, request: dict, create_approval: bool) -> dict[str, Any]:
        permitted, permission_reason = has_permission(
            request["agent_id"], request["tool"], request["resource"]
        )
        policy = evaluate_policy(
            request["agent_id"], request["tool"], request["action"],
            request["resource"], request.get("recipient"),
            additional_rules=self.store.get_policy_settings(),
        )
        if not permitted or policy.decision == "BLOCK":
            reason = policy.reason if policy.decision == "BLOCK" else permission_reason
            return self._record(request, "BLOCK", 100.0, reason)

        features = dict(request.get("features") or {})
        try:
            features["frequency"] = max(
                float(features.get("frequency", 0)),
                float(self.store.recent_action_count(request["agent_id"])),
            )
            anomaly = self.detector.analyze(features)
        except (TypeError, ValueError, OverflowError) as exc:
            return self._record(
                request, "BLOCK", 100.0, f"Invalid anomaly telemetry: {exc}"
            )
        graph_risk, graph_reason = self.graph.risk_signal(features)
        risk = max(policy.risk_score, float(anomaly["score"]), graph_risk)

        if policy.decision == "HUMAN REVIEW":
            decision = "HUMAN REVIEW"
            reason = policy.reason
        elif anomaly["is_anomaly"] or graph_risk >= 60 or risk >= 70:
            decision = "HUMAN REVIEW"
            reason = "Anomaly or graph risk requires human review. " + str(anomaly["explanation"])
            if graph_risk:
                reason += " " + graph_reason
        else:
            decision = "ALLOW"
            reason = "Identity and hard security rules passed; advisory risk is below review threshold."

        result = self._record(request, decision, risk, reason)
        result["anomaly"] = anomaly
        result["graph_risk"] = graph_risk
        if decision == "HUMAN REVIEW" and create_approval:
            result["approval_id"] = self.store.queue_approval(result["log_id"], request)
        if decision == "ALLOW":
            result["simulated_result"] = execute_simulated(
                request["tool"], request["action"], request["resource"], request.get("recipient")
            )
        return result

    def _record(self, request: dict, decision: str, risk: float, reason: str) -> dict[str, Any]:
        log_id = self.store.log_action(request, decision, risk, reason)
        self.graph.record_action(request.get("agent_id", "unknown"), request.get("tool", "unknown"),
                                 request.get("resource", "unknown"), decision)
        return {
            "log_id": log_id, "decision": decision, "risk_score": round(float(risk), 2),
            "reason": reason, "request": request,
        }

    def resolve_approval(self, approval_id: int, approved: bool, reviewer_token: str) -> dict[str, Any]:
        if not authenticate_reviewer(reviewer_token):
            raise PermissionError("Reviewer authentication failed.")
        approval = self.store.approval(approval_id)
        if approval is None:
            raise KeyError(f"Approval {approval_id} was not found.")
        if approval["status"] != "PENDING":
            raise ValueError("This approval has already been resolved.")
        request = approval["request"]
        if not approved:
            reason = "Rejected by authorized human reviewer."
            self.store.resolve_approval(
                approval_id, False, "authenticated-reviewer", "BLOCK", reason,
                approval["risk_score"]
            )
            return {"decision": "BLOCK", "risk_score": approval["risk_score"], "reason": reason}

        permitted, permission_reason = has_permission(
            request["agent_id"], request["tool"], request["resource"]
        )
        policy = evaluate_policy(
            request["agent_id"], request["tool"], request["action"],
            request["resource"], request.get("recipient"),
            additional_rules=self.store.get_policy_settings(),
        )
        if not permitted or policy.decision == "BLOCK":
            reason = policy.reason if policy.decision == "BLOCK" else permission_reason
            self.store.resolve_approval(
                approval_id, False, "authenticated-reviewer", "BLOCK", reason, 100.0
            )
            return {"decision": "BLOCK", "risk_score": 100.0, "reason": reason}

        reason = "Approved by authorized human reviewer; hard security rules re-checked."
        self.store.resolve_approval(
            approval_id, True, "authenticated-reviewer", "ALLOW", reason,
            approval["risk_score"]
        )
        return {
            "decision": "ALLOW", "risk_score": approval["risk_score"], "reason": reason,
            "log_id": approval["log_id"],
            "simulated_result": execute_simulated(
                request["tool"], request["action"], request["resource"], request.get("recipient")
            ),
        }

    def update_policy_settings(self, settings: dict, reviewer_token: str) -> dict:
        if not authenticate_reviewer(reviewer_token):
            raise PermissionError("Reviewer authentication failed.")
        self.store.update_policy_settings(settings, actor="authenticated-reviewer")
        return {
            "settings": self.store.get_policy_settings(),
            "history": self.store.policy_change_history(limit=1),
        }
