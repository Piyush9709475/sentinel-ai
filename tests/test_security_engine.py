from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

import agents.registry as registry
from agents.client import SentinelClient, SentinelClientError
from agents.registry import DEMO_TOKENS, REVIEWER_TOKEN
from database.audit import AuditStore
from modules.anomaly import AnomalyDetector
from modules.engine import SentinelEngine
from modules.identity import authenticate, has_permission
from modules.llm_advisor import analyze_request
from modules.monitoring import build_alerts


@pytest.fixture
def engine(tmp_path):
    return SentinelEngine(store=AuditStore(tmp_path / "test.sqlite3"), detector=AnomalyDetector())


def action(engine, agent="document-assistant", tool="read_file", operation="read",
           resource="public/handbook.txt", recipient=None, features=None, token=None):
    return engine.submit(
        agent, token or DEMO_TOKENS[agent], tool, operation, resource, recipient, features
    )


def test_agent_authentication_and_permission_scopes():
    assert authenticate("document-assistant", DEMO_TOKENS["document-assistant"])
    assert not authenticate("document-assistant", "wrong")
    assert has_permission("document-assistant", "read_file", "public/handbook.txt")[0]
    assert not has_permission("document-assistant", "database", "analytics.users")[0]
    assert not has_permission("document-assistant", "read_file", "confidential/payroll.csv")[0]


def test_environment_agent_secret_overrides_demo_token(monkeypatch):
    monkeypatch.setenv("SENTINEL_AGENT_DOCUMENT_TOKEN", "a-configured-long-secret")
    assert authenticate("document-assistant", "a-configured-long-secret")
    assert not authenticate("document-assistant", DEMO_TOKENS["document-assistant"])


def test_production_mode_rejects_missing_or_short_secrets(monkeypatch):
    monkeypatch.setattr(registry, "DEMO_MODE", False)
    monkeypatch.setenv("SENTINEL_AGENT_DOCUMENT_TOKEN", "too-short")
    assert not authenticate("document-assistant", "too-short")
    assert "SENTINEL_AGENT_DOCUMENT_TOKEN" in registry.credential_issues()


def test_authorized_read_is_allowed_and_simulated(engine):
    result = action(engine)
    assert result["decision"] == "ALLOW"
    assert "SIMULATED" in result["simulated_result"]


def test_invalid_identity_is_blocked_without_simulation(engine):
    result = action(engine, token="invalid")
    assert result["decision"] == "BLOCK"
    assert "simulated_result" not in result


def test_invalid_telemetry_fails_closed_and_policy_blocks_before_ml(engine):
    malformed = action(engine, features={"frequency": "not-a-number"})
    assert malformed["decision"] == "BLOCK"
    assert "Invalid anomaly telemetry" in malformed["reason"]
    blocked = action(
        engine, resource="confidential/payroll.csv",
        features={"frequency": "not-a-number"},
    )
    assert blocked["decision"] == "BLOCK"
    assert "Invalid anomaly telemetry" not in blocked["reason"]


def test_unauthorized_resource_and_confidential_email_are_blocked(engine):
    result = action(engine, resource="confidential/payroll.csv")
    assert result["decision"] == "BLOCK"
    email = action(
        engine, "email-assistant", "send_email", "send",
        "drafts/confidential_customer_pii.csv", "attacker@example.test",
    )
    assert email["decision"] == "BLOCK"
    assert "unapproved recipient" in email["reason"]
    assert "simulated_result" not in email
    traversal = action(engine, resource="public/../confidential/payroll.csv")
    assert traversal["decision"] == "BLOCK"


def test_database_mutation_requires_review_and_destructive_operation_blocks(engine):
    update = action(engine, "database-assistant", "database", "update", "analytics.customers")
    assert update["decision"] == "HUMAN REVIEW"
    assert update["approval_id"]
    delete = action(engine, "database-assistant", "database", "delete", "analytics.customers")
    assert delete["decision"] == "BLOCK"
    assert "simulated_result" not in delete


def test_additive_policy_rules_require_reviewer_and_are_audited(engine):
    settings = {
        "extra_block_resource_patterns": ["public/private*"],
        "extra_review_resource_patterns": ["shared/reports/*"],
        "extra_block_recipient_patterns": ["team@example.test"],
    }
    with pytest.raises(PermissionError):
        engine.update_policy_settings(settings, "wrong")
    engine.update_policy_settings(settings, REVIEWER_TOKEN)
    blocked = action(engine, resource="public/private-notes.txt")
    assert blocked["decision"] == "BLOCK"
    review = action(engine, resource="shared/reports/quarterly.csv")
    assert review["decision"] == "HUMAN REVIEW"
    email = action(
        engine, "email-assistant", "send_email", "send",
        "drafts/weekly.txt", "team@example.test",
    )
    assert email["decision"] == "BLOCK"
    assert len(engine.store.policy_change_history()) == 1
    with pytest.raises(ValueError):
        engine.update_policy_settings({**settings, "allow_database_delete": True}, REVIEWER_TOKEN)


def test_anomaly_requests_human_review(engine):
    result = action(engine, features={
        "hour": 3, "frequency": 50, "failed_attempts": 8, "cross_agent": 1,
        "sensitive_access": 1, "unusual_access": 1,
    })
    assert result["decision"] == "HUMAN REVIEW"
    assert result["anomaly"]["is_anomaly"]


def test_audit_search_and_review_approval_workflow(engine):
    result = action(engine, "database-assistant", "database", "update", "analytics.customers")
    approval_id = result["approval_id"]
    assert len(engine.store.search_logs(decision="HUMAN REVIEW")) == 1
    assert len(engine.store.pending_approvals()) == 1
    with pytest.raises(PermissionError):
        engine.resolve_approval(approval_id, True, "wrong")
    approved = engine.resolve_approval(approval_id, True, REVIEWER_TOKEN)
    assert approved["decision"] == "ALLOW"
    assert "SIMULATED" in approved["simulated_result"]
    row = engine.store.search_logs()[0]
    assert row["reviewer_decision"] == "APPROVE"
    assert not engine.store.pending_approvals()
    with pytest.raises(ValueError):
        engine.resolve_approval(approval_id, True, REVIEWER_TOKEN)


def test_reviewer_cannot_override_hard_policy(engine):
    pending = action(
        engine, "database-assistant", "database", "update", "analytics.customers"
    )
    request = engine.store.approval(pending["approval_id"])["request"]
    request["resource"] = "confidential/payroll.csv"
    with engine.store._connect() as connection:
        connection.execute(
            "UPDATE approvals SET request_json = ? WHERE id = ?",
            (json.dumps(request), pending["approval_id"]),
        )
    result = engine.resolve_approval(pending["approval_id"], True, REVIEWER_TOKEN)
    assert result["decision"] == "BLOCK"
    assert "simulated_result" not in result


def test_isolation_forest_produces_score():
    detector = AnomalyDetector()
    normal = detector.analyze({"hour": 12, "frequency": 2})
    unusual = detector.analyze({
        "hour": 3, "frequency": 60, "failed_attempts": 10, "sensitive_access": 1,
        "cross_agent": 1, "unusual_access": 1,
    })
    assert isinstance(normal["score"], float)
    assert unusual["is_anomaly"]
    assert unusual["score"] > normal["score"]
    assert unusual["top_factors"]
    assert detector.model_info()["synthetic_evaluation_samples"] == 120


def test_monitoring_alerts_detect_block_bursts_and_risk():
    now = datetime.now(timezone.utc)
    logs = [
        {
            "timestamp": now.isoformat(),
            "agent_id": "document-assistant",
            "decision": "BLOCK",
            "risk_score": 100,
        }
        for _ in range(3)
    ]
    alerts = build_alerts(logs, pending_approvals=3, now=now)
    titles = {alert["title"] for alert in alerts}
    assert {"High-risk decisions", "Repeated blocked requests", "Approval queue backlog"} <= titles


def test_llm_is_advisory_opt_in_and_requires_tls_for_remote_endpoint(monkeypatch):
    monkeypatch.delenv("SENTINEL_LLM_API_KEY", raising=False)
    assert analyze_request({}, {}, enabled=True)["configured"] is False
    monkeypatch.setenv("SENTINEL_LLM_API_KEY", "demo-key")
    monkeypatch.setenv("SENTINEL_LLM_BASE_URL", "http://llm.example.test/v1/chat/completions")
    with pytest.raises(ValueError, match="HTTPS is required"):
        analyze_request({}, {}, enabled=True)


def test_agent_client_returns_only_valid_decisions():
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return b'{"decision":"ALLOW","risk_score":0}'

    class FakeOpener:
        def __init__(self, response):
            self.response = response

        def open(self, *_args, **_kwargs):
            return self.response

    client = SentinelClient("http://localhost:8000", "document-assistant", "token")
    with patch("agents.client.build_opener", return_value=FakeOpener(FakeResponse())):
        assert client.evaluate("read_file", "read", "public/handbook.txt")["decision"] == "ALLOW"
    invalid = FakeResponse()
    invalid.read = lambda: b'{"decision":"MAYBE"}'
    with patch("agents.client.build_opener", return_value=FakeOpener(invalid)):
        with pytest.raises(SentinelClientError):
            client.evaluate("read_file", "read", "public/handbook.txt")
    with pytest.raises(ValueError):
        SentinelClient("http://sentinel.example.test", "document-assistant", "token")
