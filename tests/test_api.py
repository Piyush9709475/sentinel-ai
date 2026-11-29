from __future__ import annotations

import asyncio

import httpx
import pytest

import database.audit as audit_module
from database.audit import AuditStore
from modules.engine import SentinelEngine


@pytest.fixture
def api_module(tmp_path, monkeypatch):
    database_path = tmp_path / "api.sqlite3"
    monkeypatch.setattr(audit_module, "DEFAULT_DB_PATH", database_path)
    import api

    store = AuditStore(database_path)
    monkeypatch.setattr(api, "store", store)
    monkeypatch.setattr(api, "engine", SentinelEngine(store=store))
    monkeypatch.setattr(api, "_rate_limit", 120)
    monkeypatch.setattr(api, "_request_windows", {})
    return api


def test_admin_routes_require_reviewer_and_additive_policy_is_enforced(api_module):
    async def verify():
        transport = httpx.ASGITransport(app=api_module.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/policies")).status_code == 422
            headers = {"X-Reviewer-Token": "sentinel-review-demo"}
            assert (await client.get("/policies", headers=headers)).status_code == 200
            update = await client.put("/policies", json={
                "reviewer_token": "sentinel-review-demo",
                "extra_block_resource_patterns": ["public/private*"],
                "extra_review_resource_patterns": [],
                "extra_block_recipient_patterns": [],
            })
            assert update.status_code == 200
            action = await client.post("/actions/evaluate", json={
                "agent_id": "document-assistant", "token": "demo-doc-token",
                "tool": "read_file", "action": "read", "resource": "public/private.txt",
            })
            assert action.json()["decision"] == "BLOCK"
            assert (await client.get("/logs")).status_code == 422
            assert (await client.get("/logs", headers=headers)).status_code == 200

    asyncio.run(verify())


def test_api_approval_flow(api_module):
    async def verify():
        transport = httpx.ASGITransport(app=api_module.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            request = await client.post("/actions/evaluate", json={
                "agent_id": "database-assistant", "token": "demo-db-token",
                "tool": "database", "action": "update", "resource": "analytics.customers",
            })
            assert request.json()["decision"] == "HUMAN REVIEW"
            approval = await client.post(
                f"/approvals/{request.json()['approval_id']}/decision",
                json={"reviewer_token": "sentinel-review-demo", "approved": True},
            )
            assert approval.status_code == 200
            assert approval.json()["decision"] == "ALLOW"
            assert "simulated_result" in approval.json()

    asyncio.run(verify())


def test_api_rate_limit_applies_per_client_but_not_to_health(api_module, monkeypatch):
    monkeypatch.setattr(api_module, "_rate_limit", 2)

    async def verify():
        transport = httpx.ASGITransport(
            app=api_module.app, client=("198.51.100.25", 54321)
        )
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/health")).status_code == 200
            assert (await client.get("/policies")).status_code == 422
            headers = {"X-Reviewer-Token": "sentinel-review-demo"}
            assert (await client.get("/policies", headers=headers)).status_code == 200
            limited = await client.get("/policies", headers=headers)
            assert limited.status_code == 429
            assert limited.headers["retry-after"] == "60"

    asyncio.run(verify())
