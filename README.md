# Sentinel AI

**Live demo:** [Open the dashboard](https://sentinel-ai-piyush.streamlit.app/) · [Source repository](https://github.com/Piyush9709475/sentinel-ai)

Sentinel AI is a local security control plane for simulated AI-agent tool requests. It combines identity, least-privilege permissions, deterministic policy, synthetic Isolation Forest scoring, graph context, human approvals, and SQLite audit history.

> **Prototype notice:** This is a demonstration, not a production security boundary. The ML evaluation uses synthetic data. All tools remain simulated: no real email is sent, file is read, or database is modified.

## What’s included

- Document, Email, and Database Assistant identities with tool/resource grants.
- Demo credentials for local development and environment-based credentials for controlled deployments.
- Immutable built-in block/review rules plus reviewer-managed **additive restrictions** with change history. Custom policy can add blocks or reviews; it cannot disable hard rules.
- Isolation Forest anomaly scores with counterfactual feature factors and a synthetic-only model evaluation metric.
- Repeated-block, high-risk, and approval-backlog alerts plus a 24-hour event timeline.
- Authenticated approval, policy-management, and audit-log API endpoints; basic per-client rate limiting and security headers.
- `SentinelClient`, a standard-library client for integrating agents with the API.
- Docker and Compose deployment files, with localhost-only published ports by default.

## Local setup

Use Python 3.10+ from the `SentinelAI` directory. The project does not remove or modify an existing virtual environment.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Run the dashboard:

```powershell
streamlit run app.py
```

Run the API in a second terminal:

```powershell
uvicorn api:app --reload
```

Dashboard: `http://localhost:8501` · API: `http://127.0.0.1:8000` · Demo API docs: `http://127.0.0.1:8000/docs`.

### Demo credentials

| Principal | Local demo token |
|---|---|
| Document Assistant | `demo-doc-token` |
| Email Assistant | `demo-email-token` |
| Database Assistant | `demo-db-token` |
| Human reviewer | `sentinel-review-demo` |

Demo mode is on by default for local development. These published tokens are not secrets; never expose demo mode to an untrusted network.

## Environment-based credentials

Set `SENTINEL_DEMO_MODE=false` and provide every identity secret before using outside a local demo:

| Environment variable | Purpose |
|---|---|
| `SENTINEL_AGENT_DOCUMENT_TOKEN` | Document Assistant API token |
| `SENTINEL_AGENT_EMAIL_TOKEN` | Email Assistant API token |
| `SENTINEL_AGENT_DATABASE_TOKEN` | Database Assistant API token |
| `SENTINEL_REVIEWER_TOKEN` | Human reviewer/admin token |
| `SENTINEL_DB_PATH` | Optional SQLite path; defaults to `data/sentinel.db` |
| `SENTINEL_RATE_LIMIT_PER_MINUTE` | API request limit per client; defaults to 120 |

Copy `.env.example` to `.env` for Compose configuration and replace blank values with strong random secrets. In PowerShell, generate a random value with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

When demo mode is off and an agent secret is missing, that identity fails closed. FastAPI docs are disabled by default outside demo mode. The dashboard itself does not provide production user authentication; keep it private behind an authenticated reverse proxy before any broader deployment. The in-memory API limiter is a basic safeguard, not a distributed rate limiter or WAF.

## API examples

Evaluate an action:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/actions/evaluate `
  -ContentType 'application/json' `
  -Body '{"agent_id":"document-assistant","token":"demo-doc-token","tool":"read_file","action":"read","resource":"public/handbook.txt"}'
```

Administrative routes (`/approvals`, `/policies`, and `/logs`) require the reviewer token in the `X-Reviewer-Token` header. Policy updates require the reviewer token in the request body. Built-in hard rules are not editable.

An agent can use the SDK client:

```python
from agents.client import SentinelClient

sentinel = SentinelClient("http://127.0.0.1:8000", "document-assistant", "demo-doc-token")
decision = sentinel.evaluate("read_file", "read", "public/handbook.txt")
if decision["decision"] == "ALLOW":
    print(decision["simulated_result"])
```

The client returns Sentinel’s decision; the simulated result is created only on the server after authorization.

## Policy management

Use the **Policy Management** dashboard page or `PUT /policies` to add:

- resource glob patterns to block;
- resource glob patterns that require human review;
- recipient glob patterns to block.

Every change requires reviewer authentication and is recorded in policy history. These settings are restrictive by design; authentication, resource scopes, path checks, confidential-transfer blocks, and dangerous database-operation blocks remain enforced.

## Optional LLM advisory

LLM analysis is disabled unless `SENTINEL_LLM_API_KEY` is configured **and** the user explicitly enables analysis in the UI. Optional `SENTINEL_LLM_BASE_URL` and `SENTINEL_LLM_MODEL` select an OpenAI-compatible chat-completions endpoint/model. Enabling it sends the displayed action metadata or recent audit metadata to that endpoint. LLM output is advisory only and cannot authorize or execute an action. No LLM network requests are made without explicit opt-in.

## Docker Compose

```powershell
Copy-Item .env.example .env
# Edit .env. Keep demo mode for a local-only demo, or set it to false and use strong secrets.
docker compose up --build
```

Compose runs the API and dashboard as non-root containers, shares a persistent SQLite volume, uses read-only container filesystems, and publishes ports only on `127.0.0.1`. The dashboard has no built-in human login; do not change the port binding to a public interface without adding an authenticated proxy and reviewing the deployment.

## Data and tests

SQLite is created at first run. It stores action audit events, pending approvals, additive policy settings, and policy-change history. Agent/reviewer tokens are not stored in action or approval records.

Run tests:

```powershell
pytest -q
```

Tests cover identity, permissions, policy blocks, allow/review decisions, anomaly explainability, monitoring alerts, audit and approval workflows, policy changes, and the agent client. No production-grade model accuracy or security guarantee is implied.