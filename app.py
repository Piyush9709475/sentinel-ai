"""Sentinel AI's Streamlit security operations dashboard."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

import pandas as pd
import plotly.express as px
import streamlit as st

from agents.registry import (
    AGENTS,
    DEMO_MODE,
    available_permissions,
    credential_issues,
    get_agent_token,
)
from database.audit import AuditStore
from modules.engine import SentinelEngine
from modules.graph import SentinelGraph
from modules.identity import authenticate
from modules.llm_advisor import analyze_request, summarize_activity
from modules.monitoring import build_alerts
from modules.simulator import SCENARIOS


st.set_page_config(page_title="Sentinel AI", page_icon="🛡️", layout="wide")
st.markdown(
    """
    <style>
    :root { --primary-color: #16c6d9; --text-color: #e6edf7; }
    .stApp { background: #07111f; color: #e6edf7; }
    [data-testid="stHeader"] { background: #07111f; }
    [data-testid="stToolbar"], [data-testid="stStatusWidget"] { visibility: hidden; }
    [data-testid="stSidebar"] { background: #0b1727; color: #d7e2f0; border-right: 1px solid #1b2b40; }
    [data-testid="stSidebar"] label,
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] span {
      color: #d7e2f0 !important;
    }
    [data-testid="stWidgetLabel"] p,
    [data-testid="stWidgetLabel"] label { color: #d7e2f0 !important; }
    [data-testid="stMetricLabel"] p { color: #a9bbd0 !important; }
    [data-testid="stMetricValue"] div { color: #f1f5fb !important; }
    [data-testid="stMetric"] { background: #0d1b2d; border: 1px solid #1e324b;
      border-radius: 10px; padding: 14px; }
    div[data-testid="stVerticalBlock"] > div:has(> div.stAlert) { border-radius: 8px; }
    h1, h2, h3 { color: #e6edf7; }
    .stCaption { color: #8ea3bc; }
    </style>
    """,
    unsafe_allow_html=True,
)

store = AuditStore()
engine = SentinelEngine(store=store)
graph = SentinelGraph()

PAGES = [
    "Overview Dashboard",
    "AI Agent Management",
    "Identity & Permissions",
    "Threat Detection",
    "Hybrid AI Engine",
    "Knowledge Graph",
    "Human Approval Center",
    "Security Audit Logs",
    "Attack Simulation",
    "Policy Management",
    "System Settings",
]


def display_result(result: dict) -> None:
    decision = result.get("decision", "UNKNOWN")
    if decision == "ALLOW":
        st.success(f"{decision} — {result.get('reason', '')}")
    elif decision == "BLOCK":
        st.error(f"{decision} — {result.get('reason', '')}")
    else:
        st.warning(f"{decision} — {result.get('reason', '')}")
    st.metric("Risk score", f"{result.get('risk_score', 0):.0f}/100")
    if result.get("simulated_result"):
        st.info(result["simulated_result"])
    factors = result.get("anomaly", {}).get("top_factors", [])
    if factors:
        st.caption("Leading anomaly factors: " + ", ".join(
            f"{item['feature']} ({item['impact']:+.3f})" for item in factors
        ))


@st.fragment(run_every="15s")
def render_overview() -> None:
    st.title("Sentinel AI")
    st.caption("Security control plane for AI agents · simulated environment · telemetry refreshes every 15 seconds")
    logs = store.search_logs(limit=1000)
    approvals = store.pending_approvals()
    total = len(logs)
    blocked = sum(row["decision"] == "BLOCK" for row in logs)
    reviews = sum(row["decision"] == "HUMAN REVIEW" for row in logs)
    allowed = sum(row["decision"] == "ALLOW" for row in logs)
    columns = st.columns(4)
    columns[0].metric("Managed agents", len(AGENTS))
    columns[1].metric("Actions evaluated", total)
    columns[2].metric("Blocked / review", blocked + reviews)
    columns[3].metric("Pending approvals", len(approvals))
    alerts = build_alerts(logs, pending_approvals=len(approvals))
    st.subheader("Active alerts")
    if alerts:
        for alert in alerts:
            st.warning(f"**{alert['severity']} · {alert['title']}** — {alert['detail']}")
    else:
        st.success("No threshold-based alerts in the current monitoring window.")
    if logs:
        data = pd.DataFrame(logs)
        left, right = st.columns([1, 1])
        with left:
            st.subheader("Decision distribution")
            counts = data["decision"].value_counts().rename_axis("Decision").reset_index(name="Count")
            st.plotly_chart(
                px.pie(counts, names="Decision", values="Count", hole=0.55,
                       color="Decision",
                       color_discrete_map={"ALLOW": "#1fc98a", "BLOCK": "#ff5d73",
                                           "HUMAN REVIEW": "#ffb547"}),
                width="stretch",
            )
        with right:
            st.subheader("Recent security events")
            st.dataframe(pd.DataFrame(logs[:8]), width="stretch", hide_index=True)
    else:
        st.info("No actions yet. Try Attack Simulation to populate the audit trail.")
    st.caption(f"Authorized actions: {allowed} · Updated {datetime.now().astimezone():%H:%M:%S %Z}")


def render_agents() -> None:
    st.title("AI Agent Management")
    records = []
    for agent in AGENTS.values():
        records.append({
            "Agent": agent["name"],
            "Identity": agent["id"],
            "Role": agent["role"],
            "Status": "Active",
            "Tools": ", ".join(sorted(agent["tools"])),
            "Resources": ", ".join(sorted(agent["resources"])),
        })
    st.dataframe(pd.DataFrame(records), width="stretch", hide_index=True)
    st.subheader("Agent activity history")
    history = store.search_logs()
    if history:
        agent_id = st.selectbox("Filter agent", ["All"] + list(AGENTS))
        if agent_id != "All":
            history = [row for row in history if row["agent_id"] == agent_id]
        st.dataframe(pd.DataFrame(history), width="stretch", hide_index=True)
    else:
        st.info("No activity recorded yet.")


def render_permissions() -> None:
    st.title("Identity & Permissions")
    if DEMO_MODE:
        st.warning("Demo mode is active. Demo tokens are for local testing only.")
    else:
        issues = credential_issues()
        if issues:
            st.error("Missing or weak secrets: " + ", ".join(issues))
        else:
            st.success("Demo mode is off. All agent and reviewer secrets meet the minimum length.")
    st.dataframe(pd.DataFrame(available_permissions()), width="stretch", hide_index=True)
    st.subheader("Verify an agent identity")
    selected = st.selectbox("Agent", list(AGENTS), format_func=lambda key: AGENTS[key]["name"])
    supplied = st.text_input("Agent token", type="password", key="verify-token")
    if st.button("Verify identity"):
        if authenticate(selected, supplied):
            st.success(f"Authenticated as {AGENTS[selected]['name']} ({AGENTS[selected]['role']}).")
        else:
            st.error("Authentication failed.")


@st.fragment(run_every="15s")
def render_threats() -> None:
    st.title("Threat Detection")
    logs = store.search_logs(limit=1000)
    alerts = build_alerts(logs, pending_approvals=len(store.pending_approvals()))
    if alerts:
        st.subheader("Alert queue")
        st.dataframe(pd.DataFrame(alerts), width="stretch", hide_index=True)
    suspicious = [row for row in logs if row["decision"] != "ALLOW" or row["risk_score"] >= 50]
    st.metric("Flagged events", len(suspicious))
    if logs:
        frame = pd.DataFrame(logs)
        frame["event_time"] = pd.to_datetime(frame["timestamp"], utc=True, errors="coerce")
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        frame = frame[frame["event_time"] >= cutoff]
        if not frame.empty:
            timeline = (
                frame.assign(hour=frame["event_time"].dt.floor("h"))
                .groupby(["hour", "decision"], as_index=False)
                .size()
                .rename(columns={"size": "events"})
            )
            st.subheader("Event timeline · last 24 hours")
            st.plotly_chart(
                px.line(timeline, x="hour", y="events", color="decision", markers=True),
                width="stretch",
            )
    if suspicious:
        frame = pd.DataFrame(suspicious)
        st.plotly_chart(
            px.scatter(frame, x="timestamp", y="risk_score", color="decision",
                       hover_data=["agent_id", "tool", "resource", "reason"],
                       color_discrete_map={"ALLOW": "#1fc98a", "BLOCK": "#ff5d73",
                                           "HUMAN REVIEW": "#ffb547"}),
            width="stretch",
        )
        st.dataframe(frame, width="stretch", hide_index=True)
    else:
        st.success("No suspicious activity has been recorded.")
    with st.expander("Anomaly model and synthetic evaluation"):
        st.json(engine.detector.model_info())
        st.caption("Isolation Forest signals are advisory only; hard deterministic rules take precedence.")


def render_engine() -> None:
    st.title("Hybrid AI Engine")
    st.caption("Rule enforcement → anomaly signal → graph context → optional LLM advisory")
    with st.form("evaluate-action"):
        a, b = st.columns(2)
        with a:
            agent_id = st.selectbox("Agent", list(AGENTS), format_func=lambda key: AGENTS[key]["name"])
            token = st.text_input("Agent token", type="password")
            tool = st.selectbox("Tool", ["read_file", "send_email", "database"])
            action = st.selectbox("Action", ["read", "send", "select", "update", "delete", "drop"])
        with b:
            resource = st.text_input("Resource", value="public/handbook.txt")
            recipient = st.text_input("Email recipient (if sending)")
            frequency = st.number_input("Recent actions per minute", min_value=0, value=1)
            failed = st.number_input("Recent failed attempts", min_value=0, value=0)
            llm_enabled = st.checkbox(
                "Send action details to configured LLM for advisory analysis",
                value=False,
                help="Optional provider receives this request's metadata. It cannot change the decision.",
            )
        submitted = st.form_submit_button("Evaluate and simulate")
    if submitted:
        result = engine.submit(
            agent_id=agent_id,
            token=token,
            tool=tool,
            action=action,
            resource=resource,
            recipient=recipient or None,
            features={"frequency": frequency, "failed_attempts": failed},
        )
        display_result(result)
        advice = analyze_request(result.get("request", {}), result, enabled=llm_enabled)
        st.caption(advice["message"])
    st.subheader("Recent decision trace")
    rows = store.search_logs(limit=10)
    if rows:
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def render_graph() -> None:
    st.title("Knowledge Graph")
    graph_data = graph.snapshot()
    if graph_data["nodes"]:
        nodes = pd.DataFrame(graph_data["nodes"])
        edges = pd.DataFrame(graph_data["edges"])
        st.plotly_chart(
            px.scatter(
                nodes, x="x", y="y", color="kind", text="label", hover_data=["id"],
                title="Agent, tool, resource, and permission relationships",
                color_discrete_sequence=px.colors.qualitative.Bold,
            ).update_traces(textposition="top center").update_layout(
                xaxis={"visible": False}, yaxis={"visible": False}, showlegend=True,
                plot_bgcolor="#07111f", paper_bgcolor="#07111f", font_color="#e6edf7",
            ),
            width="stretch",
        )
        st.caption(f"{len(nodes)} entities · {len(edges)} relationships. Graph risk is advisory only.")
        if not edges.empty:
            st.dataframe(edges, width="stretch", hide_index=True)


def render_approvals() -> None:
    st.title("Human Approval Center")
    previous_result = st.session_state.pop("last_review_result", None)
    if previous_result:
        display_result(previous_result)
    st.caption(
        "Local demo reviewer authentication is enabled."
        if DEMO_MODE else "Reviewer token is loaded from SENTINEL_REVIEWER_TOKEN."
    )
    reviewer_token = st.text_input("Reviewer token", type="password", key="reviewer-token")
    queue = store.pending_approvals()
    st.metric("Pending actions", len(queue))
    for item in queue:
        with st.container(border=True):
            st.subheader(f"{item['agent_id']} · {item['tool']} {item['action']}")
            st.write(f"**Resource:** {item['resource']}  \n**Risk:** {item['risk_score']:.0f}/100")
            st.write(item["reason"])
            choice = st.radio("Decision", ["Approve", "Reject"], key=f"choice-{item['id']}", horizontal=True)
            if st.button("Record reviewer decision", key=f"resolve-{item['id']}"):
                try:
                    result = engine.resolve_approval(
                        item["id"], approved=(choice == "Approve"), reviewer_token=reviewer_token
                    )
                except PermissionError as exc:
                    st.error(str(exc))
                else:
                    st.session_state["last_review_result"] = result
                    st.rerun()
    if not queue:
        st.success("Approval queue is clear.")
    resolved = store.search_logs(limit=100)
    reviewed = [row for row in resolved if row.get("reviewer_decision")]
    if reviewed:
        st.subheader("Reviewer history")
        st.dataframe(pd.DataFrame(reviewed), width="stretch", hide_index=True)


def render_logs() -> None:
    st.title("Security Audit Logs")
    left, right = st.columns(2)
    query = left.text_input("Search agent, action, resource, reason")
    decision = right.selectbox("Decision", ["All", "ALLOW", "BLOCK", "HUMAN REVIEW"])
    rows = store.search_logs(query=query, decision=None if decision == "All" else decision, limit=500)
    st.metric("Matching audit records", len(rows))
    if rows:
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        st.download_button("Download JSON", json.dumps(rows, indent=2), "sentinel-audit.json",
                           mime="application/json")
    else:
        st.info("No matching events.")


def render_simulation() -> None:
    st.title("Attack Simulation")
    st.warning("All tools are simulated. No real email, file, or database operation is performed.")
    selected = st.selectbox("Scenario", list(SCENARIOS), format_func=lambda key: SCENARIOS[key]["title"])
    scenario = SCENARIOS[selected]
    st.write(scenario["description"])
    if st.button("Run safe simulation", type="primary"):
        token = get_agent_token(scenario["agent_id"])
        if not token:
            st.error("Configure this agent's environment token before running the scenario.")
        else:
            result = engine.submit(
                agent_id=scenario["agent_id"],
                token=token,
                tool=scenario["tool"],
                action=scenario["action"],
                resource=scenario["resource"],
                recipient=scenario.get("recipient"),
                features=scenario.get("features", {}),
            )
            display_result(result)
    st.subheader("Scenario coverage")
    st.dataframe(pd.DataFrame([
        {"Scenario": value["title"], "Expected handling": value["expected"]}
        for value in SCENARIOS.values()
    ]), width="stretch", hide_index=True)
    st.caption("Cross-agent pattern is represented by synthetic anomaly features; it does not perform lateral movement.")


def render_settings() -> None:
    st.title("System Settings")
    st.write("Runtime configuration")
    st.metric("Authentication mode", "Demo" if DEMO_MODE else "Environment secrets")
    if not DEMO_MODE and credential_issues():
        st.error("Incomplete secrets: " + ", ".join(credential_issues()))
    st.code(f"SQLite database: {store.db_path}", language="text")
    st.write(f"API request limit: {os.getenv('SENTINEL_RATE_LIMIT_PER_MINUTE', '120')} requests per minute per client")
    st.write(f"LLM advisory: {'configured (advisory only)' if analyze_request({}, {})['configured'] else 'disabled — no API key'}")
    st.write("ML model: Isolation Forest with synthetic normal-behavior training data")
    st.write("Execution mode: simulated tools only")
    st.subheader("Activity summary")
    logs = store.search_logs()
    llm_summary = st.checkbox(
        "Send recent audit metadata to configured LLM for a summary",
        value=False,
        help="Up to 100 audit records are sent to the configured endpoint only after you enable this.",
    )
    summary = summarize_activity(logs, enabled=llm_summary)
    st.info(summary)


def render_policy_management() -> None:
    st.title("Policy Management")
    st.caption(
        "Local demo reviewer authentication is enabled."
        if DEMO_MODE else "Reviewer token is loaded from SENTINEL_REVIEWER_TOKEN."
    )
    st.warning(
        "These settings can only add blocks or review requirements. Built-in hard rules cannot be disabled."
    )
    current = store.get_policy_settings()
    reviewer_token = st.text_input("Reviewer token", type="password", key="policy-reviewer")
    with st.form("policy-settings"):
        block_resources = st.text_area(
            "Additional blocked resource patterns (one glob per line)",
            "\n".join(current["extra_block_resource_patterns"]),
        )
        review_resources = st.text_area(
            "Resources that always require human review (one glob per line)",
            "\n".join(current["extra_review_resource_patterns"]),
        )
        block_recipients = st.text_area(
            "Additional blocked email recipient patterns (one glob per line)",
            "\n".join(current["extra_block_recipient_patterns"]),
        )
        submitted = st.form_submit_button("Save additive policy rules")
    if submitted:
        proposed = {
            "extra_block_resource_patterns": block_resources.splitlines(),
            "extra_review_resource_patterns": review_resources.splitlines(),
            "extra_block_recipient_patterns": block_recipients.splitlines(),
        }
        try:
            engine.update_policy_settings(proposed, reviewer_token)
        except PermissionError as exc:
            st.error(str(exc))
        except ValueError as exc:
            st.error(str(exc))
        else:
            st.success("Additional policy rules saved and recorded in policy history.")
            st.rerun()
    st.subheader("Immutable built-in rules")
    st.markdown(
        "- Invalid identities and unauthorized tool/resource access are blocked.\n"
        "- Path traversal and absolute resource paths are blocked.\n"
        "- Unapproved email recipients and confidential transfers are blocked.\n"
        "- Database DELETE, DROP, and TRUNCATE are blocked; other mutations require review."
    )
    history = store.policy_change_history()
    if history:
        st.subheader("Policy change history")
        st.dataframe(pd.DataFrame(history), width="stretch", hide_index=True)


renderers = {
    "Overview Dashboard": render_overview,
    "AI Agent Management": render_agents,
    "Identity & Permissions": render_permissions,
    "Threat Detection": render_threats,
    "Hybrid AI Engine": render_engine,
    "Knowledge Graph": render_graph,
    "Human Approval Center": render_approvals,
    "Security Audit Logs": render_logs,
    "Attack Simulation": render_simulation,
    "Policy Management": render_policy_management,
    "System Settings": render_settings,
}

page = st.sidebar.radio("Navigation", PAGES)
st.sidebar.markdown("---")
st.sidebar.caption("Sentinel AI · local demo")
renderers[page]()
