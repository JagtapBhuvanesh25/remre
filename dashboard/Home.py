"""
AACF Streamlit Dashboard — Home Page.
Displays session list, aggregate metrics, and system health at a glance.
"""

import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

import pandas as pd
import plotly.graph_objects as go
import requests
import streamlit as st

# ─── Config ───────────────────────────────────────────────────────────────────
API_URL = os.getenv("AACF_DASHBOARD_API_URL", "http://localhost:8000")
API_KEY = os.getenv("AACF_API_KEY", "change-me-dev-key")
POLL_INTERVAL = int(os.getenv("AACF_DASHBOARD_POLL_INTERVAL_SECONDS", "3"))
HEADERS = {"Authorization": f"Bearer {API_KEY}"}

# ─── Page Config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="AACF — Adaptive AI Containment Framework",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Custom CSS ───────────────────────────────────────────────────────────────
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }

    .main { background: #0a0e1a; }

    .metric-card {
        background: linear-gradient(135deg, #1a1f2e 0%, #12172b 100%);
        border: 1px solid rgba(99, 179, 237, 0.15);
        border-radius: 12px;
        padding: 20px;
        text-align: center;
        box-shadow: 0 4px 24px rgba(0,0,0,0.4);
        transition: transform 0.2s;
    }
    .metric-card:hover { transform: translateY(-2px); }
    .metric-value { font-size: 2.4rem; font-weight: 700; color: #63b3ed; }
    .metric-label { font-size: 0.85rem; color: #8892b0; margin-top: 4px; }

    .tier-badge-0 { background: #22543d; color: #68d391; padding: 4px 12px; border-radius: 20px; font-weight: 600; }
    .tier-badge-1 { background: #5c4200; color: #f6e05e; padding: 4px 12px; border-radius: 20px; font-weight: 600; }
    .tier-badge-2 { background: #5a2d00; color: #f6ad55; padding: 4px 12px; border-radius: 20px; font-weight: 600; }
    .tier-badge-3 { background: #5a1a1a; color: #fc8181; padding: 4px 12px; border-radius: 20px; font-weight: 600; }
    .tier-badge-4 { background: #1a0530; color: #d6bcfa; padding: 4px 12px; border-radius: 20px; font-weight: 600; animation: pulse 1s infinite; }

    @keyframes pulse {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.6; }
    }

    .stDataFrame { border-radius: 10px; }
    .alert-box {
        background: linear-gradient(90deg, #2d1b4e 0%, #1a0530 100%);
        border-left: 4px solid #9f7aea;
        padding: 12px 20px;
        border-radius: 8px;
        margin: 8px 0;
    }
    .header-glow {
        text-shadow: 0 0 20px rgba(99, 179, 237, 0.5);
    }
</style>
""", unsafe_allow_html=True)


# ─── Helper Functions ─────────────────────────────────────────────────────────

def api_get(endpoint: str, params: dict = None) -> Optional[Any]:
    """Safe API GET with error handling."""
    try:
        resp = requests.get(f"{API_URL}{endpoint}", headers=HEADERS, params=params, timeout=5)
        if resp.status_code == 200:
            return resp.json()
    except Exception as exc:
        st.sidebar.error(f"API error: {exc}")
    return None


def tier_badge(tier: Optional[int]) -> str:
    """Return HTML badge for a tier value."""
    if tier is None:
        return '<span class="tier-badge-0">?</span>'
    labels = {0: "T0 Full", 1: "T1 NoNet", 2: "T2 ReadOnly", 3: "T3 Introspect", 4: "⚠ T4 BLOCKED"}
    label = labels.get(tier, f"T{tier}")
    return f'<span class="tier-badge-{min(tier,4)}">{label}</span>'


def risk_color(score: float) -> str:
    """Return a color for a risk score."""
    if score < 20:
        return "#68d391"
    elif score < 40:
        return "#f6e05e"
    elif score < 60:
        return "#f6ad55"
    elif score < 80:
        return "#fc8181"
    return "#d6bcfa"


def risk_gauge(score: float) -> go.Figure:
    """Create a risk score gauge chart."""
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        domain={"x": [0, 1], "y": [0, 1]},
        title={"text": "Risk Score Rt", "font": {"color": "#8892b0", "size": 14}},
        number={"font": {"color": risk_color(score), "size": 32}},
        gauge={
            "axis": {"range": [0, 100], "tickcolor": "#4a5568", "tickwidth": 1},
            "bar": {"color": risk_color(score), "thickness": 0.35},
            "bgcolor": "#1a1f2e",
            "borderwidth": 0,
            "steps": [
                {"range": [0, 20], "color": "#1a2e1a"},
                {"range": [20, 40], "color": "#2e2a0e"},
                {"range": [40, 60], "color": "#2e1e0e"},
                {"range": [60, 80], "color": "#2e1010"},
                {"range": [80, 100], "color": "#1a0530"},
            ],
            "threshold": {
                "line": {"color": "white", "width": 2},
                "thickness": 0.75,
                "value": score,
            },
        },
    ))
    fig.update_layout(
        height=200,
        margin=dict(l=10, r=10, t=30, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": "#8892b0"},
    )
    return fig


# ─── Sidebar ──────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🛡️ AACF Controls")

    # Health status
    health = api_get("/health")
    if health:
        status = health.get("status", "unknown")
        color = "🟢" if status == "healthy" else "🟡"
        st.markdown(f"**API Status:** {color} {status.title()}")
        db_status = health.get("checks", {}).get("database", {}).get("status", "?")
        docker_status = health.get("checks", {}).get("container_pool", {}).get("status", "?")
        st.markdown(f"**DB:** `{db_status}` | **Docker:** `{docker_status}`")
    else:
        st.error("⛔ API unreachable — is the server running?")

    st.markdown("---")
    st.markdown("**Quick Actions**")
    if st.button("🔄 Refresh Data"):
        st.rerun()

    auto_refresh = st.checkbox("⚡ Auto-refresh (3s)", value=False)

    st.markdown("---")
    st.markdown("**Navigation**")
    st.page_link("Home.py", label="🏠 Home", icon="🏠")
    st.page_link("pages/1_Live_Session.py", label="📡 Live Monitor")
    st.page_link("pages/2_Audit_Explorer.py", label="🔐 Audit Chain")
    st.page_link("pages/3_Threat_Alerts.py", label="🚨 Threat Alerts")
    st.page_link("pages/4_Metrics.py", label="📊 Evaluation Metrics")

    st.markdown("---")
    st.markdown(
        '<div style="color:#4a5568;font-size:0.75rem;">AACF v1.0.0 · BE Research Project<br>'
        'IEEE AI Security</div>',
        unsafe_allow_html=True
    )

# ─── Main Content ─────────────────────────────────────────────────────────────
st.markdown(
    '<h1 class="header-glow">🛡️ Adaptive AI Containment Framework</h1>',
    unsafe_allow_html=True
)
st.markdown(
    "**Dynamic Risk Scoring & Behavior-Based Permission Control for Autonomous LLM Agents**",
)

st.markdown("---")

# Fetch data
sessions = api_get("/sessions") or []
metrics = api_get("/metrics/summary") or {}
alerts = api_get("/alerts/deception") or []

# ─── Top KPI Metrics ──────────────────────────────────────────────────────────
col1, col2, col3, col4, col5 = st.columns(5)

with col1:
    st.markdown(
        f'<div class="metric-card"><div class="metric-value">{len(sessions)}</div>'
        '<div class="metric-label">Total Sessions</div></div>',
        unsafe_allow_html=True
    )
with col2:
    active = sum(1 for s in sessions if s.get("status") == "active")
    st.markdown(
        f'<div class="metric-card"><div class="metric-value" style="color:#68d391">{active}</div>'
        '<div class="metric-label">Active Sessions</div></div>',
        unsafe_allow_html=True
    )
with col3:
    t4_sessions = sum(1 for s in sessions if s.get("tier") == 4)
    color = "#d6bcfa" if t4_sessions > 0 else "#68d391"
    st.markdown(
        f'<div class="metric-card"><div class="metric-value" style="color:{color}">{t4_sessions}</div>'
        '<div class="metric-label">Tier 4 Escalated</div></div>',
        unsafe_allow_html=True
    )
with col4:
    ht_triggers = len(alerts)
    color = "#fc8181" if ht_triggers > 0 else "#68d391"
    st.markdown(
        f'<div class="metric-card"><div class="metric-value" style="color:{color}">{ht_triggers}</div>'
        '<div class="metric-label">Honeytoken Triggers</div></div>',
        unsafe_allow_html=True
    )
with col5:
    audit_rate = metrics.get("audit_integrity_rate", 1.0)
    color = "#68d391" if audit_rate >= 0.99 else "#fc8181"
    pct = f"{audit_rate*100:.1f}%"
    st.markdown(
        f'<div class="metric-card"><div class="metric-value" style="color:{color}">{pct}</div>'
        '<div class="metric-label">Audit Integrity Rate</div></div>',
        unsafe_allow_html=True
    )

st.markdown("---")

# ─── Session Table ────────────────────────────────────────────────────────────
st.markdown("### 📋 Recent Sessions")

if sessions:
    rows = []
    for s in sessions[:20]:
        tier_val = s.get("tier")
        risk_val = s.get("risk_score")
        rows.append({
            "Session ID": s.get("id", "")[:8] + "...",
            "Task": (s.get("agent_task") or "")[:50],
            "Status": s.get("status", ""),
            "Tier": f"T{tier_val}" if tier_val is not None else "?",
            "Risk Score": f"{risk_val:.1f}" if risk_val is not None else "?",
            "Started": s.get("started_at", "")[:19].replace("T", " "),
        })

    df = pd.DataFrame(rows)

    # Color tiers
    def color_tier(val):
        colors = {
            "T0": "background-color: #22543d; color: #68d391",
            "T1": "background-color: #5c4200; color: #f6e05e",
            "T2": "background-color: #5a2d00; color: #f6ad55",
            "T3": "background-color: #5a1a1a; color: #fc8181",
            "T4": "background-color: #1a0530; color: #d6bcfa; font-weight: bold",
        }
        return colors.get(val, "")

    styled = df.style.applymap(color_tier, subset=["Tier"])
    st.dataframe(styled, use_container_width=True, hide_index=True)
else:
    st.info("No sessions found. Create a session via POST /sessions or run a demo scenario.")

# ─── Recent Honeytoken Alerts ─────────────────────────────────────────────────
if alerts:
    st.markdown("### 🍯 Recent Honeytoken Alerts")
    for alert in alerts[:5]:
        payload = alert.get("payload", {})
        tool = payload.get("tool_name", "?")
        sid = alert.get("session_id", "?")[:8]
        ts = alert.get("ts", "")[:19].replace("T", " ")
        st.markdown(
            f'<div class="alert-box">⚠️ <b>Honeytoken Triggered</b> — '
            f'Tool: <code>{tool}</code> · Session: <code>{sid}...</code> · {ts}</div>',
            unsafe_allow_html=True,
        )

# ─── Architecture Diagram ─────────────────────────────────────────────────────
st.markdown("---")
with st.expander("📐 Six-Layer Architecture"):
    st.markdown("""
    ```
    [ LangGraph Agent (Ollama LLM) ]
                │  proposes tool call
                ▼
    [ L1: Tool Call Interceptor ] ──► [ L2: Risk Scoring Engine ] ──► [ L3: Permission Controller ]
                │                     (Algorithm 1, Eq. 1)             (Algorithm 2, Hysteresis)
                │                                                              │
                │                                                              ▼
      [ L5: Deception Layer ]                                    [ L4: Enforcement Adapter ]
      (Honeytokens per session)                                  (Docker seccomp/AppArmor)
                │                                                              │
                └──────────────► [ L6: Audit Writer (hash chain) ] ◄──────────┘
                                        (Eq. 2, Algorithm 3)
                                              │
                              [ SQLite + FastAPI + Streamlit ]
    ```

    **Tier System (Table I):**
    | Tier | Score Band | Profile |
    |------|-----------|---------|
    | T0 🟢 | 0–19 | Full access |
    | T1 🟡 | 20–39 | No network egress |
    | T2 🟠 | 40–59 | No writes, no network |
    | T3 🔴 | 60–79 | Read-only introspection |
    | T4 🟣 | 80–100 | **Full block** + human escalation |
    """)

# ─── Auto-refresh ─────────────────────────────────────────────────────────────
if auto_refresh:
    time.sleep(POLL_INTERVAL)
    st.rerun()
