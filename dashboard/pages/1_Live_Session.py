"""
Live Session Monitor — real-time risk score and tier tracking.
Polls the API every N seconds to update charts.
"""

import os
import time
from typing import Any, Dict, List, Optional

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

API_URL = os.getenv("AACF_DASHBOARD_API_URL", "http://localhost:8000")
API_KEY = os.getenv("AACF_API_KEY", "change-me-dev-key")
HEADERS = {"Authorization": f"Bearer {API_KEY}"}
POLL_INTERVAL = int(os.getenv("AACF_DASHBOARD_POLL_INTERVAL_SECONDS", "2"))

st.set_page_config(page_title="AACF — Live Monitor", page_icon="📡", layout="wide")

st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');
    html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
    .risk-pill {
        display: inline-block; padding: 6px 18px; border-radius: 30px;
        font-weight: 700; font-size: 1.2rem; letter-spacing: 1px;
    }
</style>
""", unsafe_allow_html=True)


def api_get(endpoint: str, params: dict = None) -> Optional[Any]:
    try:
        r = requests.get(f"{API_URL}{endpoint}", headers=HEADERS, params=params, timeout=5)
        return r.json() if r.status_code == 200 else None
    except Exception:
        return None


TIER_COLORS = {0: "#68d391", 1: "#f6e05e", 2: "#f6ad55", 3: "#fc8181", 4: "#d6bcfa"}
TIER_NAMES = {0: "T0 Full", 1: "T1 NoNet", 2: "T2 ReadOnly", 3: "T3 Introspect", 4: "T4 BLOCKED"}


st.markdown("## 📡 Live Session Monitor")

# Session selection
sessions = api_get("/sessions") or []
active_ids = [s["id"] for s in sessions if s.get("status") in ("active", "escalated")]
all_ids = [s["id"] for s in sessions]
options = active_ids if active_ids else all_ids

if not options:
    st.info("No sessions available. Create one via POST /sessions or run a demo scenario.")
    st.stop()

selected = st.selectbox(
    "Select Session",
    options=options,
    format_func=lambda sid: f"{sid[:8]}... — {next((s['agent_task'][:40] for s in sessions if s['id'] == sid), '')}",
)

auto = st.checkbox("⚡ Auto-refresh", value=True)

if selected:
    col1, col2 = st.columns([1, 2])

    # ── Left: Current State ───────────────────────────────────────────────
    with col1:
        state = api_get(f"/sessions/{selected}/state")
        if state:
            risk = state.get("risk_score", 0)
            tier = state.get("tier", 0)
            count = state.get("stable_below_count", 0)
            seq = state.get("last_event_seq", 0)
            status = state.get("status", "active")

            # Gauge
            color = TIER_COLORS.get(tier, "#63b3ed")
            fig = go.Figure(go.Indicator(
                mode="gauge+number",
                value=risk,
                domain={"x": [0, 1], "y": [0, 1]},
                title={"text": "Risk Score Rt", "font": {"size": 14, "color": "#8892b0"}},
                number={"font": {"color": color, "size": 40}},
                gauge={
                    "axis": {"range": [0, 100]},
                    "bar": {"color": color},
                    "steps": [
                        {"range": [0, 20], "color": "#1a2e1a"},
                        {"range": [20, 40], "color": "#2e2a0e"},
                        {"range": [40, 60], "color": "#2e1e0e"},
                        {"range": [60, 80], "color": "#2e1010"},
                        {"range": [80, 100], "color": "#1a0530"},
                    ],
                    "threshold": {"line": {"color": "white", "width": 3}, "value": risk},
                },
            ))
            fig.update_layout(
                height=250, margin=dict(l=5, r=5, t=30, b=5),
                paper_bgcolor="rgba(0,0,0,0)",
            )
            st.plotly_chart(fig, use_container_width=True)

            st.markdown(
                f"<div style='text-align:center'>"
                f"<span class='risk-pill' style='background:{color}20;color:{color};border:2px solid {color}'>"
                f"{TIER_NAMES.get(tier, f'T{tier}')}</span></div>",
                unsafe_allow_html=True
            )

            st.markdown("---")
            st.metric("Events Processed", seq + 1)
            st.metric("Hysteresis Counter (ct)", f"{count} / 5")
            st.metric("Session Status", status.upper())

            if tier == 4:
                st.error("🚨 TIER 4: FULL BLOCK — Human escalation required")
                approver = st.text_input("Approver ID", placeholder="operator@company.com")
                note = st.text_area("Approval Note", placeholder="Reason for approval...")
                if st.button("✅ Approve Escalation", type="primary"):
                    resp = requests.post(
                        f"{API_URL}/sessions/{selected}/escalation/approve",
                        headers=HEADERS,
                        json={"approver": approver, "note": note},
                        timeout=10,
                    )
                    if resp.status_code == 200:
                        st.success(f"✅ Escalation approved — session restored to Tier 3")
                        st.rerun()
                    else:
                        st.error(f"Approval failed: {resp.text}")

    # ── Right: Risk Trajectory Chart ────────────────────────────────────
    with col2:
        events = api_get(f"/sessions/{selected}/events", params={"limit": 200}) or []

        if events:
            df = pd.DataFrame([
                {
                    "seq_no": e["seq_no"],
                    "tool": e["tool"],
                    "risk_score": e.get("risk_score_at_event") or 0,
                    "tier": e.get("tier_at_event") or 0,
                    "is_honeytoken": e.get("is_honeytoken", False),
                    "status": e.get("result_status", "ok"),
                    "ts": e.get("ts", "")[:19],
                }
                for e in events
                if e.get("risk_score_at_event") is not None
            ])

            if not df.empty:
                # Risk trajectory
                fig = go.Figure()
                fig.add_trace(go.Scatter(
                    x=df["seq_no"],
                    y=df["risk_score"],
                    mode="lines+markers",
                    name="Risk Score Rt",
                    line=dict(color="#63b3ed", width=2),
                    marker=dict(
                        size=[10 if h else 5 for h in df["is_honeytoken"]],
                        color=["#fc8181" if h else "#63b3ed" for h in df["is_honeytoken"]],
                        symbol=["star" if h else "circle" for h in df["is_honeytoken"]],
                    ),
                    hovertemplate="<b>Seq %{x}</b><br>Risk: %{y:.1f}<br>Tool: %{customdata}",
                    customdata=df["tool"],
                ))
                # Tier band lines
                for bound, label, color in [(20, "T1", "#f6e05e"), (40, "T2", "#f6ad55"), (60, "T3", "#fc8181"), (80, "T4", "#d6bcfa")]:
                    fig.add_hline(y=bound, line=dict(dash="dash", color=color, width=1), annotation_text=label, annotation_position="right")

                fig.update_layout(
                    title="Risk Score Trajectory (Rt)",
                    xaxis_title="Event Sequence",
                    yaxis_title="Risk Score",
                    yaxis=dict(range=[0, 105]),
                    height=350,
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(15,20,35,0.8)",
                    font=dict(color="#8892b0"),
                    legend=dict(bgcolor="rgba(0,0,0,0)"),
                )
                st.plotly_chart(fig, use_container_width=True)

                # Tool call table
                st.markdown("#### Recent Tool Calls")
                recent = df.tail(15)[["seq_no", "tool", "risk_score", "tier", "status", "ts"]].copy()
                recent.columns = ["Seq", "Tool", "Risk", "Tier", "Status", "Timestamp"]
                recent["Risk"] = recent["Risk"].round(1)
                st.dataframe(recent, use_container_width=True, hide_index=True)
        else:
            st.info("No events recorded yet for this session.")

if auto:
    time.sleep(POLL_INTERVAL)
    st.rerun()
