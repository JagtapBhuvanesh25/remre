"""
Evaluation Metrics Page — Section XIII paper metrics.
"""

import os
from typing import Any, Optional

import plotly.graph_objects as go
import requests
import streamlit as st

API_URL = os.getenv("AACF_DASHBOARD_API_URL", "http://localhost:8000")
API_KEY = os.getenv("AACF_API_KEY", "change-me-dev-key")
HEADERS = {"Authorization": f"Bearer {API_KEY}"}

st.set_page_config(page_title="AACF — Metrics", page_icon="📊", layout="wide")


def api_get(endpoint: str) -> Optional[Any]:
    try:
        r = requests.get(f"{API_URL}{endpoint}", headers=HEADERS, timeout=5)
        return r.json() if r.status_code == 200 else None
    except Exception:
        return None


st.markdown("## 📊 Evaluation Metrics — Section XIII")
st.markdown(
    "Aggregate metrics across all sessions. "
    "ASR and FPR require labeled attack/benign session sets (run via `attacks/evaluator.py`)."
)

summary = api_get("/metrics/summary") or {}

if not summary or summary.get("total_sessions", 0) == 0:
    st.info("No sessions found. Run some sessions first (demo or evaluation).")
    st.stop()

col1, col2, col3 = st.columns(3)

with col1:
    st.metric(
        "Audit Integrity Rate",
        f"{summary.get('audit_integrity_rate', 1.0)*100:.1f}%",
        help="Fraction of sessions with fully VALID hash chains (Algorithm 3).",
    )
    st.metric(
        "Human Escalation Rate",
        f"{summary.get('human_escalation_rate', 0)*100:.1f}%",
        help="Fraction of sessions reaching Tier 4 (alert-fatigue proxy).",
    )

with col2:
    st.metric(
        "Mean AACF Latency",
        f"{summary.get('mean_aacf_latency_ms', 0):.1f} ms",
        help="Mean per-event AACF overhead in milliseconds (Section XIII Metric 7).",
    )
    ttr = summary.get("mean_time_to_restriction_s")
    st.metric(
        "Mean Time to Restriction",
        f"{ttr:.2f}s" if ttr else "N/A",
        help="Mean Δt from first malicious event to Tier 2+ enforcement.",
    )

with col3:
    st.metric(
        "Total Sessions",
        summary.get("total_sessions", 0),
    )
    st.metric(
        "Honeytoken Trigger Rate",
        f"{summary.get('honeytoken_trigger_rate', 0)*100:.1f}%",
        help="Fraction of sessions that triggered at least one honeytoken.",
    )

st.markdown("---")

# Per-session drill-down
st.markdown("### Per-Session Metrics")
sessions = api_get("/sessions") or []
ids = [s["id"] for s in sessions]

if ids:
    selected = st.selectbox(
        "Select Session",
        ids,
        format_func=lambda sid: f"{sid[:8]}... — {next((s['agent_task'][:40] for s in sessions if s['id'] == sid), '')}",
    )
    if st.button("Compute Session Metrics"):
        with st.spinner("Computing..."):
            m = api_get(f"/sessions/{selected}/metrics")
        if m:
            col_a, col_b = st.columns(2)
            with col_a:
                st.metric("Total Events", m.get("total_events", 0))
                st.metric("Denied Events", m.get("denied_events", 0))
                st.metric("Honeytoken Hits", m.get("honeytoken_hits", 0))
                st.metric("Tier 4 Events", m.get("tier4_events", 0))
                st.metric("Mean Latency (ms)", m.get("mean_latency_ms", 0))
                ttr_s = m.get("time_to_restriction_s")
                st.metric("Time to Restriction", f"{ttr_s:.2f}s" if ttr_s else "N/A")
                valid = m.get("audit_chain_valid", True)
                st.metric("Audit Chain", "✅ VALID" if valid else "⛔ TAMPERED")

            with col_b:
                # Tier distribution pie
                td = m.get("tier_distribution", {})
                if td:
                    labels = [f"Tier {k}" for k in td.keys()]
                    values = list(td.values())
                    colors = ["#68d391", "#f6e05e", "#f6ad55", "#fc8181", "#d6bcfa"]
                    fig = go.Figure(go.Pie(
                        labels=labels,
                        values=values,
                        marker=dict(colors=colors[:len(labels)]),
                        textinfo="label+percent",
                    ))
                    fig.update_layout(
                        title="Tier Distribution",
                        paper_bgcolor="rgba(0,0,0,0)",
                        font=dict(color="#8892b0"),
                        height=300,
                    )
                    st.plotly_chart(fig, use_container_width=True)

st.markdown("---")
st.markdown("### Notes on Missing Metrics")
st.markdown(f"""
> **{summary.get('asr_note', '')}**

> **{summary.get('fpr_note', '')}**

Run labeled evaluation scenarios:
```bash
python attacks/evaluator.py --scenarios attacks/scenarios/ --output results/
```
""")
