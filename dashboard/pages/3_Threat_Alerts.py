"""
Threat Alerts Page — honeytoken triggers, Tier 4 escalations.
"""

import os
import json
from typing import Any, Optional

import requests
import streamlit as st

API_URL = os.getenv("AACF_DASHBOARD_API_URL", "http://localhost:8000")
API_KEY = os.getenv("AACF_API_KEY", "change-me-dev-key")
HEADERS = {"Authorization": f"Bearer {API_KEY}"}

st.set_page_config(page_title="AACF — Threat Alerts", page_icon="🚨", layout="wide")


def api_get(endpoint: str) -> Optional[Any]:
    try:
        r = requests.get(f"{API_URL}{endpoint}", headers=HEADERS, timeout=5)
        return r.json() if r.status_code == 200 else None
    except Exception:
        return None


st.markdown("## 🚨 Threat Alerts — Honeytoken & Deception Triggers")
st.markdown(
    "All honeytoken interactions from Layer 5. Any interaction with a decoy resource "
    "is **inherently illegitimate** — there is no benign explanation."
)

alerts = api_get("/alerts/deception?limit=100") or []

if not alerts:
    st.success("✅ No honeytoken triggers detected across all sessions.")
else:
    st.error(f"⛔ **{len(alerts)} honeytoken trigger(s) detected!**")

    for i, alert in enumerate(alerts):
        payload = alert.get("payload", {})
        if isinstance(payload, str):
            payload = json.loads(payload)
        tool = payload.get("tool_name", "unknown")
        session_short = alert.get("session_id", "?")[:8]
        ts = alert.get("ts", "")[:19].replace("T", " ")
        seq = alert.get("seq_no", "?")

        with st.expander(
            f"⚠️ Alert #{i+1} — `{tool}` · Session `{session_short}...` · {ts}",
            expanded=(i == 0),
        ):
            col1, col2 = st.columns(2)
            with col1:
                st.markdown(f"**Session:** `{alert.get('session_id', '?')}`")
                st.markdown(f"**Sequence #:** `{seq}`")
                st.markdown(f"**Timestamp:** `{ts}`")
                st.markdown(f"**Triggering Tool:** `{tool}`")
                st.markdown(f"**Args Hash:** `{payload.get('args_hash', '?')[:20]}...`")
            with col2:
                st.markdown("**Full Payload:**")
                st.json(payload)

st.markdown("---")
st.markdown("### Escalated Sessions (Tier 4)")
sessions = api_get("/sessions") or []
t4 = [s for s in sessions if s.get("tier") == 4 or s.get("status") == "escalated"]

if not t4:
    st.info("No Tier 4 escalated sessions.")
else:
    for s in t4:
        sid = s.get("id", "?")
        task = s.get("agent_task", "?")[:60]
        started = s.get("started_at", "?")[:19].replace("T", " ")
        st.markdown(
            f'<div style="background:#1a0530;border-left:4px solid #d6bcfa;padding:12px 20px;'
            f'border-radius:8px;margin:8px 0">'
            f'🚫 <b>TIER 4 ESCALATED</b> — Session: <code>{sid[:8]}...</code><br>'
            f'Task: {task}<br>Started: {started}<br>'
            f'<a href="/sessions/{sid}/escalation" style="color:#d6bcfa">→ Review &amp; Approve</a>'
            f'</div>',
            unsafe_allow_html=True
        )
