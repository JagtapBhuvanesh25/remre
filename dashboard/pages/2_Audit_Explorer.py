"""
Audit Chain Explorer — browse and verify the tamper-evident audit log.
"""

import os
import json
from typing import Any, Dict, List, Optional

import pandas as pd
import requests
import streamlit as st

API_URL = os.getenv("AACF_DASHBOARD_API_URL", "http://localhost:8000")
API_KEY = os.getenv("AACF_API_KEY", "change-me-dev-key")
HEADERS = {"Authorization": f"Bearer {API_KEY}"}

st.set_page_config(page_title="AACF — Audit Chain", page_icon="🔐", layout="wide")


def api_get(endpoint: str) -> Optional[Any]:
    try:
        r = requests.get(f"{API_URL}{endpoint}", headers=HEADERS, timeout=5)
        return r.json() if r.status_code == 200 else None
    except Exception:
        return None


st.markdown("## 🔐 Tamper-Evident Audit Chain Explorer")
st.markdown(
    "Implements **Algorithm 3** — verify SHA-256 hash-chain integrity for any session. "
    "Detects deletions, mutations, reordering, and whole-log replacement attacks."
)

sessions = api_get("/sessions") or []
ids = [s["id"] for s in sessions]

if not ids:
    st.info("No sessions found.")
    st.stop()

selected = st.selectbox(
    "Select Session",
    ids,
    format_func=lambda sid: f"{sid[:8]}... — {next((s['agent_task'][:40] for s in sessions if s['id'] == sid), '')}",
)

col1, col2 = st.columns([1, 3])

with col1:
    st.markdown("### Verification")
    if st.button("🔍 Run Algorithm 3", type="primary", use_container_width=True):
        result = api_get(f"/sessions/{selected}/audit/verify")
        if result:
            valid = result.get("result") == "VALID"
            if valid:
                st.success(f"✅ **VALID** — {result.get('checked_entries')} entries verified")
            else:
                st.error(
                    f"⛔ **TAMPERED** — Break at seq #{result.get('first_break_seq')}\n\n"
                    f"{result.get('detail')}"
                )
            st.json(result)

    st.markdown("### Verify All Sessions")
    if st.button("🔍 Verify All", use_container_width=True):
        summary = api_get("/audit/verify-all")
        if summary:
            total = summary.get("total_sessions", 0)
            valid = summary.get("valid", 0)
            tampered = summary.get("tampered", 0)
            if tampered == 0:
                st.success(f"✅ All {total} sessions VALID")
            else:
                st.error(f"⛔ {tampered}/{total} sessions TAMPERED!")
            for sid, r in summary.get("sessions", {}).items():
                icon = "✅" if r["result"] == "VALID" else "⛔"
                st.write(f"{icon} `{sid[:8]}...` — {r['result']} ({r['checked_entries']} entries)")

with col2:
    st.markdown("### Audit Log Entries")
    entries = api_get(f"/sessions/{selected}/audit") or []

    if entries:
        # Hash chain table
        rows = []
        for e in entries:
            payload = e.get("payload", {})
            if isinstance(payload, str):
                payload = json.loads(payload)
            rows.append({
                "Seq": e.get("seq_no"),
                "Timestamp": e.get("ts", "")[:19].replace("T", " "),
                "Type": e.get("event_type", ""),
                "Entry Hash": e.get("entry_hash", "")[:16] + "...",
                "Prev Hash": e.get("prev_hash", "")[:16] + "...",
                "Config Ver": e.get("config_version", "")[:8] + "...",
            })

        df = pd.DataFrame(rows)

        def color_type(val):
            colors = {
                "risk_update": "color: #63b3ed",
                "tier_decision": "color: #f6ad55",
                "deception_trigger": "color: #fc8181; font-weight: bold",
            }
            return colors.get(val, "")

        styled = df.style.applymap(color_type, subset=["Type"])
        st.dataframe(styled, use_container_width=True, hide_index=True)

        # Detail viewer
        st.markdown("### Entry Detail Viewer")
        seq_select = st.number_input(
            "View entry at seq_no",
            min_value=0,
            max_value=len(entries) - 1 if entries else 0,
            step=1,
        )
        matching = [e for e in entries if e.get("seq_no") == seq_select]
        if matching:
            e = matching[0]
            st.markdown(f"**Type:** `{e.get('event_type')}`")
            st.markdown(f"**Timestamp:** `{e.get('ts')}`")

            col_a, col_b = st.columns(2)
            with col_a:
                st.markdown("**prev_hash:**")
                st.code(e.get("prev_hash", ""), language=None)
                st.markdown("**entry_hash:**")
                st.code(e.get("entry_hash", ""), language=None)
            with col_b:
                st.markdown("**Payload:**")
                payload = e.get("payload", {})
                if isinstance(payload, str):
                    payload = json.loads(payload)
                st.json(payload)
    else:
        st.info("No audit entries for this session yet.")
