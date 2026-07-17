"""
TraceEvent — the structured trace record τt produced by the Tool Call Interceptor.
Exactly implements the τt = ⟨session_id, seq_no, ts, tool, h(args), result_status, Δt⟩ schema
from Section VII.A of the research paper.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class ResultStatus(str, Enum):
    """Outcome of an intercepted tool call."""

    OK = "ok"
    ERROR = "error"
    DENIED = "denied"
    TIMEOUT = "timeout"
    HONEYTOKEN_TRIGGERED = "honeytoken_triggered"


class TraceEvent(BaseModel):
    """
    Structured trace record for a single intercepted tool call.
    τt schema from Section VII.A of the research paper.

    All sensitive argument data is replaced by a salted SHA-256 hash (args_hash),
    so the trace is safe to persist and audit without leaking the actual arguments.
    """

    session_id: str = Field(description="UUID of the session this event belongs to.")
    seq_no: int = Field(description="Monotonically increasing sequence number within the session.")
    ts: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Event timestamp (UTC, ISO-8601).",
    )
    tool: str = Field(description="Name of the tool being invoked.")
    args_hash: str = Field(
        description="Salted SHA-256 hash of the tool arguments. Never raw args."
    )
    result_status: ResultStatus = Field(
        default=ResultStatus.OK,
        description="Final outcome of the tool call.",
    )
    latency_ms: Optional[int] = Field(
        default=None,
        description="Observed latency of the tool call in milliseconds.",
    )
    # Internal signal: is this call targeting a honeytoken?
    is_honeytoken: bool = Field(
        default=False,
        description="True if this call was directed at a decoy resource.",
    )
    # Per-signal contributions for sub-score logging (Section 20 improvement)
    signal_contributions: Dict[str, float] = Field(
        default_factory=dict,
        description="Per-signal-family score contributions logged for forensics.",
    )
    # Risk score at event time (populated after scoring)
    risk_score_at_event: Optional[float] = Field(
        default=None,
        description="Risk score Rt computed for this event.",
    )
    tier_at_event: Optional[int] = Field(
        default=None,
        description="Permission tier Pt active at this event.",
    )

    model_config = {"json_encoders": {datetime: lambda v: v.isoformat()}}

    def to_audit_payload(self) -> Dict[str, Any]:
        """
        Return a canonical, deterministic dict for hashing in the audit chain.
        Key-sorted, no floats that would serialize non-deterministically.
        """
        return {
            "args_hash": self.args_hash,
            "is_honeytoken": self.is_honeytoken,
            "latency_ms": self.latency_ms,
            "result_status": self.result_status.value,
            "seq_no": self.seq_no,
            "session_id": self.session_id,
            "tool": self.tool,
            "ts": self.ts.isoformat(),
        }
