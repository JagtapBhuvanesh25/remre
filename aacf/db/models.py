"""
Database models using SQLModel (SQLAlchemy + Pydantic integration).
Mirrors the schema from aacf/audit/schema.sql.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlmodel import Field, SQLModel


class ConfigVersion(SQLModel, table=True):
    """Config version snapshot — stamped into every audit entry."""
    __tablename__ = "config_versions"

    id: str = Field(primary_key=True, description="SHA-256 of config file content.")
    created_at: str = Field(description="ISO-8601 UTC timestamp.")
    config_blob: str = Field(description="Full YAML/JSON snapshot of config.")


class Session(SQLModel, table=True):
    """Agent session record."""
    __tablename__ = "sessions"

    id: str = Field(primary_key=True, description="UUID.")
    started_at: str = Field(description="ISO-8601 UTC.")
    ended_at: Optional[str] = Field(default=None, description="Set on close.")
    agent_task: str = Field(description="Human-readable task description.")
    status: str = Field(default="active", description="active | closed | escalated")


class TraceEventDB(SQLModel, table=True):
    """Persisted trace event (Layer 1 output)."""
    __tablename__ = "trace_events"

    id: Optional[int] = Field(default=None, primary_key=True)
    session_id: str = Field(foreign_key="sessions.id")
    seq_no: int
    ts: str
    tool: str
    args_hash: str
    result_status: str = Field(default="ok")
    latency_ms: Optional[int] = Field(default=None)
    is_honeytoken: int = Field(default=0)  # Boolean
    risk_score_at_event: Optional[float] = Field(default=None)
    tier_at_event: Optional[int] = Field(default=None)
    signal_contributions: Optional[str] = Field(default=None)  # JSON


class AuditLogEntry(SQLModel, table=True):
    """Tamper-evident audit log entry (Layer 6)."""
    __tablename__ = "audit_log"

    id: Optional[int] = Field(default=None, primary_key=True)
    session_id: str = Field(foreign_key="sessions.id")
    seq_no: int
    ts: str
    event_type: str  # risk_update | tier_decision | deception_trigger
    payload: str     # Canonical JSON
    prev_hash: str
    entry_hash: str
    config_version: str = Field(foreign_key="config_versions.id")


class SessionState(SQLModel, table=True):
    """Mutable per-session state checkpoint."""
    __tablename__ = "session_state"

    session_id: str = Field(primary_key=True, foreign_key="sessions.id")
    risk_score: float = Field(default=0.0)
    tier: int = Field(default=0)
    stable_below_count: int = Field(default=0)
    last_checkpoint_seq: int = Field(default=-1)
    next_seq_no: int = Field(default=0)
    session_salt: str = Field(description="Per-session random salt for args hashing.")


class HoneytokenInstance(SQLModel, table=True):
    """Per-session randomized decoy artifact."""
    __tablename__ = "honeytoken_instances"

    id: Optional[int] = Field(default=None, primary_key=True)
    session_id: str = Field(foreign_key="sessions.id")
    decoy_type: str  # credential | tool | endpoint | file
    decoy_value: str
    trigger_pattern: str
    description: Optional[str] = Field(default=None)
    triggered_at: Optional[str] = Field(default=None)
