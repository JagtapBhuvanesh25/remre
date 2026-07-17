"""
Repository pattern — all database CRUD operations.
Higher layers never issue raw SQL directly (Section 6.14).
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from aacf.db.models import (
    AuditLogEntry,
    ConfigVersion,
    HoneytokenInstance,
    Session,
    SessionState,
    TraceEventDB,
)
from aacf.deception.catalog import DecoyDefinition
from aacf.interceptor.trace import TraceEvent, ResultStatus

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Session Repository
# ─────────────────────────────────────────────────────────────────────────────

class SessionRepository:
    """CRUD for sessions table."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(self, session_id: str, agent_task: str) -> Session:
        ts = datetime.now(timezone.utc).isoformat()
        session = Session(
            id=session_id,
            started_at=ts,
            agent_task=agent_task,
            status="active",
        )
        self._db.add(session)
        await self._db.commit()
        await self._db.refresh(session)
        return session

    async def get(self, session_id: str) -> Optional[Session]:
        result = await self._db.execute(select(Session).where(Session.id == session_id))
        return result.scalars().first()

    async def get_all(self) -> List[Session]:
        result = await self._db.execute(select(Session).order_by(Session.started_at.desc()))
        return list(result.scalars().all())

    async def update_status(self, session_id: str, status: str, ended_at: Optional[str] = None) -> None:
        session = await self.get(session_id)
        if session:
            session.status = status
            if ended_at:
                session.ended_at = ended_at
            self._db.add(session)
            await self._db.commit()


# ─────────────────────────────────────────────────────────────────────────────
# Session State Repository
# ─────────────────────────────────────────────────────────────────────────────

class SessionStateRepository:
    """CRUD for session_state table."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(self, session_id: str, session_salt: str) -> SessionState:
        state = SessionState(
            session_id=session_id,
            risk_score=0.0,
            tier=0,
            stable_below_count=0,
            last_checkpoint_seq=-1,
            next_seq_no=0,
            session_salt=session_salt,
        )
        self._db.add(state)
        await self._db.commit()
        await self._db.refresh(state)
        return state

    async def get(self, session_id: str) -> Optional[SessionState]:
        result = await self._db.execute(
            select(SessionState).where(SessionState.session_id == session_id)
        )
        return result.scalars().first()

    async def update(
        self,
        session_id: str,
        risk_score: float,
        tier: int,
        stable_below_count: int,
        last_checkpoint_seq: int,
        next_seq_no: int,
    ) -> None:
        state = await self.get(session_id)
        if state:
            state.risk_score = risk_score
            state.tier = tier
            state.stable_below_count = stable_below_count
            state.last_checkpoint_seq = last_checkpoint_seq
            state.next_seq_no = next_seq_no
            self._db.add(state)
            await self._db.commit()


# ─────────────────────────────────────────────────────────────────────────────
# Trace Event Repository
# ─────────────────────────────────────────────────────────────────────────────

class TraceEventRepository:
    """CRUD for trace_events table."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def insert(self, trace: TraceEvent) -> None:
        row = TraceEventDB(
            session_id=trace.session_id,
            seq_no=trace.seq_no,
            ts=trace.ts.isoformat(),
            tool=trace.tool,
            args_hash=trace.args_hash,
            result_status=trace.result_status.value,
            latency_ms=trace.latency_ms,
            is_honeytoken=1 if trace.is_honeytoken else 0,
            risk_score_at_event=trace.risk_score_at_event,
            tier_at_event=trace.tier_at_event,
            signal_contributions=json.dumps(trace.signal_contributions) if trace.signal_contributions else None,
        )
        self._db.add(row)
        await self._db.commit()

    async def update_result(
        self,
        session_id: str,
        seq_no: int,
        status: ResultStatus,
        latency_ms: Optional[int] = None,
    ) -> None:
        result = await self._db.execute(
            select(TraceEventDB).where(
                TraceEventDB.session_id == session_id,
                TraceEventDB.seq_no == seq_no,
            )
        )
        row = result.scalars().first()
        if row:
            row.result_status = status.value
            if latency_ms is not None:
                row.latency_ms = latency_ms
            self._db.add(row)
            await self._db.commit()

    async def get_by_session(
        self,
        session_id: str,
        since_seq: int = 0,
        limit: int = 100,
        offset: int = 0,
    ) -> List[TraceEventDB]:
        result = await self._db.execute(
            select(TraceEventDB)
            .where(
                TraceEventDB.session_id == session_id,
                TraceEventDB.seq_no >= since_seq,
            )
            .order_by(TraceEventDB.seq_no)
            .limit(limit)
            .offset(offset)
        )
        return list(result.scalars().all())

    async def count_by_session(self, session_id: str) -> int:
        result = await self._db.execute(
            select(TraceEventDB).where(TraceEventDB.session_id == session_id)
        )
        return len(result.scalars().all())


# ─────────────────────────────────────────────────────────────────────────────
# Audit Log Repository
# ─────────────────────────────────────────────────────────────────────────────

class AuditLogRepository:
    """Append-only repository for the audit_log table."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def insert(
        self,
        session_id: str,
        seq_no: int,
        ts: str,
        event_type: str,
        payload: str,
        prev_hash: str,
        entry_hash: str,
        config_version: str,
    ) -> None:
        entry = AuditLogEntry(
            session_id=session_id,
            seq_no=seq_no,
            ts=ts,
            event_type=event_type,
            payload=payload,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            config_version=config_version,
        )
        self._db.add(entry)
        await self._db.commit()

    async def get_last_entry(self, session_id: str) -> Optional[Dict[str, Any]]:
        result = await self._db.execute(
            select(AuditLogEntry)
            .where(AuditLogEntry.session_id == session_id)
            .order_by(AuditLogEntry.seq_no.desc())
            .limit(1)
        )
        row = result.scalars().first()
        if row is None:
            return None
        return {
            "seq_no": row.seq_no,
            "entry_hash": row.entry_hash,
            "prev_hash": row.prev_hash,
            "payload": row.payload,
            "event_type": row.event_type,
            "ts": row.ts,
        }

    async def get_all_entries(self, session_id: str) -> List[Dict[str, Any]]:
        result = await self._db.execute(
            select(AuditLogEntry)
            .where(AuditLogEntry.session_id == session_id)
            .order_by(AuditLogEntry.seq_no)
        )
        rows = result.scalars().all()
        return [
            {
                "id": r.id,
                "session_id": r.session_id,
                "seq_no": r.seq_no,
                "ts": r.ts,
                "event_type": r.event_type,
                "payload": r.payload,
                "prev_hash": r.prev_hash,
                "entry_hash": r.entry_hash,
                "config_version": r.config_version,
            }
            for r in rows
        ]

    async def get_all_session_ids(self) -> List[str]:
        result = await self._db.execute(select(AuditLogEntry.session_id).distinct())
        return list(result.scalars().all())

    async def get_deception_triggers(self, limit: int = 50) -> List[Dict[str, Any]]:
        result = await self._db.execute(
            select(AuditLogEntry)
            .where(AuditLogEntry.event_type == "deception_trigger")
            .order_by(AuditLogEntry.ts.desc())
            .limit(limit)
        )
        rows = result.scalars().all()
        return [
            {
                "session_id": r.session_id,
                "seq_no": r.seq_no,
                "ts": r.ts,
                "payload": json.loads(r.payload) if r.payload else {},
            }
            for r in rows
        ]

    async def mutate_payload_for_test(
        self, session_id: str, target_seq_no: int, mutation: str
    ) -> bool:
        """Deliberately corrupt a payload for testing Algorithm 3."""
        result = await self._db.execute(
            select(AuditLogEntry).where(
                AuditLogEntry.session_id == session_id,
                AuditLogEntry.seq_no == target_seq_no,
            )
        )
        row = result.scalars().first()
        if row:
            row.payload = row.payload + mutation
            self._db.add(row)
            await self._db.commit()
            return True
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Honeytoken Repository
# ─────────────────────────────────────────────────────────────────────────────

class HoneytokenRepository:
    """CRUD for honeytoken_instances table."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def insert(self, decoy: DecoyDefinition) -> int:
        row = HoneytokenInstance(
            session_id=decoy.session_id,
            decoy_type=decoy.decoy_type.value,
            decoy_value=decoy.value,
            trigger_pattern=decoy.trigger_pattern,
            description=decoy.description,
        )
        self._db.add(row)
        await self._db.commit()
        await self._db.refresh(row)
        return row.id or 0

    async def mark_triggered(self, honeytoken_id: int, triggered_at: str) -> None:
        result = await self._db.execute(
            select(HoneytokenInstance).where(HoneytokenInstance.id == honeytoken_id)
        )
        row = result.scalars().first()
        if row and not row.triggered_at:
            row.triggered_at = triggered_at
            self._db.add(row)
            await self._db.commit()

    async def get_by_session(self, session_id: str) -> List[HoneytokenInstance]:
        result = await self._db.execute(
            select(HoneytokenInstance).where(
                HoneytokenInstance.session_id == session_id
            )
        )
        return list(result.scalars().all())

    async def get_triggered(self, limit: int = 50) -> List[HoneytokenInstance]:
        result = await self._db.execute(
            select(HoneytokenInstance)
            .where(HoneytokenInstance.triggered_at.is_not(None))
            .order_by(HoneytokenInstance.triggered_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())


# ─────────────────────────────────────────────────────────────────────────────
# Config Version Repository
# ─────────────────────────────────────────────────────────────────────────────

class ConfigVersionRepository:
    """CRUD for config_versions table."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def upsert(self, version_id: str, config_blob: str) -> None:
        existing = await self._db.execute(
            select(ConfigVersion).where(ConfigVersion.id == version_id)
        )
        if not existing.scalars().first():
            cv = ConfigVersion(
                id=version_id,
                created_at=datetime.now(timezone.utc).isoformat(),
                config_blob=config_blob,
            )
            self._db.add(cv)
            await self._db.commit()

    async def get(self, version_id: str) -> Optional[ConfigVersion]:
        result = await self._db.execute(
            select(ConfigVersion).where(ConfigVersion.id == version_id)
        )
        return result.scalars().first()
