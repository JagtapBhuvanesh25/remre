"""
Session Manager — owns authoritative (Rt, Pt, ct) state per session.

Per Section 6.9 / 11.3: on restart, reconstructs state from the audit log
(source of truth) rather than trusting only the session_state row, which
might be stale if the crash happened between the audit write and the
checkpoint write.

State machine: CREATE → ACTIVE → [ESCALATED] → CLOSED
"""

from __future__ import annotations

import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


@dataclass
class LiveSessionState:
    """
    In-memory representation of one active session's state.
    This is the authoritative runtime state; the DB row is a checkpoint.
    """
    session_id: str
    risk_score: float = 0.0
    tier: int = 0
    stable_below_count: int = 0
    last_checkpoint_seq: int = -1
    next_seq_no: int = 0
    session_salt: str = ""
    agent_task: str = ""
    status: str = "active"

    @property
    def is_active(self) -> bool:
        return self.status == "active"

    @property
    def is_escalated(self) -> bool:
        return self.status == "escalated" or self.tier == 4


class SessionManager:
    """
    Session lifecycle manager.

    Responsibilities:
      - Create new sessions with randomized salts.
      - Return current (Rt, Pt, ct) state on demand.
      - Update state atomically after each scored event.
      - Checkpoint to DB after each update.
      - Reconstruct state from audit log after crash.
    """

    def __init__(
        self,
        session_repo: Any,         # SessionRepository
        state_repo: Any,           # SessionStateRepository
        audit_repo: Any,           # AuditLogRepository
    ) -> None:
        self._session_repo = session_repo
        self._state_repo = state_repo
        self._audit_repo = audit_repo
        # In-memory session states (authoritative during runtime)
        self._states: Dict[str, LiveSessionState] = {}

    async def create_session(self, agent_task: str) -> LiveSessionState:
        """
        Create a new session with a randomized salt and zero-initialized state.

        Args:
            agent_task: Human-readable description of the agent's task.

        Returns:
            Newly created LiveSessionState.
        """
        session_id = str(uuid.uuid4())
        session_salt = secrets.token_hex(32)

        # Persist to DB
        await self._session_repo.create(session_id, agent_task)
        await self._state_repo.create(session_id, session_salt)

        state = LiveSessionState(
            session_id=session_id,
            session_salt=session_salt,
            agent_task=agent_task,
            status="active",
        )
        self._states[session_id] = state

        logger.info("SessionManager | created session=%s task=%s", session_id, agent_task[:60])
        return state

    async def get_state(self, session_id: str) -> LiveSessionState:
        """
        Return the current in-memory state for a session.

        If the session is not in memory (e.g., after a restart), loads from DB.

        Args:
            session_id: Session UUID.

        Returns:
            LiveSessionState.

        Raises:
            KeyError: If session does not exist in DB either.
        """
        if session_id in self._states:
            return self._states[session_id]

        # Load from DB (crash recovery path)
        return await self._recover_state(session_id)

    async def _recover_state(self, session_id: str) -> LiveSessionState:
        """
        Reconstruct session state from the audit log (Section 6.9/11.3).

        Per the blueprint: reconstruct from audit_log entries rather than
        trusting the session_state checkpoint, then compare as a sanity check.
        """
        # Load checkpoint
        db_state = await self._state_repo.get(session_id)
        session = await self._session_repo.get(session_id)

        if db_state is None or session is None:
            raise KeyError(f"Session {session_id} not found.")

        # Load last tier_decision entry from audit log to cross-check
        audit_entries = await self._audit_repo.get_all_entries(session_id)
        tier_decisions = [e for e in audit_entries if e["event_type"] == "tier_decision"]

        # Use audit log as ground truth for tier
        if tier_decisions:
            import json
            last_td = tier_decisions[-1]
            payload = json.loads(last_td["payload"])
            audit_tier = payload.get("new_tier", db_state.tier)
            if audit_tier != db_state.tier:
                logger.warning(
                    "SessionManager | crash-recovery discrepancy: "
                    "checkpoint tier=%d audit_tier=%d — using audit log",
                    db_state.tier,
                    audit_tier,
                )
        else:
            audit_tier = db_state.tier

        state = LiveSessionState(
            session_id=session_id,
            risk_score=db_state.risk_score,
            tier=audit_tier,
            stable_below_count=db_state.stable_below_count,
            last_checkpoint_seq=db_state.last_checkpoint_seq,
            next_seq_no=db_state.next_seq_no,
            session_salt=db_state.session_salt,
            agent_task=session.agent_task,
            status=session.status,
        )
        self._states[session_id] = state
        logger.info(
            "SessionManager | recovered session=%s tier=%d risk=%.2f seq=%d",
            session_id,
            state.tier,
            state.risk_score,
            state.next_seq_no,
        )
        return state

    async def update_state(
        self,
        session_id: str,
        new_risk: float,
        new_tier: int,
        new_stable_below_count: int,
        seq_no: int,
    ) -> None:
        """
        Update session state after a scored event.

        Writes to in-memory state first, then checkpoints to DB.
        Per Section 6.9: checkpoint is written AFTER the audit entry for the
        same event is durably written — this ordering is guaranteed by the
        caller (wrapper.py audit_append → update_state).

        Args:
            session_id: Session UUID.
            new_risk: Updated risk score Rt.
            new_tier: Updated tier Pt.
            new_stable_below_count: Updated hysteresis counter ct.
            seq_no: Sequence number of the event that caused this update.
        """
        state = await self.get_state(session_id)

        # Update in-memory
        state.risk_score = new_risk
        state.tier = new_tier
        state.stable_below_count = new_stable_below_count
        state.last_checkpoint_seq = seq_no
        state.next_seq_no = seq_no + 1

        # Update status if escalated to Tier 4
        if new_tier == 4 and state.status == "active":
            state.status = "escalated"
            await self._session_repo.update_status(session_id, "escalated")

        # Checkpoint to DB
        await self._state_repo.update(
            session_id=session_id,
            risk_score=new_risk,
            tier=new_tier,
            stable_below_count=new_stable_below_count,
            last_checkpoint_seq=seq_no,
            next_seq_no=state.next_seq_no,
        )

    async def apply_escalation_approval(
        self, session_id: str, new_tier: int
    ) -> None:
        """
        Apply a human-approved tier change (Tier 4 → Tier 3).

        Args:
            session_id: Session UUID.
            new_tier: New tier after approval (always 3).
        """
        state = await self.get_state(session_id)
        state.tier = new_tier
        state.status = "active"
        state.stable_below_count = 0

        await self._session_repo.update_status(session_id, "active")
        await self._state_repo.update(
            session_id=session_id,
            risk_score=state.risk_score,
            tier=new_tier,
            stable_below_count=0,
            last_checkpoint_seq=state.last_checkpoint_seq,
            next_seq_no=state.next_seq_no,
        )
        logger.info(
            "SessionManager | escalation_approved session=%s new_tier=%d",
            session_id,
            new_tier,
        )

    async def close_session(self, session_id: str) -> None:
        """
        Mark a session as closed.

        Args:
            session_id: Session UUID.
        """
        state = self._states.get(session_id)
        if state:
            state.status = "closed"

        ended_at = datetime.now(timezone.utc).isoformat()
        await self._session_repo.update_status(session_id, "closed", ended_at=ended_at)
        # Keep in-memory state for a bit (dashboard may still poll)
        logger.info("SessionManager | closed session=%s", session_id)

    def get_active_sessions(self) -> Dict[str, LiveSessionState]:
        """Return all in-memory active sessions."""
        return {
            sid: state
            for sid, state in self._states.items()
            if state.is_active
        }

    def purge_closed(self) -> None:
        """Remove closed sessions from in-memory cache."""
        to_remove = [
            sid for sid, s in self._states.items()
            if s.status == "closed"
        ]
        for sid in to_remove:
            del self._states[sid]
