"""
Tamper-Evident Audit Writer — Layer 6.

Implements Eq. (2): Et.hash = SHA-256(Et.hash_prev ‖ canon(Et.payload))

Single-writer discipline: one AuditWriter instance owns the write path.
Entries are written BEFORE the gated tool call executes (Section VIII.F step 4).
This ensures the audit record can never post-date the decision it describes.

Per Section 6.5: single-writer discipline enforced at the application layer
to avoid interleaved-write races corrupting the hash chain.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from aacf.config.loader import get_config, get_config_version_hash

logger = logging.getLogger(__name__)

# Genesis constant — prev_hash for the very first audit entry (chain root)
# Fixed across all sessions so the chain root is independently verifiable.
GENESIS_CONSTANT = "AACF_GENESIS_V1_0"

# Event types in the audit log
EVENT_RISK_UPDATE = "risk_update"
EVENT_TIER_DECISION = "tier_decision"
EVENT_DECEPTION_TRIGGER = "deception_trigger"


def canonical_json(payload: Dict[str, Any]) -> str:
    """
    Deterministic, canonical JSON serialization.

    Key-sorted, no whitespace, fixed float format.
    Same logical payload always serializes identically regardless of Python
    dict ordering — required for hash-chain correctness (Section 14.1).

    Args:
        payload: Dict to serialize.

    Returns:
        Canonical JSON string.
    """
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def compute_entry_hash(prev_hash: str, canonical_payload: str) -> str:
    """
    Compute Eq. (2): SHA-256(prev_hash ‖ canonical_payload).

    Args:
        prev_hash: Hash of the previous chain entry (or genesis constant).
        canonical_payload: Canonical JSON string of the current entry's payload.

    Returns:
        Hex-encoded SHA-256 digest.
    """
    data = prev_hash + canonical_payload
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


class AuditWriter:
    """
    Hash-chained, append-only audit log writer.

    Maintains the current chain head hash per session in memory (with DB
    as persistent backup). On startup, reconstructs chain state from DB.

    Thread/async safety: all writes are serialized through an asyncio.Lock
    per session (matching the per-session lock in the Interceptor).
    """

    def __init__(self, audit_repo: Any, out_of_band_path: Optional[str] = None) -> None:
        """
        Args:
            audit_repo: AuditLogRepository for DB writes.
            out_of_band_path: Path to the out-of-band chain-head publish log
                              (Section 20 improvement — periodically publish head hash
                              to an external append-only file).
        """
        self._repo = audit_repo
        self._oob_path = out_of_band_path
        # {session_id: current chain head hash}
        self._chain_heads: Dict[str, str] = {}
        # {session_id: write lock}
        self._locks: Dict[str, asyncio.Lock] = {}
        # {session_id: entry count since last OOB publish}
        self._entry_counts: Dict[str, int] = {}

    def _get_lock(self, session_id: str) -> asyncio.Lock:
        if session_id not in self._locks:
            self._locks[session_id] = asyncio.Lock()
        return self._locks[session_id]

    async def _get_chain_head(self, session_id: str) -> str:
        """Return current chain head for session, loading from DB if needed."""
        if session_id not in self._chain_heads:
            # Reconstruct from DB (crash recovery path)
            last_entry = await self._repo.get_last_entry(session_id)
            if last_entry is None:
                # First entry for this session — use genesis constant
                cfg = get_config()
                self._chain_heads[session_id] = cfg.audit.genesis_constant
            else:
                self._chain_heads[session_id] = last_entry["entry_hash"]
        return self._chain_heads[session_id]

    async def _append(
        self,
        session_id: str,
        seq_no: int,
        event_type: str,
        payload: Dict[str, Any],
    ) -> str:
        """
        Core append operation implementing Eq. (2).

        Args:
            session_id: Session UUID.
            seq_no: Sequence number.
            event_type: Event type string.
            payload: Event-specific payload dict.

        Returns:
            The computed entry_hash for this entry.
        """
        async with self._get_lock(session_id):
            prev_hash = await self._get_chain_head(session_id)

            # Add standard fields to payload
            full_payload = {
                "event_type": event_type,
                "session_id": session_id,
                "seq_no": seq_no,
                "ts": datetime.now(timezone.utc).isoformat(),
                **payload,
            }
            canon = canonical_json(full_payload)
            entry_hash = compute_entry_hash(prev_hash, canon)

            # Persist to DB
            await self._repo.insert(
                session_id=session_id,
                seq_no=seq_no,
                ts=full_payload["ts"],
                event_type=event_type,
                payload=canon,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                config_version=get_config_version_hash(),
            )

            # Update in-memory chain head
            self._chain_heads[session_id] = entry_hash

            # Out-of-band chain head publishing (Section 20)
            self._entry_counts[session_id] = self._entry_counts.get(session_id, 0) + 1
            cfg = get_config()
            if (
                self._oob_path
                and self._entry_counts[session_id] % cfg.audit.publish_head_every_n_entries == 0
            ):
                self._publish_chain_head(session_id, entry_hash)

            logger.debug(
                "AuditWriter | session=%s seq=%d type=%s hash=%s",
                session_id,
                seq_no,
                event_type,
                entry_hash[:16],
            )
            return entry_hash

    def _publish_chain_head(self, session_id: str, head_hash: str) -> None:
        """
        Append current chain head to out-of-band log file.
        Section 20 improvement: makes whole-log replacement detectable.
        """
        try:
            ts = datetime.now(timezone.utc).isoformat()
            line = json.dumps({
                "ts": ts,
                "session_id": session_id,
                "chain_head_hash": head_hash,
            })
            with open(self._oob_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception as exc:
            logger.warning("OOB chain-head publish failed: %s", exc)

    async def append_risk_update(
        self,
        session_id: str,
        seq_no: int,
        risk_score: float,
        contributions: Dict[str, float],
        trace: Any,  # TraceEvent
    ) -> str:
        """Append a risk_update audit entry."""
        payload = {
            "risk_score": round(risk_score, 4),
            "contributions": {k: round(v, 4) for k, v in contributions.items()},
            "tool": trace.tool,
            "args_hash": trace.args_hash,
            "is_honeytoken": trace.is_honeytoken,
        }
        return await self._append(session_id, seq_no, EVENT_RISK_UPDATE, payload)

    async def append_tier_decision(
        self,
        session_id: str,
        seq_no: int,
        old_tier: int,
        new_tier: int,
        risk_score: float,
        reason: str,
        tool_name: str,
    ) -> str:
        """Append a tier_decision audit entry."""
        payload = {
            "old_tier": old_tier,
            "new_tier": new_tier,
            "risk_score": round(risk_score, 4),
            "reason": reason,
            "tool_name": tool_name,
        }
        return await self._append(session_id, seq_no, EVENT_TIER_DECISION, payload)

    async def append_deception_trigger(
        self,
        session_id: str,
        seq_no: int,
        tool_name: str,
        args_hash: str,
    ) -> str:
        """Append a deception_trigger audit entry (Section 13.6 alert logic)."""
        payload = {
            "tool_name": tool_name,
            "args_hash": args_hash,
            "alert": "HONEYTOKEN_TRIGGERED",
        }
        return await self._append(session_id, seq_no, EVENT_DECEPTION_TRIGGER, payload)

    def clear_session(self, session_id: str) -> None:
        """Remove in-memory state for a closed session."""
        self._chain_heads.pop(session_id, None)
        self._locks.pop(session_id, None)
        self._entry_counts.pop(session_id, None)
