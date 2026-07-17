"""
Audit Chain Verifier — Algorithm 3.

Independent verification routine: takes only the raw database file (or an
exported copy) as input, re-derives each entry's hash from prev_hash and payload,
compares against the stored entry_hash.

Returns VALID or TAMPERED plus the first broken sequence number if any.

Per Section 14.2: no dependency on the running controller — this routine can
be run by an independent party against an exported DB copy.

Detects all failure cases from Section 14.4:
  - Missing genesis entry
  - Reordered entries
  - Partial deletion (middle-row delete)
  - Single-byte payload mutation
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from aacf.audit.writer import compute_entry_hash, canonical_json, GENESIS_CONSTANT
from aacf.config.loader import get_config

logger = logging.getLogger(__name__)


@dataclass
class VerificationResult:
    """
    Result of Algorithm 3 verification.

    Attributes:
        result: "VALID" or "TAMPERED".
        checked_entries: Number of entries checked.
        first_break_seq: Sequence number of the first tampered entry (None if VALID).
        session_id: Session that was verified.
        detail: Human-readable detail message.
    """

    result: str  # "VALID" | "TAMPERED"
    checked_entries: int
    first_break_seq: Optional[int]
    session_id: str
    detail: str

    @property
    def is_valid(self) -> bool:
        return self.result == "VALID"


class AuditVerifier:
    """
    Independent audit chain verifier (Algorithm 3).

    Can be instantiated with only the DB repository — no other dependencies.
    Designed to be runnable offline against an exported database file.
    """

    def __init__(self, audit_repo: Any) -> None:
        self._repo = audit_repo

    async def verify_session(self, session_id: str) -> VerificationResult:
        """
        Verify the complete audit chain for a session (Algorithm 3).

        Steps:
          1. Load all audit entries for the session in seq_no order.
          2. Check genesis: first entry must have prev_hash == genesis constant.
          3. For each entry, recompute entry_hash from prev_hash + payload.
          4. Compare recomputed hash to stored entry_hash.
          5. Check chain linkage: each entry's prev_hash == previous entry's entry_hash.

        Args:
            session_id: Session UUID to verify.

        Returns:
            VerificationResult with VALID or TAMPERED verdict.
        """
        entries = await self._repo.get_all_entries(session_id)

        if not entries:
            return VerificationResult(
                result="VALID",
                checked_entries=0,
                first_break_seq=None,
                session_id=session_id,
                detail="No entries to verify (empty chain).",
            )

        cfg = get_config()
        genesis = cfg.audit.genesis_constant

        # Check genesis entry
        first = entries[0]
        if first["prev_hash"] != genesis:
            return VerificationResult(
                result="TAMPERED",
                checked_entries=1,
                first_break_seq=first["seq_no"],
                session_id=session_id,
                detail=(
                    f"Genesis entry has unexpected prev_hash "
                    f"'{first['prev_hash'][:16]}...' — expected '{genesis}'."
                ),
            )

        prev_hash = genesis
        for i, entry in enumerate(entries):
            # Recompute hash
            payload_str = entry["payload"]  # Already canonical JSON from DB
            recomputed = compute_entry_hash(entry["prev_hash"], payload_str)

            # Compare
            if recomputed != entry["entry_hash"]:
                return VerificationResult(
                    result="TAMPERED",
                    checked_entries=i + 1,
                    first_break_seq=entry["seq_no"],
                    session_id=session_id,
                    detail=(
                        f"Hash mismatch at seq_no={entry['seq_no']}: "
                        f"stored={entry['entry_hash'][:16]}... "
                        f"recomputed={recomputed[:16]}..."
                    ),
                )

            # Check chain linkage
            if entry["prev_hash"] != prev_hash:
                return VerificationResult(
                    result="TAMPERED",
                    checked_entries=i + 1,
                    first_break_seq=entry["seq_no"],
                    session_id=session_id,
                    detail=(
                        f"Chain break at seq_no={entry['seq_no']}: "
                        f"prev_hash={entry['prev_hash'][:16]}... "
                        f"but expected={prev_hash[:16]}..."
                    ),
                )

            prev_hash = entry["entry_hash"]

        logger.info(
            "AuditVerifier | session=%s VALID (%d entries checked)",
            session_id,
            len(entries),
        )
        return VerificationResult(
            result="VALID",
            checked_entries=len(entries),
            first_break_seq=None,
            session_id=session_id,
            detail=f"All {len(entries)} entries verified successfully.",
        )

    async def verify_all_sessions(self) -> Dict[str, VerificationResult]:
        """
        Verify audit chains for all sessions in the database.

        Returns:
            Dict mapping session_id to VerificationResult.
        """
        session_ids = await self._repo.get_all_session_ids()
        results: Dict[str, VerificationResult] = {}
        for sid in session_ids:
            results[sid] = await self.verify_session(sid)
        return results

    async def inject_tampering_for_test(
        self,
        session_id: str,
        target_seq_no: int,
        mutation: str = "_TAMPERED",
    ) -> bool:
        """
        Deliberately corrupt one payload entry for testing.
        Only use in test environments — this breaks the chain.

        Args:
            session_id: Session to corrupt.
            target_seq_no: Sequence number of the entry to mutate.
            mutation: String to append to the stored payload.

        Returns:
            True if mutation succeeded.
        """
        return await self._repo.mutate_payload_for_test(
            session_id, target_seq_no, mutation
        )
