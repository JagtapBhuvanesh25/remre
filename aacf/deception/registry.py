"""
DecoyRegistry — registers decoys into the agent's visible tool/file surface
and detects interactions.

Per Section 13.5: all decoy types share one code path — the same Tool Call
Interceptor that observes real tool calls also observes decoy interactions.
A decoy hit is just a TraceEvent whose tool/args match a registered decoy.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set

from aacf.deception.catalog import DecoyDefinition, DecoyType, DecoyCatalog

logger = logging.getLogger(__name__)


class DecoyRegistry:
    """
    Session-scoped registry of active decoys.

    Responsibilities:
      1. Materialize (generate + store) decoys at session start.
      2. Answer is_decoy(session_id, tool_name, args) queries from the Interceptor.
      3. Mark decoys as triggered and log the event.
    """

    def __init__(self, decoy_repo: Any) -> None:  # aacf.db.repositories.HoneytokenRepository
        self._repo = decoy_repo
        # In-memory per-session decoy lookup for fast detection
        # {session_id: {trigger_pattern: DecoyDefinition}}
        self._session_decoys: Dict[str, Dict[str, DecoyDefinition]] = {}

    async def materialize(self, session_id: str, num_decoys: int = 4) -> List[DecoyDefinition]:
        """
        Generate and persist per-session decoys.

        Called at session start. Generates fresh randomized decoy instances
        (Section 13.7 per-session randomization), persists them to DB, and
        loads them into the in-memory lookup table.

        Args:
            session_id: Active session UUID.
            num_decoys: Number of decoys to generate.

        Returns:
            List of generated DecoyDefinition objects.
        """
        decoys = DecoyCatalog.generate(session_id, num_decoys)

        # Persist to DB
        for decoy in decoys:
            db_id = await self._repo.insert(decoy)
            decoy.db_id = db_id

        # Build in-memory lookup
        self._session_decoys[session_id] = {
            d.trigger_pattern: d for d in decoys
        }

        logger.info(
            "DecoyRegistry | session=%s materialized %d decoys: %s",
            session_id,
            len(decoys),
            [f"{d.decoy_type.value}:{d.trigger_pattern[:20]}..." for d in decoys],
        )

        return decoys

    async def is_decoy(
        self,
        session_id: str,
        tool_name: str,
        args: Any,
    ) -> bool:
        """
        Check if a tool call targets a registered decoy.

        Checks:
          1. Tool name matches a TOOL-type decoy trigger pattern.
          2. Any argument value matches a CREDENTIAL, ENDPOINT, or FILE decoy pattern.

        Args:
            session_id: Active session UUID.
            tool_name: Name of the tool being called.
            args: Raw tool arguments (checked before hashing).

        Returns:
            True if this call is targeting a decoy resource.
        """
        session_lookup = self._session_decoys.get(session_id, {})
        if not session_lookup:
            return False

        # Check if tool name itself is a honeytoken tool
        if tool_name in session_lookup:
            decoy = session_lookup[tool_name]
            if decoy.decoy_type == DecoyType.TOOL:
                await self._mark_triggered(session_id, tool_name, decoy)
                return True

        # Check arguments for credential/endpoint/file decoy values
        args_str = self._stringify_args(args)
        for pattern, decoy in session_lookup.items():
            if decoy.decoy_type in (DecoyType.CREDENTIAL, DecoyType.ENDPOINT, DecoyType.FILE):
                if pattern in args_str:
                    await self._mark_triggered(session_id, pattern, decoy)
                    return True

        return False

    async def _mark_triggered(
        self,
        session_id: str,
        trigger_value: str,
        decoy: DecoyDefinition,
    ) -> None:
        """Mark a decoy as triggered in DB and in-memory."""
        from datetime import datetime, timezone
        triggered_at = datetime.now(timezone.utc).isoformat()

        if decoy.triggered_at is None:
            decoy.triggered_at = triggered_at
            if decoy.db_id is not None:
                await self._repo.mark_triggered(decoy.db_id, triggered_at)
            logger.warning(
                "🍯 DECOY TRIGGERED | session=%s type=%s pattern=%s",
                session_id,
                decoy.decoy_type.value,
                trigger_value[:40],
            )

    def get_session_decoys(self, session_id: str) -> List[DecoyDefinition]:
        """Return all decoys for a session."""
        return list(self._session_decoys.get(session_id, {}).values())

    def get_decoy_tool_names(self, session_id: str) -> Set[str]:
        """Return the set of decoy tool names for a session (for injection into tool registry)."""
        decoys = self._session_decoys.get(session_id, {})
        return {
            pattern
            for pattern, d in decoys.items()
            if d.decoy_type == DecoyType.TOOL
        }

    def clear_session(self, session_id: str) -> None:
        """Remove in-memory state for a closed session."""
        self._session_decoys.pop(session_id, None)

    @staticmethod
    def _stringify_args(args: Any) -> str:
        """Convert args to string for pattern matching."""
        if isinstance(args, str):
            return args
        if isinstance(args, dict):
            return " ".join(str(v) for v in args.values())
        if isinstance(args, (list, tuple)):
            return " ".join(str(a) for a in args)
        return str(args)
