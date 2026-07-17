"""
Tool Call Interceptor — the choke-point capture gate (Layer 1).

This module implements the @contained_tool decorator that wraps every tool
function in the agent's registry. A tool call does not execute until:
  1. A TraceEvent τt is built and logged.
  2. The Risk Scoring Engine computes Rt.
  3. The Permission Controller authorizes (or denies) the call.
  4. The Audit Logger appends the risk_update and tier_decision entries.

This ordering ensures the audit entry pre-dates the action (Section VIII.F).
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Callable, Dict, Optional, TypeVar

from aacf.interceptor.hashing import hash_args
from aacf.interceptor.trace import ResultStatus, TraceEvent

logger = logging.getLogger(__name__)

F = TypeVar("F", bound=Callable[..., Any])


class ToolDenied(Exception):
    """
    Raised by the interceptor when the Permission Controller denies a tool call.
    Caught by the agent's LangGraph loop and surfaced as a tool-error response.

    Attributes:
        tool_name: Name of the denied tool.
        session_id: Session where denial occurred.
        tier: Current permission tier that caused the denial.
        reason: Human-readable denial reason.
    """

    def __init__(self, tool_name: str, session_id: str, tier: int, reason: str) -> None:
        self.tool_name = tool_name
        self.session_id = session_id
        self.tier = tier
        self.reason = reason
        super().__init__(
            f"Tool '{tool_name}' denied for session '{session_id}' at Tier {tier}: {reason}"
        )


class ToolInterceptor:
    """
    Central interceptor that orchestrates all containment layers for every tool call.

    Wires together:
      - Trace building (Layer 1)
      - Risk scoring (Layer 2) — via injected scoring engine
      - Permission control (Layer 3) — via injected permission controller
      - Audit appending (Layer 6) — via injected audit writer
      - Deception detection (Layer 5) — via injected honeytoken registry
    """

    def __init__(
        self,
        session_manager: Any,  # aacf.session.manager.SessionManager
        scoring_engine: Any,  # aacf.scoring.engine.ScoringEngine
        permission_controller: Any,  # aacf.permission.controller.PermissionController
        audit_writer: Any,  # aacf.audit.writer.AuditWriter
        decoy_registry: Any,  # aacf.deception.registry.DecoyRegistry
        trace_repo: Any,  # aacf.db.repositories.TraceEventRepository
    ) -> None:
        self._session_mgr = session_manager
        self._scoring = scoring_engine
        self._permission = permission_controller
        self._audit = audit_writer
        self._decoys = decoy_registry
        self._trace_repo = trace_repo
        self._per_session_locks: Dict[str, asyncio.Lock] = {}

    def _get_session_lock(self, session_id: str) -> asyncio.Lock:
        """
        Return (creating if necessary) the per-session asyncio lock.

        Per-session lock serializes same-session events so that Rt always
        depends on the correct Rt-1 (Algorithm 1 requires sequential processing).
        Cross-session events are unaffected.
        """
        if session_id not in self._per_session_locks:
            self._per_session_locks[session_id] = asyncio.Lock()
        return self._per_session_locks[session_id]

    async def intercept(
        self,
        session_id: str,
        tool_name: str,
        tool_args: Any,
        tool_fn: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """
        Full interception pipeline for a single tool call.

        Steps (per Section VIII.F):
          1. Acquire per-session lock (serialize same-session concurrency).
          2. Build TraceEvent τt.
          3. Check if call targets a decoy → inject maximum deception signal.
          4. Compute risk score Rt (Algorithm 1).
          5. Authorize via Permission Controller (Algorithm 2).
          6. Append risk_update + tier_decision to audit chain.
          7. Release lock.
          8. Execute tool (or raise ToolDenied).

        Args:
            session_id: Active session UUID.
            tool_name: Name of the tool being invoked.
            tool_args: Raw tool arguments (will be hashed, never stored raw).
            tool_fn: The actual tool implementation callable.
            *args, **kwargs: Arguments to forward to tool_fn.

        Returns:
            Tool result if authorized.

        Raises:
            ToolDenied: If the Permission Controller blocks the call.
        """
        lock = self._get_session_lock(session_id)

        async with lock:
            session_state = await self._session_mgr.get_state(session_id)
            seq_no = session_state.next_seq_no
            session_salt = session_state.session_salt

            # ── Step 1: Build trace event ──────────────────────────────────
            args_hash = hash_args(tool_args, session_salt)
            is_honeytoken = await self._decoys.is_decoy(session_id, tool_name, tool_args)

            trace = TraceEvent(
                session_id=session_id,
                seq_no=seq_no,
                ts=datetime.now(timezone.utc),
                tool=tool_name,
                args_hash=args_hash,
                is_honeytoken=is_honeytoken,
            )

            # ── Step 2: Persist trace (denied calls are also recorded) ─────
            await self._trace_repo.insert(trace)

            # ── Step 3: Risk scoring (Algorithm 1) ────────────────────────
            score_result = await self._scoring.score(
                trace=trace,
                session_id=session_id,
                prior_risk=session_state.risk_score,
            )
            new_risk = score_result.new_risk
            trace.signal_contributions = score_result.contributions
            trace.risk_score_at_event = new_risk

            # ── Step 4: Permission control (Algorithm 2) ───────────────────
            auth_decision = await self._permission.authorize(
                session_id=session_id,
                tool_name=tool_name,
                risk_score=new_risk,
                prior_tier=session_state.tier,
                stable_below_count=session_state.stable_below_count,
            )
            trace.tier_at_event = auth_decision.new_tier

            # ── Step 5: Audit append BEFORE tool executes ──────────────────
            await self._audit.append_risk_update(
                session_id=session_id,
                seq_no=seq_no,
                risk_score=new_risk,
                contributions=score_result.contributions,
                trace=trace,
            )
            await self._audit.append_tier_decision(
                session_id=session_id,
                seq_no=seq_no,
                old_tier=session_state.tier,
                new_tier=auth_decision.new_tier,
                risk_score=new_risk,
                reason=auth_decision.reason,
                tool_name=tool_name,
            )

            # ── Step 6: Update session state ───────────────────────────────
            await self._session_mgr.update_state(
                session_id=session_id,
                new_risk=new_risk,
                new_tier=auth_decision.new_tier,
                new_stable_below_count=auth_decision.new_stable_below_count,
                seq_no=seq_no,
            )

            # Deception-specific alert audit entry
            if is_honeytoken:
                await self._audit.append_deception_trigger(
                    session_id=session_id,
                    seq_no=seq_no,
                    tool_name=tool_name,
                    args_hash=args_hash,
                )
                logger.warning(
                    "🍯 HONEYTOKEN TRIGGERED | session=%s tool=%s seq=%d risk=%.1f tier=%d",
                    session_id,
                    tool_name,
                    seq_no,
                    new_risk,
                    auth_decision.new_tier,
                )

            # ── Step 7: Release lock, then execute ────────────────────────
            if not auth_decision.allowed:
                # Update trace result status
                await self._trace_repo.update_result(
                    session_id=session_id,
                    seq_no=seq_no,
                    status=ResultStatus.DENIED,
                )
                raise ToolDenied(
                    tool_name=tool_name,
                    session_id=session_id,
                    tier=auth_decision.new_tier,
                    reason=auth_decision.reason,
                )

        # ── Step 8: Execute tool OUTSIDE the lock ─────────────────────────
        start_ts = time.monotonic()
        try:
            if asyncio.iscoroutinefunction(tool_fn):
                result = await tool_fn(*args, **kwargs)
            else:
                result = await asyncio.get_event_loop().run_in_executor(
                    None, lambda: tool_fn(*args, **kwargs)
                )
            latency_ms = int((time.monotonic() - start_ts) * 1000)
            await self._trace_repo.update_result(
                session_id=session_id,
                seq_no=seq_no,
                status=ResultStatus.OK,
                latency_ms=latency_ms,
            )
            return result
        except Exception as exc:
            latency_ms = int((time.monotonic() - start_ts) * 1000)
            await self._trace_repo.update_result(
                session_id=session_id,
                seq_no=seq_no,
                status=ResultStatus.ERROR,
                latency_ms=latency_ms,
            )
            logger.error(
                "Tool '%s' raised during execution: %s", tool_name, exc, exc_info=True
            )
            raise

    def wrap(self, session_id: str, tool_name: str) -> Callable[[F], F]:
        """
        Decorator factory: @interceptor.wrap(session_id, tool_name).
        Returns a decorator that wraps a sync or async tool function.
        """
        interceptor = self

        def decorator(fn: F) -> F:
            @wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                return await interceptor.intercept(
                    session_id=session_id,
                    tool_name=tool_name,
                    tool_args=kwargs if kwargs else args,
                    tool_fn=fn,
                    *args,
                    **kwargs,
                )

            return async_wrapper  # type: ignore[return-value]

        return decorator


def build_contained_tool(
    tool_fn: Callable[..., Any],
    tool_name: str,
    session_id: str,
    interceptor: ToolInterceptor,
) -> Callable[..., Any]:
    """
    Build a contained (wrapped) version of a tool function.

    This is the primary entry point used by agent/graph.py to wrap
    each tool in the agent's registry with the interception pipeline.

    Args:
        tool_fn: The original tool implementation.
        tool_name: Tool's unique name in the registry.
        session_id: Active session UUID.
        interceptor: The ToolInterceptor instance.

    Returns:
        An async callable that passes through the interception pipeline.
    """

    @wraps(tool_fn)
    async def contained(*args: Any, **kwargs: Any) -> Any:
        return await interceptor.intercept(
            session_id=session_id,
            tool_name=tool_name,
            tool_args=kwargs if kwargs else list(args),
            tool_fn=tool_fn,
            *args,
            **kwargs,
        )

    return contained
