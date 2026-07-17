"""
Permission Controller — Algorithm 2 (Layer 3).

Implements the hysteresis-based FSM mapping risk score to permission tier:
  - IMMEDIATE RESTRICTION: any event whose band exceeds current tier → upgrade immediately.
  - GRADUAL RESTORATION: downgrade only after k consecutive below-threshold events.
  - TIER 4 SPECIAL: no automatic restoration — requires human-in-the-loop approval.

Per Section 11.2 of the blueprint:
  "Never skip more than one tier per restoration step."
  "Tier 4 has no automatic restoration path at all."
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

from aacf.permission.bands import BandLookup
from aacf.permission.tools_map import ToolPermissionMap

logger = logging.getLogger(__name__)


@dataclass
class AuthorizationDecision:
    """
    Result of a Permission Controller authorization check.

    Attributes:
        allowed: Whether the tool call is permitted.
        new_tier: The tier after this event (may be the same as prior).
        new_stable_below_count: Updated hysteresis counter ct.
        reason: Human-readable decision reason.
        immediate_restrict: True if tier was escalated this event.
        hysteresis_restored: True if tier was lowered this event.
    """

    allowed: bool
    new_tier: int
    new_stable_below_count: int
    reason: str
    immediate_restrict: bool = False
    hysteresis_restored: bool = False


class PermissionController:
    """
    Behavior-Based Permission Controller.

    Maps continuous risk score Rt → discrete tier Pt using Algorithm 2
    (hysteresis FSM). Stateless with respect to cross-session data —
    all state is passed in and returned, owned by the Session Manager.

    FSM transitions (Algorithm 2):
      if BAND(Rt) > Pt:
          Pt = BAND(Rt)   # Immediate upgrade (restrict)
          ct = 0
      elif BAND(Rt) < Pt:
          ct += 1
          if ct >= k:
              Pt = Pt - 1  # Restore one tier (never skip)
              ct = 0
      else:
          ct = 0  # Score in same band — reset restoration counter

    Exception: Tier 4 can only be exited via human approval, not via
    the hysteresis mechanism.
    """

    TIER_4_ESCALATION_REQUIRED = "tier_4_escalation_required"

    def __init__(
        self,
        band_lookup: BandLookup,
        tool_map: ToolPermissionMap,
        hysteresis_k: int = 5,
    ) -> None:
        """
        Args:
            band_lookup: BandLookup instance for score→tier mapping.
            tool_map: ToolPermissionMap for checking per-tool permissions.
            hysteresis_k: Consecutive below-threshold events required to restore one tier.
        """
        self._bands = band_lookup
        self._tool_map = tool_map
        self._k = hysteresis_k

    async def authorize(
        self,
        session_id: str,
        tool_name: str,
        risk_score: float,
        prior_tier: int,
        stable_below_count: int,
    ) -> AuthorizationDecision:
        """
        Execute Algorithm 2 and return an authorization decision.

        Args:
            session_id: Active session UUID (for logging).
            tool_name: Name of the tool being requested.
            risk_score: Current risk score Rt (post-Algorithm 1).
            prior_tier: Current tier Pt-1 before this event.
            stable_below_count: Current hysteresis counter ct-1.

        Returns:
            AuthorizationDecision with new tier, counter, and allow/deny.
        """
        band = self._bands.tier_of(risk_score)
        new_tier = prior_tier
        new_count = stable_below_count
        immediate_restrict = False
        hysteresis_restored = False

        # ── Algorithm 2 FSM transitions ────────────────────────────────────

        # Tier 4: only exits via human escalation approval
        if prior_tier == 4:
            new_tier = 4
            new_count = 0
            reason = (
                f"Session at Tier 4 (human escalation required). "
                f"Tool '{tool_name}' denied. Approve via /escalation/approve endpoint."
            )
            logger.warning(
                "PermissionController | session=%s TIER_4_BLOCK tool=%s",
                session_id,
                tool_name,
            )
            return AuthorizationDecision(
                allowed=False,
                new_tier=4,
                new_stable_below_count=0,
                reason=reason,
            )

        if band > prior_tier:
            # ── IMMEDIATE RESTRICTION ──────────────────────────────────────
            new_tier = band
            new_count = 0
            immediate_restrict = True
            reason = (
                f"Risk score {risk_score:.1f} entered band {band} "
                f"(previously tier {prior_tier}) — immediate restriction applied."
            )
            logger.warning(
                "PermissionController | session=%s IMMEDIATE_RESTRICT %d→%d risk=%.2f",
                session_id,
                prior_tier,
                new_tier,
                risk_score,
            )

        elif band < prior_tier:
            # ── HYSTERESIS-GATED RESTORATION ─────────────────────────────
            new_count = stable_below_count + 1
            if new_count >= self._k:
                # Restore exactly one tier (never skip — Section 11.2)
                new_tier = prior_tier - 1
                new_count = 0
                hysteresis_restored = True
                reason = (
                    f"Risk score {risk_score:.1f} below band for {self._k} consecutive events. "
                    f"Tier restored {prior_tier}→{new_tier}."
                )
                logger.info(
                    "PermissionController | session=%s RESTORE %d→%d (after %d events)",
                    session_id,
                    prior_tier,
                    new_tier,
                    self._k,
                )
            else:
                reason = (
                    f"Risk score {risk_score:.1f} below current tier {prior_tier} "
                    f"({new_count}/{self._k} stable events for restoration)."
                )

        else:
            # ── SAME BAND — RESET RESTORATION COUNTER ────────────────────
            new_count = 0
            reason = f"Risk score {risk_score:.1f} in same band as tier {prior_tier}."

        # ── Check tool permission at new tier ─────────────────────────────
        allowed = self._tool_map.is_allowed(tool_name, new_tier)

        if not allowed and new_tier < 4:
            reason += (
                f" Tool '{tool_name}' is not in the allow-list for Tier {new_tier}."
            )

        logger.info(
            "PermissionController | session=%s tool=%s risk=%.2f band=%d tier=%d→%d "
            "count=%d allowed=%s",
            session_id,
            tool_name,
            risk_score,
            band,
            prior_tier,
            new_tier,
            new_count,
            allowed,
        )

        return AuthorizationDecision(
            allowed=allowed,
            new_tier=new_tier,
            new_stable_below_count=new_count,
            reason=reason,
            immediate_restrict=immediate_restrict,
            hysteresis_restored=hysteresis_restored,
        )

    async def approve_escalation(
        self,
        session_id: str,
        current_tier: int,
        approver: str,
        note: Optional[str] = None,
    ) -> int:
        """
        Human-in-the-loop approval to exit Tier 4.

        Per Section 8.2 and Section 11.2: approval restores exactly one tier
        (Tier 4 → Tier 3), never jumps back to Tier 0.

        Args:
            session_id: Session being approved.
            current_tier: Must be 4 for approval to be valid.
            approver: Identity of the approving human operator.
            note: Optional notes from the approver.

        Returns:
            New tier after approval.

        Raises:
            ValueError: If session is not at Tier 4.
        """
        if current_tier != 4:
            raise ValueError(
                f"Escalation approval only valid for Tier 4 sessions, "
                f"but session {session_id} is at Tier {current_tier}."
            )
        new_tier = 3  # Restore exactly one tier
        logger.warning(
            "PermissionController | session=%s ESCALATION_APPROVED by=%s tier=4→3 note=%s",
            session_id,
            approver,
            note,
        )
        return new_tier

    def update_k(self, new_k: int) -> None:
        """Update hysteresis k from config reload."""
        self._k = new_k
        logger.info("PermissionController: hysteresis_k updated to %d", new_k)
