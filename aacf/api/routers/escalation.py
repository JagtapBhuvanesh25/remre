"""
Escalation API router — POST /sessions/{id}/escalation/approve
Human-in-the-loop sign-off for Tier 4 sessions.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from aacf.api.auth import TokenData, require_operator

logger = logging.getLogger(__name__)
router = APIRouter(tags=["escalation"])


class ApproveEscalationRequest(BaseModel):
    approver: str
    note: Optional[str] = None


class ApproveEscalationResponse(BaseModel):
    new_tier: int
    session_id: str
    approver: str
    message: str


@router.post(
    "/sessions/{session_id}/escalation/approve",
    response_model=ApproveEscalationResponse,
)
async def approve_escalation(
    session_id: str,
    body: ApproveEscalationRequest,
    request: Request,
    _user: TokenData = Depends(require_operator),
) -> ApproveEscalationResponse:
    """
    POST /sessions/{id}/escalation/approve — Human-in-the-loop sign-off.

    Per Section 8.2: restores exactly one tier (4 → 3), never jumps back to 0.
    Returns 409 if session is not currently at Tier 4.
    """
    session_mgr = request.app.state.session_manager
    permission_ctrl = request.app.state.permission_controller
    audit_writer = request.app.state.audit_writer

    try:
        state = await session_mgr.get_state(session_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found.")

    if state.tier != 4:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Session {session_id} is at Tier {state.tier}, not Tier 4. "
                "Escalation approval only valid for Tier 4 sessions."
            ),
        )

    # Permission controller validates and returns new tier
    new_tier = await permission_ctrl.approve_escalation(
        session_id=session_id,
        current_tier=state.tier,
        approver=body.approver,
        note=body.note,
    )

    # Update session state
    await session_mgr.apply_escalation_approval(session_id, new_tier)

    # Audit the human-approval event
    seq_no = state.last_checkpoint_seq + 1
    await audit_writer.append_tier_decision(
        session_id=session_id,
        seq_no=seq_no,
        old_tier=4,
        new_tier=new_tier,
        risk_score=state.risk_score,
        reason=f"Human escalation approved by {body.approver}. Note: {body.note or 'none'}",
        tool_name="[human_approval]",
    )

    logger.warning(
        "API | ESCALATION APPROVED session=%s by=%s tier=4→%d",
        session_id,
        body.approver,
        new_tier,
    )

    return ApproveEscalationResponse(
        new_tier=new_tier,
        session_id=session_id,
        approver=body.approver,
        message=f"Session restored to Tier {new_tier}. Monitoring continues.",
    )
