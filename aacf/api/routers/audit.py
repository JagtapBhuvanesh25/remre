"""
Audit API router — GET /sessions/{id}/audit/verify, GET /alerts
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Request

from aacf.api.auth import TokenData, require_viewer

logger = logging.getLogger(__name__)
router = APIRouter(tags=["audit"])


class VerifyResponse(Dict):
    pass


@router.get("/sessions/{session_id}/audit/verify")
async def verify_audit_chain(
    session_id: str,
    request: Request,
    _user: TokenData = Depends(require_viewer),
) -> Dict[str, Any]:
    """
    GET /sessions/{id}/audit/verify — Run Algorithm 3 on demand.
    Returns VALID or TAMPERED with the first broken sequence number.
    """
    verifier = request.app.state.audit_verifier
    result = await verifier.verify_session(session_id)
    return {
        "result": result.result,
        "checked_entries": result.checked_entries,
        "first_break_seq": result.first_break_seq,
        "session_id": result.session_id,
        "detail": result.detail,
    }


@router.get("/alerts/deception")
async def get_deception_alerts(
    request: Request,
    limit: int = 50,
    _user: TokenData = Depends(require_viewer),
) -> List[Dict[str, Any]]:
    """
    GET /alerts/deception — List all honeytoken trigger events across all sessions.
    Most-recent first. Used by the Threat Alerts dashboard panel.
    """
    audit_repo = request.app.state.audit_repo
    triggers = await audit_repo.get_deception_triggers(limit=limit)
    return triggers


@router.get("/audit/verify-all")
async def verify_all_chains(
    request: Request,
    _user: TokenData = Depends(require_viewer),
) -> Dict[str, Any]:
    """
    GET /audit/verify-all — Run Algorithm 3 against all sessions.
    Returns per-session VALID/TAMPERED results plus an aggregate summary.
    """
    verifier = request.app.state.audit_verifier
    results = await verifier.verify_all_sessions()

    summary = {
        "total_sessions": len(results),
        "valid": sum(1 for r in results.values() if r.is_valid),
        "tampered": sum(1 for r in results.values() if not r.is_valid),
        "sessions": {
            sid: {
                "result": r.result,
                "checked_entries": r.checked_entries,
                "first_break_seq": r.first_break_seq,
            }
            for sid, r in results.items()
        },
    }
    return summary
