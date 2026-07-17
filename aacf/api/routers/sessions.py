"""
Sessions API router — POST /sessions, GET /sessions/{id}/state,
GET /sessions/{id}/events, GET /sessions/{id}/audit
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel

from aacf.api.auth import TokenData, require_operator, require_viewer

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/sessions", tags=["sessions"])


# ─── Request / Response Models ────────────────────────────────────────────────

class CreateSessionRequest(BaseModel):
    agent_task: str


class CreateSessionResponse(BaseModel):
    session_id: str
    status: str


class SessionStateResponse(BaseModel):
    session_id: str
    risk_score: float
    tier: int
    stable_below_count: int
    last_event_seq: int
    status: str


class TraceEventResponse(BaseModel):
    session_id: str
    seq_no: int
    ts: str
    tool: str
    args_hash: str
    result_status: str
    latency_ms: Optional[int]
    is_honeytoken: bool
    risk_score_at_event: Optional[float]
    tier_at_event: Optional[int]


class AuditEntryResponse(BaseModel):
    id: Optional[int]
    session_id: str
    seq_no: int
    ts: str
    event_type: str
    payload: Dict[str, Any]
    prev_hash: str
    entry_hash: str
    config_version: str


# ─── Endpoints ────────────────────────────────────────────────────────────────

@router.post("", response_model=CreateSessionResponse, status_code=status.HTTP_201_CREATED)
async def create_session(
    body: CreateSessionRequest,
    request: Request,
    _user: TokenData = Depends(require_operator),
) -> CreateSessionResponse:
    """
    POST /sessions — Create a new AACF-monitored agent session.
    Initializes risk state (Rt=0), tier (Pt=0), generates session salt,
    materializes honeytokens.
    """
    session_mgr = request.app.state.session_manager
    decoy_registry = request.app.state.decoy_registry
    config = request.app.state.config

    state = await session_mgr.create_session(agent_task=body.agent_task)

    # Materialize honeytokens for this session
    await decoy_registry.materialize(
        state.session_id,
        num_decoys=config.honeytoken.num_decoys_per_session,
    )

    logger.info("API | POST /sessions → %s", state.session_id)
    return CreateSessionResponse(session_id=state.session_id, status="active")


@router.get("/{session_id}/state", response_model=SessionStateResponse)
async def get_session_state(
    session_id: str,
    request: Request,
    _user: TokenData = Depends(require_viewer),
) -> SessionStateResponse:
    """GET /sessions/{id}/state — Current live risk state (polled by dashboard)."""
    session_mgr = request.app.state.session_manager
    try:
        state = await session_mgr.get_state(session_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found.")

    return SessionStateResponse(
        session_id=state.session_id,
        risk_score=round(state.risk_score, 4),
        tier=state.tier,
        stable_below_count=state.stable_below_count,
        last_event_seq=state.last_checkpoint_seq,
        status=state.status,
    )


@router.get("/{session_id}/events", response_model=List[TraceEventResponse])
async def get_session_events(
    session_id: str,
    request: Request,
    since_seq: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _user: TokenData = Depends(require_viewer),
) -> List[TraceEventResponse]:
    """GET /sessions/{id}/events — Trace event history with incremental polling."""
    trace_repo = request.app.state.trace_repo
    events = await trace_repo.get_by_session(
        session_id, since_seq=since_seq, limit=limit, offset=offset
    )
    return [
        TraceEventResponse(
            session_id=e.session_id,
            seq_no=e.seq_no,
            ts=e.ts,
            tool=e.tool,
            args_hash=e.args_hash,
            result_status=e.result_status,
            latency_ms=e.latency_ms,
            is_honeytoken=bool(e.is_honeytoken),
            risk_score_at_event=e.risk_score_at_event,
            tier_at_event=e.tier_at_event,
        )
        for e in events
    ]


@router.get("/{session_id}/audit", response_model=List[AuditEntryResponse])
async def get_session_audit(
    session_id: str,
    request: Request,
    _user: TokenData = Depends(require_viewer),
) -> List[AuditEntryResponse]:
    """GET /sessions/{id}/audit — Raw audit chain for the Audit Explorer page."""
    audit_repo = request.app.state.audit_repo
    entries = await audit_repo.get_all_entries(session_id)
    return [
        AuditEntryResponse(
            id=e.get("id"),
            session_id=e["session_id"],
            seq_no=e["seq_no"],
            ts=e["ts"],
            event_type=e["event_type"],
            payload=json.loads(e["payload"]) if isinstance(e["payload"], str) else e["payload"],
            prev_hash=e["prev_hash"],
            entry_hash=e["entry_hash"],
            config_version=e["config_version"],
        )
        for e in entries
    ]


@router.get("", response_model=List[Dict[str, Any]])
async def list_sessions(
    request: Request,
    _user: TokenData = Depends(require_viewer),
) -> List[Dict[str, Any]]:
    """GET /sessions — List all sessions (for dashboard home page)."""
    session_repo = request.app.state.session_repo
    sessions = await session_repo.get_all()
    session_mgr = request.app.state.session_manager

    result = []
    for s in sessions:
        # Augment with live state if available
        live_risk = None
        live_tier = None
        try:
            live_state = await session_mgr.get_state(s.id)
            live_risk = live_state.risk_score
            live_tier = live_state.tier
        except Exception:
            pass

        result.append({
            "id": s.id,
            "started_at": s.started_at,
            "ended_at": s.ended_at,
            "agent_task": s.agent_task,
            "status": s.status,
            "risk_score": live_risk,
            "tier": live_tier,
        })
    return result
