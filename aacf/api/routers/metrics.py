"""
Metrics API router — GET /sessions/{id}/metrics, GET /metrics/summary
Implements the Section XIII evaluation metric set.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request

from aacf.api.auth import TokenData, require_viewer

logger = logging.getLogger(__name__)
router = APIRouter(tags=["metrics"])


@router.get("/sessions/{session_id}/metrics")
async def get_session_metrics(
    session_id: str,
    request: Request,
    _user: TokenData = Depends(require_viewer),
) -> Dict[str, Any]:
    """
    GET /sessions/{id}/metrics — Per-session computed metrics (post-close only).
    """
    metrics_collector = request.app.state.metrics_collector
    try:
        result = await metrics_collector.compute_session_metrics(session_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found.")
    return result


@router.get("/metrics/summary")
async def get_metrics_summary(
    request: Request,
    _user: TokenData = Depends(require_viewer),
) -> Dict[str, Any]:
    """
    GET /metrics/summary — Aggregate Section XIII metrics across all closed sessions.
    """
    metrics_collector = request.app.state.metrics_collector
    return await metrics_collector.compute_summary()


@router.get("/health")
async def health_check(request: Request) -> Dict[str, Any]:
    """
    GET /health — Liveness/readiness check (Monitoring Service).
    Returns controller, DB, and container pool status.
    """
    health = request.app.state.health_service
    return await health.check()
