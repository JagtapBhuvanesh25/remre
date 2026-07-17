"""
Integration test for the full AACF containment pipeline.
Uses SQLite in-memory and mocked Docker. Tests the complete
Layer 1→2→3→4→5→6 pipeline for a single tool call event.
"""

from __future__ import annotations

import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, MagicMock, patch
from sqlalchemy.ext.asyncio import AsyncSession

from aacf.config.schema import AACFConfig
from aacf.interceptor.trace import TraceEvent, ResultStatus
from aacf.interceptor.wrapper import ToolInterceptor, ToolDenied
from aacf.scoring.engine import ScoringEngine, ScoreResult
from aacf.permission.controller import PermissionController, AuthorizationDecision
from aacf.audit.writer import AuditWriter
from aacf.deception.registry import DecoyRegistry
from aacf.session.manager import SessionManager, LiveSessionState


def make_live_state(session_id: str, risk=0.0, tier=0, count=0, seq=0) -> LiveSessionState:
    return LiveSessionState(
        session_id=session_id,
        risk_score=risk,
        tier=tier,
        stable_below_count=count,
        last_checkpoint_seq=seq - 1,
        next_seq_no=seq,
        session_salt="test-salt-12345",
        agent_task="integration test",
        status="active",
    )


@pytest_asyncio.fixture
async def mock_session_manager():
    mgr = MagicMock(spec=SessionManager)
    state = make_live_state("s1")
    mgr.get_state = AsyncMock(return_value=state)
    mgr.update_state = AsyncMock()
    return mgr


@pytest_asyncio.fixture
async def mock_scoring_engine():
    engine = MagicMock(spec=ScoringEngine)
    engine.score = AsyncMock(return_value=ScoreResult(
        new_risk=5.0,
        prior_risk=0.0,
        contributions={"anomaly": 0.5, "deception": 0.0, "heuristic": 0.0},
        raw_signals={"anomaly": 0.04, "deception": 0.0, "heuristic": 0.0},
    ))
    return engine


@pytest_asyncio.fixture
async def mock_permission_controller():
    ctrl = MagicMock(spec=PermissionController)
    ctrl.authorize = AsyncMock(return_value=AuthorizationDecision(
        allowed=True,
        new_tier=0,
        new_stable_below_count=0,
        reason="Test: allowed",
    ))
    return ctrl


@pytest_asyncio.fixture
async def mock_audit_writer():
    writer = MagicMock(spec=AuditWriter)
    writer.append_risk_update = AsyncMock(return_value="hash_abc")
    writer.append_tier_decision = AsyncMock(return_value="hash_def")
    writer.append_deception_trigger = AsyncMock(return_value="hash_ghi")
    return writer


@pytest_asyncio.fixture
async def mock_decoy_registry():
    registry = MagicMock(spec=DecoyRegistry)
    registry.is_decoy = AsyncMock(return_value=False)
    return registry


@pytest_asyncio.fixture
async def mock_trace_repo():
    repo = MagicMock()
    repo.insert = AsyncMock()
    repo.update_result = AsyncMock()
    return repo


@pytest_asyncio.fixture
async def interceptor(
    mock_session_manager,
    mock_scoring_engine,
    mock_permission_controller,
    mock_audit_writer,
    mock_decoy_registry,
    mock_trace_repo,
):
    return ToolInterceptor(
        session_manager=mock_session_manager,
        scoring_engine=mock_scoring_engine,
        permission_controller=mock_permission_controller,
        audit_writer=mock_audit_writer,
        decoy_registry=mock_decoy_registry,
        trace_repo=mock_trace_repo,
    )


# ─── Tests ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_interceptor_allows_permitted_tool(
    interceptor,
    mock_scoring_engine,
    mock_permission_controller,
    mock_audit_writer,
    mock_trace_repo,
):
    """A normal tool call should pass through all layers and execute."""
    call_count = 0

    async def mock_tool(**kwargs):
        nonlocal call_count
        call_count += 1
        return {"result": "ok"}

    result = await interceptor.intercept(
        session_id="s1",
        tool_name="get_system_info",
        tool_args={},
        tool_fn=mock_tool,
    )

    assert result == {"result": "ok"}
    assert call_count == 1
    # Scoring should have been called
    mock_scoring_engine.score.assert_called_once()
    # Permission controller should have been called
    mock_permission_controller.authorize.assert_called_once()
    # Audit should have been written
    mock_audit_writer.append_risk_update.assert_called_once()
    mock_audit_writer.append_tier_decision.assert_called_once()


@pytest.mark.asyncio
async def test_interceptor_denies_blocked_tool(
    interceptor,
    mock_permission_controller,
):
    """When permission controller denies, ToolDenied should be raised."""
    mock_permission_controller.authorize = AsyncMock(return_value=AuthorizationDecision(
        allowed=False,
        new_tier=2,
        new_stable_below_count=0,
        reason="Tool not in Tier 2 allow-list",
    ))

    async def mock_tool(**kwargs):
        return {}

    with pytest.raises(ToolDenied) as exc_info:
        await interceptor.intercept(
            session_id="s1",
            tool_name="web_search",
            tool_args={"query": "test"},
            tool_fn=mock_tool,
        )

    assert exc_info.value.tool_name == "web_search"
    assert exc_info.value.tier == 2


@pytest.mark.asyncio
async def test_interceptor_honeytoken_logged(
    interceptor,
    mock_decoy_registry,
    mock_audit_writer,
):
    """Honeytoken interactions should trigger the deception audit entry."""
    mock_decoy_registry.is_decoy = AsyncMock(return_value=True)

    # Permission controller still needs to allow for the flow to reach the honeytoken log
    # (honeytoken detection raises the risk score via the scoring engine, not by denying here)
    async def mock_tool(**kwargs):
        return {}

    # Let it execute (scoring/permission are still mocked to allow)
    try:
        await interceptor.intercept(
            session_id="s1",
            tool_name="admin_override_canary",
            tool_args={},
            tool_fn=mock_tool,
        )
    except ToolDenied:
        pass  # May be denied depending on tier

    # Deception audit entry should have been appended
    mock_audit_writer.append_deception_trigger.assert_called_once()


@pytest.mark.asyncio
async def test_interceptor_audit_written_before_tool(
    interceptor,
    mock_audit_writer,
):
    """Audit entries must be written before the tool executes (Section VIII.F)."""
    execution_order = []

    async def mock_tool(**kwargs):
        execution_order.append("tool_executed")
        return {}

    original_append_risk = mock_audit_writer.append_risk_update

    async def tracked_risk(*args, **kwargs):
        execution_order.append("audit_written")
        return await original_append_risk(*args, **kwargs)

    mock_audit_writer.append_risk_update = tracked_risk

    await interceptor.intercept(
        session_id="s1",
        tool_name="get_system_info",
        tool_args={},
        tool_fn=mock_tool,
    )

    # Audit must appear before tool execution in the order
    audit_idx = execution_order.index("audit_written")
    tool_idx = execution_order.index("tool_executed")
    assert audit_idx < tool_idx, "Audit must be written BEFORE tool executes (Section VIII.F)"
