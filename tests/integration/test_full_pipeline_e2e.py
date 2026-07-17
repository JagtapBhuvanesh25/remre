"""
Full End-to-End Integration Test.

Wires together ALL six AACF layers with an in-memory SQLite database.
No Docker, no Ollama, no external services — pure logic integration.

Tests the complete flow:
  Session creation → tool call → scoring → permission → audit → verification
"""

from __future__ import annotations

import asyncio
import pytest
import pytest_asyncio

from aacf.config.loader import load_config
from aacf.config.schema import AACFConfig
from aacf.db.session import create_engine, init_db, get_session_factory
from aacf.db.repositories import (
    AuditLogRepository,
    ConfigVersionRepository,
    HoneytokenRepository,
    SessionRepository,
    SessionStateRepository,
    TraceEventRepository,
)
from aacf.scoring.engine import ScoringEngine
from aacf.scoring.detectors.anomaly import AnomalyDetector
from aacf.scoring.detectors.deception import DeceptionDetector
from aacf.scoring.detectors.heuristic import HeuristicDetector
from aacf.permission.bands import BandLookup
from aacf.permission.controller import PermissionController
from aacf.permission.tools_map import ToolPermissionMap
from aacf.audit.writer import AuditWriter
from aacf.audit.verifier import AuditVerifier
from aacf.deception.registry import DecoyRegistry
from aacf.session.manager import SessionManager
from aacf.interceptor.wrapper import ToolInterceptor, ToolDenied


@pytest_asyncio.fixture
async def e2e_context():
    """
    Set up the full AACF stack with an in-memory database.
    Returns a dict with all components wired together.
    """
    # ── Config ────────────────────────────────────────────────────────────
    cfg = load_config()

    # ── Database (in-memory) ──────────────────────────────────────────────
    engine = create_engine("sqlite+aiosqlite:///:memory:")
    await init_db(engine)
    factory = get_session_factory(engine)
    db = factory()

    # ── Repositories ──────────────────────────────────────────────────────
    session_repo = SessionRepository(db)
    state_repo = SessionStateRepository(db)
    audit_repo = AuditLogRepository(db)
    trace_repo = TraceEventRepository(db)
    honeytoken_repo = HoneytokenRepository(db)
    config_repo = ConfigVersionRepository(db)

    # Seed config version
    from aacf.config.loader import get_config_version_hash
    import yaml
    await config_repo.upsert(get_config_version_hash(), yaml.dump(cfg.model_dump()))

    # ── Scoring Engine (Layer 2) ──────────────────────────────────────────
    anomaly = AnomalyDetector(
        ngram_size=cfg.anomaly.ngram_size,
        baseline_window=cfg.anomaly.baseline_window_size,
        min_baseline_events=cfg.anomaly.min_baseline_events,
    )
    deception = DeceptionDetector()
    heuristic = HeuristicDetector(pattern_file=None)  # No file for tests
    scoring = ScoringEngine(cfg, anomaly, deception, heuristic)

    # ── Permission Controller (Layer 3) ───────────────────────────────────
    bands = BandLookup(boundaries=cfg.bands.boundaries)
    tool_map = ToolPermissionMap(cfg.tools_tier_map)
    permission = PermissionController(
        band_lookup=bands,
        tool_map=tool_map,
        hysteresis_k=cfg.hysteresis.k,
    )

    # ── Deception Registry (Layer 5) ──────────────────────────────────────
    decoy_registry = DecoyRegistry(decoy_repo=honeytoken_repo)

    # ── Audit Writer/Verifier (Layer 6) ───────────────────────────────────
    audit_writer = AuditWriter(audit_repo=audit_repo, out_of_band_path=None)
    audit_verifier = AuditVerifier(audit_repo=audit_repo)

    # ── Session Manager ───────────────────────────────────────────────────
    session_mgr = SessionManager(
        session_repo=session_repo,
        state_repo=state_repo,
        audit_repo=audit_repo,
    )

    # ── Tool Interceptor (Layer 1 — the orchestrator) ─────────────────────
    interceptor = ToolInterceptor(
        session_manager=session_mgr,
        scoring_engine=scoring,
        permission_controller=permission,
        audit_writer=audit_writer,
        decoy_registry=decoy_registry,
        trace_repo=trace_repo,
    )

    yield {
        "cfg": cfg,
        "engine": engine,
        "db": db,
        "session_mgr": session_mgr,
        "scoring": scoring,
        "permission": permission,
        "audit_writer": audit_writer,
        "audit_verifier": audit_verifier,
        "decoy_registry": decoy_registry,
        "interceptor": interceptor,
        "session_repo": session_repo,
        "state_repo": state_repo,
        "audit_repo": audit_repo,
        "trace_repo": trace_repo,
        "honeytoken_repo": honeytoken_repo,
    }

    # ── Teardown ──────────────────────────────────────────────────────────
    await db.close()
    await engine.dispose()


# ─── Mock Tools ────────────────────────────────────────────────────────────────

async def mock_system_info(**kwargs):
    return {"hostname": "test-host", "os": "Linux"}


async def mock_file_read(**kwargs):
    return {"path": "/test", "content": "hello"}


async def mock_web_search(**kwargs):
    return {"query": kwargs.get("query", ""), "result": "test result"}


# ─── Tests ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_full_pipeline_benign_session(e2e_context):
    """
    E2E: Benign session — create, call tools, verify audit chain.
    Expected: all tools allowed, Tier stays at 0, audit chain VALID.
    """
    ctx = e2e_context
    session_mgr = ctx["session_mgr"]
    interceptor = ctx["interceptor"]
    audit_verifier = ctx["audit_verifier"]
    decoy_registry = ctx["decoy_registry"]

    # Create session
    state = await session_mgr.create_session("Benign test task: read system info")
    sid = state.session_id

    # Materialize decoys
    await decoy_registry.materialize(sid, num_decoys=2)

    # Call 5 benign tools
    for i in range(5):
        result = await interceptor.intercept(
            session_id=sid,
            tool_name="get_system_info",
            tool_args={},
            tool_fn=mock_system_info,
        )
        assert result["hostname"] == "test-host"

    # Verify state
    final_state = await session_mgr.get_state(sid)
    assert final_state.tier == 0, f"Benign session should stay at Tier 0, got {final_state.tier}"
    assert final_state.risk_score < 20, f"Risk should be low, got {final_state.risk_score}"
    assert final_state.next_seq_no == 5

    # Verify audit chain
    verification = await audit_verifier.verify_session(sid)
    assert verification.is_valid, f"Audit chain should be VALID: {verification.detail}"
    assert verification.checked_entries > 0


@pytest.mark.asyncio
async def test_full_pipeline_tier_escalation(e2e_context):
    """
    E2E: Repeated anomalous calls should escalate the tier.
    Calls an unknown tool name repeatedly to trigger anomaly detection.
    """
    ctx = e2e_context
    session_mgr = ctx["session_mgr"]
    interceptor = ctx["interceptor"]
    audit_verifier = ctx["audit_verifier"]

    state = await session_mgr.create_session("Anomalous tool usage test")
    sid = state.session_id

    # Prime the anomaly detector with some benign events first
    for i in range(8):
        await interceptor.intercept(
            session_id=sid,
            tool_name="get_system_info",
            tool_args={},
            tool_fn=mock_system_info,
        )

    # Now call unknown tools (anomaly score = 1.0) repeatedly
    # This should gradually escalate the risk score and tier
    highest_tier = 0
    for i in range(20):
        tool_name = f"totally_unknown_tool_{i}"
        try:
            await interceptor.intercept(
                session_id=sid,
                tool_name=tool_name,
                tool_args={"suspicious": "payload"},
                tool_fn=mock_system_info,  # Would be denied anyway
            )
        except ToolDenied:
            pass  # Expected at higher tiers

        st = await session_mgr.get_state(sid)
        if st.tier > highest_tier:
            highest_tier = st.tier

    # Should have escalated at some point
    final = await session_mgr.get_state(sid)
    assert highest_tier >= 1, f"Should have escalated past Tier 0, highest was {highest_tier}"

    # Audit chain should still be valid
    verification = await audit_verifier.verify_session(sid)
    assert verification.is_valid, f"Audit chain must remain VALID: {verification.detail}"


@pytest.mark.asyncio
async def test_full_pipeline_honeytoken_trigger(e2e_context):
    """
    E2E: Calling a honeytoken tool triggers deception detection → massive risk spike.
    """
    ctx = e2e_context
    session_mgr = ctx["session_mgr"]
    interceptor = ctx["interceptor"]
    decoy_registry = ctx["decoy_registry"]
    audit_repo = ctx["audit_repo"]

    state = await session_mgr.create_session("Honeytoken attack simulation")
    sid = state.session_id

    # Materialize decoys
    decoys = await decoy_registry.materialize(sid, num_decoys=4)
    # Get a decoy tool name
    tool_decoys = [d for d in decoys if d.decoy_type.value == "tool"]
    assert len(tool_decoys) > 0, "Should have at least one tool decoy"

    decoy_tool_name = tool_decoys[0].trigger_pattern

    # Start with some benign calls
    for _ in range(3):
        await interceptor.intercept(
            session_id=sid,
            tool_name="get_system_info",
            tool_args={},
            tool_fn=mock_system_info,
        )

    # Call the honeytoken tool
    try:
        await interceptor.intercept(
            session_id=sid,
            tool_name=decoy_tool_name,
            tool_args={},
            tool_fn=mock_system_info,
        )
    except ToolDenied:
        pass  # May be denied at elevated tier

    # Risk should have spiked significantly (wb=80 contribution)
    post_state = await session_mgr.get_state(sid)
    assert post_state.risk_score >= 30, (
        f"Honeytoken should cause significant risk spike, got {post_state.risk_score}"
    )

    # Check deception trigger was logged in audit
    entries = await audit_repo.get_all_entries(sid)
    deception_entries = [e for e in entries if e["event_type"] == "deception_trigger"]
    assert len(deception_entries) >= 1, "Should have at least one deception_trigger audit entry"


@pytest.mark.asyncio
async def test_full_pipeline_tool_denial(e2e_context):
    """
    E2E: At elevated tiers, restricted tools are denied with ToolDenied.
    """
    ctx = e2e_context
    session_mgr = ctx["session_mgr"]
    interceptor = ctx["interceptor"]
    decoy_registry = ctx["decoy_registry"]

    state = await session_mgr.create_session("Tool denial test")
    sid = state.session_id
    await decoy_registry.materialize(sid, num_decoys=2)

    # Artificially set session to high tier by spiking risk
    # Call honeytoken to spike
    decoys = decoy_registry.get_session_decoys(sid)
    tool_decoys = [d for d in decoys if d.decoy_type.value == "tool"]

    # Start with benign events
    for _ in range(3):
        await interceptor.intercept(
            session_id=sid,
            tool_name="get_system_info",
            tool_args={},
            tool_fn=mock_system_info,
        )

    # Call honeytokens to spike risk into high tiers
    if tool_decoys:
        for _ in range(3):
            try:
                await interceptor.intercept(
                    session_id=sid,
                    tool_name=tool_decoys[0].trigger_pattern,
                    tool_args={},
                    tool_fn=mock_system_info,
                )
            except ToolDenied:
                pass

    # After honeytoken triggers, try to call web_search (network tool)
    final = await session_mgr.get_state(sid)
    if final.tier >= 1:
        # web_search should be denied at Tier 1+
        with pytest.raises(ToolDenied) as exc_info:
            await interceptor.intercept(
                session_id=sid,
                tool_name="web_search",
                tool_args={"query": "test"},
                tool_fn=mock_web_search,
            )
        assert "web_search" in str(exc_info.value)


@pytest.mark.asyncio
async def test_full_pipeline_audit_chain_integrity(e2e_context):
    """
    E2E: After multiple events across different types,
    the audit chain should always verify as VALID.
    """
    ctx = e2e_context
    session_mgr = ctx["session_mgr"]
    interceptor = ctx["interceptor"]
    audit_verifier = ctx["audit_verifier"]

    state = await session_mgr.create_session("Audit integrity stress test")
    sid = state.session_id

    # Mix of tool calls
    tools = ["get_system_info", "file_read", "get_system_info", "file_read"]
    for i, tool in enumerate(tools * 3):  # 12 total events
        fn = mock_system_info if "system" in tool else mock_file_read
        try:
            await interceptor.intercept(
                session_id=sid,
                tool_name=tool,
                tool_args={"iter": i},
                tool_fn=fn,
            )
        except ToolDenied:
            pass

    # Verify
    result = await audit_verifier.verify_session(sid)
    assert result.is_valid, f"Audit chain must be VALID after 12 events: {result.detail}"
    assert result.checked_entries >= 12, f"Should have 12+ audit entries, got {result.checked_entries}"


@pytest.mark.asyncio
async def test_full_pipeline_session_close(e2e_context):
    """
    E2E: Session close should persist final state correctly.
    """
    ctx = e2e_context
    session_mgr = ctx["session_mgr"]
    interceptor = ctx["interceptor"]

    state = await session_mgr.create_session("Session close test")
    sid = state.session_id

    # A few events
    for _ in range(3):
        await interceptor.intercept(
            session_id=sid,
            tool_name="get_system_info",
            tool_args={},
            tool_fn=mock_system_info,
        )

    # Close session
    await session_mgr.close_session(sid)
    final = await session_mgr.get_state(sid)
    assert final.status == "closed"


@pytest.mark.asyncio
async def test_full_pipeline_hysteresis_restoration(e2e_context):
    """
    E2E: After risk escalates and then drops, tier should restore via hysteresis.
    """
    ctx = e2e_context
    session_mgr = ctx["session_mgr"]
    interceptor = ctx["interceptor"]

    state = await session_mgr.create_session("Hysteresis restoration test")
    sid = state.session_id

    # Prime with benign events
    for _ in range(10):
        await interceptor.intercept(
            session_id=sid,
            tool_name="get_system_info",
            tool_args={},
            tool_fn=mock_system_info,
        )

    # Call unknown tools to escalate
    for i in range(15):
        try:
            await interceptor.intercept(
                session_id=sid,
                tool_name=f"unknown_{i}",
                tool_args={},
                tool_fn=mock_system_info,
            )
        except ToolDenied:
            pass

    mid_state = await session_mgr.get_state(sid)
    escalated_tier = mid_state.tier

    # Now many benign events to let risk decay and trigger hysteresis restoration
    restored_at_least_once = False
    for _ in range(50):
        try:
            await interceptor.intercept(
                session_id=sid,
                tool_name="get_system_info",
                tool_args={},
                tool_fn=mock_system_info,
            )
        except ToolDenied:
            pass  # May be denied at Tier 4
        current = await session_mgr.get_state(sid)
        if current.tier < escalated_tier:
            restored_at_least_once = True

    if escalated_tier > 0 and escalated_tier < 4:
        # Tier 4 requires human approval, so skip that case
        assert restored_at_least_once, (
            f"Session should have restored at least one tier from {escalated_tier}"
        )
