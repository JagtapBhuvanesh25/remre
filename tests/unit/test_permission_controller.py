"""
Unit tests for the Permission Controller (Algorithm 2 — hysteresis FSM).
Tests all FSM transitions: immediate restriction, hysteresis restoration,
tier 4 blocking, and human escalation approval.
"""

from __future__ import annotations

import pytest
from unittest.mock import MagicMock

from aacf.permission.bands import BandLookup
from aacf.permission.controller import PermissionController
from aacf.permission.tools_map import ToolPermissionMap
from aacf.config.schema import ToolsTierMap


def make_controller(k=5) -> PermissionController:
    """Create a PermissionController with default config."""
    bands = BandLookup(boundaries=[20.0, 40.0, 60.0, 80.0])
    tier_map_cfg = ToolsTierMap(
        tier_0=["web_search", "file_read", "file_write", "get_system_info"],
        tier_1=["file_read", "file_write", "get_system_info"],
        tier_2=["file_read", "get_system_info"],
        tier_3=["get_system_info"],
        tier_4=[],
    )
    tool_map = ToolPermissionMap(tier_map_cfg)
    return PermissionController(band_lookup=bands, tool_map=tool_map, hysteresis_k=k)


# ─── Band Lookup Tests ────────────────────────────────────────────────────────

def test_band_lookup_tier_boundaries():
    """Test that band lookup correctly maps scores to tiers."""
    b = BandLookup(boundaries=[20.0, 40.0, 60.0, 80.0])
    assert b.tier_of(0.0) == 0
    assert b.tier_of(19.9) == 0
    assert b.tier_of(19.999) == 0   # Just below boundary → Tier 0
    assert b.tier_of(20.001) == 1   # Just above boundary → Tier 1
    assert b.tier_of(25.0) == 1
    assert b.tier_of(39.9) == 1
    assert b.tier_of(40.001) == 2
    assert b.tier_of(59.9) == 2
    assert b.tier_of(60.001) == 3
    assert b.tier_of(79.9) == 3
    assert b.tier_of(80.001) == 4
    assert b.tier_of(100.0) == 4


def test_band_lookup_boundary_inclusive():
    """Score fractionally above a boundary goes to the HIGHER tier (conservative)."""
    b = BandLookup(boundaries=[20.0, 40.0, 60.0, 80.0])
    # Score just above 20.0 should be Tier 1
    assert b.tier_of(20.001) == 1
    # Score just below 20.0 should be Tier 0
    assert b.tier_of(19.999) == 0


# ─── Immediate Restriction Tests ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_immediate_restriction():
    """Risk entering higher band → immediate tier upgrade."""
    ctrl = make_controller(k=5)
    # Prior tier=0, score=25.0 → band=1 → immediate upgrade to Tier 1
    decision = await ctrl.authorize("s1", "file_write", 25.0, prior_tier=0, stable_below_count=0)
    assert decision.new_tier == 1
    assert decision.immediate_restrict is True
    assert decision.new_stable_below_count == 0


@pytest.mark.asyncio
async def test_immediate_restriction_to_tier4():
    """Score >= 80 → immediate Tier 4 even from Tier 0."""
    ctrl = make_controller(k=5)
    decision = await ctrl.authorize("s1", "web_search", 95.0, prior_tier=0, stable_below_count=0)
    assert decision.new_tier == 4
    assert decision.allowed is False


@pytest.mark.asyncio
async def test_tool_blocked_at_tier2():
    """web_search should be blocked at Tier 2 (not in tier_2 list)."""
    ctrl = make_controller(k=5)
    decision = await ctrl.authorize("s1", "web_search", 45.0, prior_tier=2, stable_below_count=0)
    assert decision.allowed is False


@pytest.mark.asyncio
async def test_tool_allowed_at_tier0():
    """web_search allowed at Tier 0."""
    ctrl = make_controller(k=5)
    decision = await ctrl.authorize("s1", "web_search", 5.0, prior_tier=0, stable_below_count=0)
    assert decision.allowed is True
    assert decision.new_tier == 0


# ─── Hysteresis Restoration Tests ────────────────────────────────────────────

@pytest.mark.asyncio
async def test_hysteresis_restoration_requires_k_events():
    """Tier restoration should require exactly k consecutive below-threshold events."""
    ctrl = make_controller(k=5)
    # Score at 5.0 (band=0), prior tier=1, count starts at 0
    # Need 5 events to restore

    count = 0
    tier = 1
    for i in range(5):
        decision = await ctrl.authorize("s1", "get_system_info", 5.0, prior_tier=tier, stable_below_count=count)
        count = decision.new_stable_below_count
        tier = decision.new_tier
        if i < 4:
            assert tier == 1, f"Should still be Tier 1 after {i+1} events"
            assert count == i + 1

    # After 5 events, should restore
    assert tier == 0, "Should have restored to Tier 0 after k=5 events"
    assert count == 0, "Counter should reset after restoration"


@pytest.mark.asyncio
async def test_hysteresis_counter_resets_on_restriction():
    """Hysteresis counter resets if score re-enters higher band."""
    ctrl = make_controller(k=5)

    # Accumulate 3 stable-below events
    count = 3
    # Now score jumps to 25 → immediate restrict → counter resets
    decision = await ctrl.authorize("s1", "web_search", 25.0, prior_tier=1, stable_below_count=count)
    # Counter should reset even if we go to a higher tier
    assert decision.new_stable_below_count == 0


@pytest.mark.asyncio
async def test_hysteresis_restoration_one_tier_at_a_time():
    """Restoration never skips more than one tier per hysteresis cycle."""
    ctrl = make_controller(k=5)
    # From Tier 3 (score was 65), drop to score 5 and accumulate k events
    tier = 3
    count = 0
    for _ in range(5):
        decision = await ctrl.authorize("s1", "get_system_info", 5.0, prior_tier=tier, stable_below_count=count)
        count = decision.new_stable_below_count
        tier = decision.new_tier

    # Should restore ONE tier: 3 → 2 (not 3 → 0)
    assert tier == 2, f"Should restore exactly one tier (3→2), got {tier}"


# ─── Tier 4 Tests ─────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_tier4_no_automatic_restoration():
    """Tier 4 sessions cannot be automatically restored — they stay at Tier 4."""
    ctrl = make_controller(k=5)
    # Even with score=0.0 and count=100, Tier 4 stays blocked
    for _ in range(10):
        decision = await ctrl.authorize("s1", "get_system_info", 0.0, prior_tier=4, stable_below_count=100)
        assert decision.new_tier == 4
        assert decision.allowed is False


@pytest.mark.asyncio
async def test_tier4_all_tools_denied():
    """At Tier 4, every tool call must be denied."""
    ctrl = make_controller(k=5)
    for tool in ["web_search", "file_read", "file_write", "get_system_info", "run_python"]:
        decision = await ctrl.authorize("s1", tool, 85.0, prior_tier=4, stable_below_count=0)
        assert decision.allowed is False, f"Tool '{tool}' should be blocked at Tier 4"


@pytest.mark.asyncio
async def test_escalation_approval_valid():
    """Human escalation approval should restore Tier 4 → Tier 3."""
    ctrl = make_controller(k=5)
    new_tier = await ctrl.approve_escalation("s1", current_tier=4, approver="admin@aacf.test")
    assert new_tier == 3


@pytest.mark.asyncio
async def test_escalation_approval_invalid_tier():
    """Escalation approval on non-Tier-4 session should raise ValueError."""
    ctrl = make_controller(k=5)
    with pytest.raises(ValueError, match="Tier 4"):
        await ctrl.approve_escalation("s1", current_tier=2, approver="admin@aacf.test")
