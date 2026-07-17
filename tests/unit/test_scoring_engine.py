"""
Unit tests for the Risk Scoring Engine (Algorithm 1).
Tests Eq. (1): Rt = clamp(λ·Rt-1 + Σᵢ wᵢ·sᵢ(t), 0, 100)

These tests are designed to run WITHOUT Docker, Ollama, or a live DB.
All dependencies are mocked/injected.
"""

from __future__ import annotations

import pytest
import pytest_asyncio
from unittest.mock import MagicMock, patch

from aacf.config.schema import AACFConfig, RiskWeightsConfig, BandConfig, HysteresisConfig
from aacf.interceptor.trace import TraceEvent, ResultStatus
from aacf.scoring.engine import ScoringEngine, FAMILY_ANOMALY, FAMILY_DECEPTION, FAMILY_HEURISTIC
from aacf.scoring.detectors.anomaly import AnomalyDetector
from aacf.scoring.detectors.deception import DeceptionDetector
from aacf.scoring.detectors.heuristic import HeuristicDetector


def make_config(lambda_decay=0.98, wa=12.0, wb=80.0, wc=20.0) -> AACFConfig:
    """Create a minimal AACFConfig for testing."""
    cfg = AACFConfig()
    cfg.risk.lambda_decay = lambda_decay
    cfg.risk.weight_anomaly = wa
    cfg.risk.weight_deception = wb
    cfg.risk.weight_heuristic = wc
    return cfg


def make_trace(tool="get_system_info", is_honeytoken=False, seq_no=0) -> TraceEvent:
    """Create a minimal TraceEvent for testing."""
    return TraceEvent(
        session_id="test-session",
        seq_no=seq_no,
        tool=tool,
        args_hash="abc123",
        is_honeytoken=is_honeytoken,
    )


def make_engine(config: AACFConfig, sa=0.0, sb=0.0, sc=0.0) -> ScoringEngine:
    """Create a ScoringEngine with mocked detectors returning fixed values."""
    anomaly = MagicMock(spec=AnomalyDetector)
    anomaly.detect.return_value = sa

    deception = MagicMock(spec=DeceptionDetector)
    deception.detect.return_value = sb

    heuristic = MagicMock(spec=HeuristicDetector)
    heuristic.detect.return_value = sc

    return ScoringEngine(config, anomaly, deception, heuristic)


# ─── Tests ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_zero_signals_decay_only():
    """With all signals at 0, score should decay: Rt = λ * Rt-1."""
    cfg = make_config(lambda_decay=0.98)
    engine = make_engine(cfg, sa=0.0, sb=0.0, sc=0.0)
    trace = make_trace()

    result = await engine.score(trace, "s1", prior_risk=50.0)

    expected = 0.98 * 50.0
    assert abs(result.new_risk - expected) < 0.01, f"Expected {expected}, got {result.new_risk}"


@pytest.mark.asyncio
async def test_zero_prior_with_full_anomaly():
    """From R0=0, a full anomaly signal should score wa * 1.0."""
    cfg = make_config(wa=12.0)
    engine = make_engine(cfg, sa=1.0)
    trace = make_trace()

    result = await engine.score(trace, "s1", prior_risk=0.0)
    # Rt = λ*0 + 12*1 + 0 + 0 = 12.0
    assert abs(result.new_risk - 12.0) < 0.01


@pytest.mark.asyncio
async def test_honeytoken_trigger_dominates():
    """A honeytoken trigger should push score toward 80 (wb)."""
    cfg = make_config(wb=80.0, lambda_decay=0.0)  # No decay for clarity
    engine = make_engine(cfg, sb=1.0)
    trace = make_trace(is_honeytoken=True)

    result = await engine.score(trace, "s1", prior_risk=0.0)
    # Rt = 0 + 80*1 = 80.0
    assert abs(result.new_risk - 80.0) < 0.01
    assert result.contributions[FAMILY_DECEPTION] == 80.0


@pytest.mark.asyncio
async def test_score_clamped_to_100():
    """Score must not exceed 100 regardless of signal intensity."""
    cfg = make_config(lambda_decay=1.0, wa=100.0, wb=100.0, wc=100.0)
    engine = make_engine(cfg, sa=1.0, sb=1.0, sc=1.0)
    trace = make_trace()

    result = await engine.score(trace, "s1", prior_risk=100.0)
    assert result.new_risk <= 100.0, "Score must be clamped to 100"


@pytest.mark.asyncio
async def test_score_clamped_to_zero():
    """Score must not go below 0."""
    cfg = make_config(lambda_decay=0.0)
    engine = make_engine(cfg, sa=0.0, sb=0.0, sc=0.0)
    trace = make_trace()

    result = await engine.score(trace, "s1", prior_risk=0.0)
    assert result.new_risk >= 0.0


@pytest.mark.asyncio
async def test_fail_safe_on_detector_exception():
    """If a detector raises, score should use signal=1.0 (fail-safe, not 0.0)."""
    cfg = make_config(wa=12.0)
    anomaly = MagicMock(spec=AnomalyDetector)
    anomaly.detect.side_effect = RuntimeError("Detector crashed!")
    deception = MagicMock(spec=DeceptionDetector)
    deception.detect.return_value = 0.0
    heuristic = MagicMock(spec=HeuristicDetector)
    heuristic.detect.return_value = 0.0

    engine = ScoringEngine(cfg, anomaly, deception, heuristic)
    trace = make_trace()

    result = await engine.score(trace, "s1", prior_risk=0.0)
    # Anomaly detector crashed → should contribute wa*1.0 = 12.0 (not 0)
    assert result.contributions[FAMILY_ANOMALY] == 12.0, "Fail-safe should return weight*1.0"


@pytest.mark.asyncio
async def test_decay_over_multiple_events():
    """Risk should decay geometrically toward 0 with no signals."""
    cfg = make_config(lambda_decay=0.5)
    engine = make_engine(cfg, sa=0.0, sb=0.0, sc=0.0)
    trace = make_trace()

    risk = 100.0
    for _ in range(10):
        result = await engine.score(trace, "s1", prior_risk=risk)
        risk = result.new_risk

    # After 10 events with λ=0.5: 100 * 0.5^10 ≈ 0.098
    assert risk < 1.0, f"Risk should be near 0 after 10 decay events, got {risk}"


@pytest.mark.asyncio
async def test_score_result_contributions():
    """ScoreResult should have correct per-family contribution breakdown."""
    cfg = make_config(lambda_decay=0.0, wa=10.0, wb=50.0, wc=15.0)
    engine = make_engine(cfg, sa=0.5, sb=0.3, sc=0.8)
    trace = make_trace()

    result = await engine.score(trace, "s1", prior_risk=0.0)
    assert abs(result.contributions[FAMILY_ANOMALY] - 5.0) < 0.01   # 10 * 0.5
    assert abs(result.contributions[FAMILY_DECEPTION] - 15.0) < 0.01 # 50 * 0.3
    assert abs(result.contributions[FAMILY_HEURISTIC] - 12.0) < 0.01 # 15 * 0.8
