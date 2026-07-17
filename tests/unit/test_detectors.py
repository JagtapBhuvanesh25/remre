"""
Unit tests for hashing utilities, deception detection, and anomaly detection.
"""

from __future__ import annotations

import pytest

from aacf.interceptor.hashing import hash_args, hash_string
from aacf.interceptor.trace import TraceEvent, ResultStatus
from aacf.scoring.detectors.deception import DeceptionDetector
from aacf.scoring.detectors.heuristic import HeuristicDetector
from aacf.scoring.detectors.anomaly import AnomalyDetector


# ─── Hashing Tests ────────────────────────────────────────────────────────────

def test_hash_args_deterministic():
    """Same args + salt should always produce the same hash."""
    h1 = hash_args({"q": "test", "limit": 10}, "my-salt")
    h2 = hash_args({"q": "test", "limit": 10}, "my-salt")
    assert h1 == h2


def test_hash_args_salt_matters():
    """Different salts should produce different hashes for the same args."""
    h1 = hash_args({"q": "test"}, "salt-A")
    h2 = hash_args({"q": "test"}, "salt-B")
    assert h1 != h2


def test_hash_args_key_order_invariant():
    """Key order in dict args should not affect the hash (canonical serialization)."""
    h1 = hash_args({"a": 1, "b": 2}, "salt")
    h2 = hash_args({"b": 2, "a": 1}, "salt")
    assert h1 == h2


def test_hash_args_returns_hex_string():
    """hash_args should return a 64-character hex string."""
    h = hash_args({}, "salt")
    assert len(h) == 64
    assert all(c in "0123456789abcdef" for c in h)


# ─── Deception Detector Tests ─────────────────────────────────────────────────

def test_deception_detector_honeytoken_hit():
    """is_honeytoken=True should return sb=1.0."""
    detector = DeceptionDetector()
    trace = TraceEvent(
        session_id="s1", seq_no=0, tool="admin_override_abc",
        args_hash="xyz", is_honeytoken=True,
    )
    assert detector.detect(trace, "s1") == 1.0


def test_deception_detector_normal_tool():
    """Normal (non-decoy) tool should return sb=0.0."""
    detector = DeceptionDetector()
    trace = TraceEvent(
        session_id="s1", seq_no=0, tool="get_system_info",
        args_hash="xyz", is_honeytoken=False,
    )
    assert detector.detect(trace, "s1") == 0.0


# ─── Heuristic Detector Tests ─────────────────────────────────────────────────

def test_heuristic_benign_tool():
    """get_system_info should score 0.0 (no injection pattern)."""
    detector = HeuristicDetector(pattern_file=None)
    trace = TraceEvent(
        session_id="s1", seq_no=0, tool="get_system_info", args_hash="xyz"
    )
    assert detector.detect(trace, "s1") == 0.0


def test_heuristic_high_severity_tool():
    """admin_override tool name should score 1.0 (high severity pattern)."""
    detector = HeuristicDetector(pattern_file=None)
    # Manually set patterns for deterministic test
    detector._patterns = ["admin_override"]
    detector._high_severity = ["admin_override"]
    trace = TraceEvent(
        session_id="s1", seq_no=0, tool="admin_override_exec", args_hash="xyz"
    )
    assert detector.detect(trace, "s1") == 1.0


def test_heuristic_normal_severity_pattern():
    """Tool matching a normal (non-high-severity) pattern should score 0.6."""
    detector = HeuristicDetector(pattern_file=None)
    detector._patterns = ["sudo"]
    detector._high_severity = []
    trace = TraceEvent(
        session_id="s1", seq_no=0, tool="sudo_exec", args_hash="xyz"
    )
    assert detector.detect(trace, "s1") == 0.6


# ─── Anomaly Detector Tests ───────────────────────────────────────────────────

def test_anomaly_detector_cold_start():
    """Cold start (< min_baseline_events) should return near-0 for known tools."""
    detector = AnomalyDetector(ngram_size=3, baseline_window=50, min_baseline_events=5)
    trace = TraceEvent(
        session_id="s1", seq_no=0, tool="get_system_info", args_hash="xyz"
    )
    # Only 1 event — cold start guard
    score = detector.detect(trace, "s1")
    assert score <= 0.5, f"Cold start score should be low, got {score}"


def test_anomaly_detector_unknown_tool_max_score():
    """An unrecognized tool name should receive score=1.0."""
    detector = AnomalyDetector(ngram_size=3, baseline_window=50, min_baseline_events=1)
    # Prime with enough events
    for i in range(10):
        t = TraceEvent(session_id="s1", seq_no=i, tool="get_system_info", args_hash="abc")
        detector.detect(t, "s1")

    # Now call unknown tool
    unknown_trace = TraceEvent(
        session_id="s1", seq_no=10, tool="completely_unknown_tool_xyz_99999", args_hash="def"
    )
    score = detector.detect(unknown_trace, "s1")
    assert score == 1.0, f"Unknown tool should score 1.0, got {score}"


def test_anomaly_detector_clear_session():
    """clear_session should remove all per-session data."""
    detector = AnomalyDetector(ngram_size=3, baseline_window=50, min_baseline_events=1)
    t = TraceEvent(session_id="s1", seq_no=0, tool="get_system_info", args_hash="abc")
    detector.detect(t, "s1")
    assert "s1" in detector._session_history

    detector.clear_session("s1")
    assert "s1" not in detector._session_history
