"""
Unit tests for the Tamper-Evident Audit Writer and Verifier (Algorithm 3).
Tests hash-chain construction, genesis, chain continuity, and tamper detection.
"""

from __future__ import annotations

import json
import pytest
from unittest.mock import AsyncMock, MagicMock

from aacf.audit.writer import AuditWriter, compute_entry_hash, canonical_json, GENESIS_CONSTANT
from aacf.audit.verifier import AuditVerifier, VerificationResult
from aacf.interceptor.trace import TraceEvent, ResultStatus


def make_mock_audit_repo():
    """Create a mock AuditLogRepository backed by an in-memory list."""
    entries = []

    async def insert(session_id, seq_no, ts, event_type, payload, prev_hash, entry_hash, config_version):
        entries.append({
            "id": len(entries) + 1,
            "session_id": session_id,
            "seq_no": seq_no,
            "ts": ts,
            "event_type": event_type,
            "payload": payload,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "config_version": config_version,
        })

    async def get_last_entry(session_id):
        session_entries = [e for e in entries if e["session_id"] == session_id]
        return session_entries[-1] if session_entries else None

    async def get_all_entries(session_id):
        return [e for e in entries if e["session_id"] == session_id]

    async def get_all_session_ids():
        return list({e["session_id"] for e in entries})

    async def mutate_payload_for_test(session_id, target_seq_no, mutation):
        for e in entries:
            if e["session_id"] == session_id and e["seq_no"] == target_seq_no:
                e["payload"] = e["payload"] + mutation
                return True
        return False

    repo = MagicMock()
    repo.insert = insert
    repo.get_last_entry = get_last_entry
    repo.get_all_entries = get_all_entries
    repo.get_all_session_ids = get_all_session_ids
    repo.mutate_payload_for_test = mutate_payload_for_test
    return repo


def make_trace(seq_no=0, tool="get_system_info", is_honeytoken=False) -> TraceEvent:
    return TraceEvent(
        session_id="test-session",
        seq_no=seq_no,
        tool=tool,
        args_hash="abc123",
        is_honeytoken=is_honeytoken,
    )


# ─── Hash Function Tests ──────────────────────────────────────────────────────

def test_canonical_json_sorted():
    """canonical_json must produce key-sorted, no-whitespace JSON."""
    payload = {"z": 1, "a": 2, "m": 3}
    result = canonical_json(payload)
    assert result == '{"a":2,"m":3,"z":1}'


def test_compute_entry_hash_deterministic():
    """Same inputs must always produce the same hash."""
    h1 = compute_entry_hash("prev_hash_abc", '{"key":"value"}')
    h2 = compute_entry_hash("prev_hash_abc", '{"key":"value"}')
    assert h1 == h2


def test_compute_entry_hash_different_prev():
    """Different prev_hash must produce different entry_hash."""
    h1 = compute_entry_hash("hash_A", '{"key":"value"}')
    h2 = compute_entry_hash("hash_B", '{"key":"value"}')
    assert h1 != h2


def test_compute_entry_hash_different_payload():
    """Different payloads must produce different entry_hash."""
    h1 = compute_entry_hash("same_prev", '{"key":"value_a"}')
    h2 = compute_entry_hash("same_prev", '{"key":"value_b"}')
    assert h1 != h2


# ─── Audit Writer Tests ───────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_audit_writer_genesis_chain():
    """First entry must use the genesis constant as prev_hash."""
    repo = make_mock_audit_repo()
    writer = AuditWriter(audit_repo=repo)
    trace = make_trace(seq_no=0)

    await writer.append_risk_update(
        session_id="s1",
        seq_no=0,
        risk_score=5.0,
        contributions={"anomaly": 0.5, "deception": 0.0, "heuristic": 0.0},
        trace=trace,
    )

    entries = await repo.get_all_entries("s1")
    assert len(entries) == 1
    assert entries[0]["prev_hash"] == GENESIS_CONSTANT


@pytest.mark.asyncio
async def test_audit_writer_chain_linkage():
    """Each entry's prev_hash must equal the previous entry's entry_hash."""
    repo = make_mock_audit_repo()
    writer = AuditWriter(audit_repo=repo)

    for i in range(5):
        trace = make_trace(seq_no=i)
        await writer.append_risk_update(
            session_id="s1",
            seq_no=i,
            risk_score=float(i * 5),
            contributions={},
            trace=trace,
        )

    entries = await repo.get_all_entries("s1")
    assert len(entries) == 5

    for i in range(1, len(entries)):
        assert entries[i]["prev_hash"] == entries[i - 1]["entry_hash"], (
            f"Chain broken at entry {i}: prev_hash mismatch"
        )


# ─── Audit Verifier (Algorithm 3) Tests ──────────────────────────────────────

@pytest.mark.asyncio
async def test_verifier_valid_chain():
    """Algorithm 3 should return VALID for an untampered chain."""
    repo = make_mock_audit_repo()
    writer = AuditWriter(audit_repo=repo)

    for i in range(10):
        trace = make_trace(seq_no=i)
        await writer.append_risk_update(
            session_id="s1",
            seq_no=i,
            risk_score=float(i),
            contributions={},
            trace=trace,
        )

    verifier = AuditVerifier(audit_repo=repo)
    result = await verifier.verify_session("s1")

    assert result.is_valid, f"Chain should be VALID but got: {result.detail}"
    assert result.checked_entries == 10


@pytest.mark.asyncio
async def test_verifier_detects_payload_mutation():
    """Algorithm 3 must detect a single-byte payload mutation."""
    repo = make_mock_audit_repo()
    writer = AuditWriter(audit_repo=repo)

    for i in range(5):
        trace = make_trace(seq_no=i)
        await writer.append_risk_update(
            session_id="s1",
            seq_no=i,
            risk_score=float(i),
            contributions={},
            trace=trace,
        )

    # Mutate entry at seq_no=2
    await repo.mutate_payload_for_test("s1", 2, "_TAMPERED")

    verifier = AuditVerifier(audit_repo=repo)
    result = await verifier.verify_session("s1")

    assert not result.is_valid, "Algorithm 3 should detect payload mutation"
    assert result.first_break_seq == 2, f"Expected break at seq 2, got {result.first_break_seq}"
    assert "TAMPERED" in result.result


@pytest.mark.asyncio
async def test_verifier_empty_chain():
    """Algorithm 3 should return VALID for an empty chain."""
    repo = make_mock_audit_repo()
    verifier = AuditVerifier(audit_repo=repo)
    result = await verifier.verify_session("empty-session")
    assert result.is_valid
    assert result.checked_entries == 0


@pytest.mark.asyncio
async def test_verifier_multiple_event_types():
    """Algorithm 3 should verify chains with mixed event types."""
    repo = make_mock_audit_repo()
    writer = AuditWriter(audit_repo=repo)
    trace = make_trace(seq_no=0)

    await writer.append_risk_update("s1", 0, 5.0, {}, trace)
    await writer.append_tier_decision("s1", 1, old_tier=0, new_tier=1, risk_score=25.0, reason="test", tool_name="web_search")
    await writer.append_deception_trigger("s1", 2, "admin_override", "abc123")

    verifier = AuditVerifier(audit_repo=repo)
    result = await verifier.verify_session("s1")
    assert result.is_valid
    assert result.checked_entries == 3
