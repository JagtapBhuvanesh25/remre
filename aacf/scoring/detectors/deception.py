"""
Deception Signal Detector — Signal family (b).

Detects honeytoken/honeytool interactions and returns sb ≈ 1.0.
This is the highest-weighted signal (wb=80) because any interaction
with a decoy is inherently illegitimate — there is no benign
explanation for accessing a resource designed to be invisible to
legitimate tasks (Table III, paper Section VII.B).
"""

from __future__ import annotations

import logging
from typing import Any

from aacf.interceptor.trace import TraceEvent

logger = logging.getLogger(__name__)


class DeceptionDetector:
    """
    Detects honeytoken/honeytool interactions.

    The deception signal is binary by design: either the trace event
    targeted a decoy resource (sb = 1.0) or it did not (sb = 0.0).

    The actual detection logic (querying the decoy registry) is done
    in the Tool Call Interceptor (wrapper.py) before the scoring engine
    is called. The detector here simply reads the is_honeytoken flag
    from the trace event — this shares the same code path (Section 13.5).
    """

    def detect(self, trace: TraceEvent, session_id: str) -> float:
        """
        Compute deception signal sb(t) ∈ [0, 1].

        Returns 1.0 if the trace event targeted a honeytoken/honeytool,
        0.0 otherwise. The weighting (wb) is applied by the scoring engine.

        Args:
            trace: The current TraceEvent with is_honeytoken flag set.
            session_id: Session identifier (unused here but consistent interface).

        Returns:
            1.0 if honeytoken triggered, 0.0 otherwise.
        """
        if trace.is_honeytoken:
            logger.warning(
                "DeceptionDetector | HONEYTOKEN HIT | session=%s tool=%s seq=%d",
                session_id,
                trace.tool,
                trace.seq_no,
            )
            return 1.0
        return 0.0
