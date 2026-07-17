"""
Risk Scoring Engine — Algorithm 1 (Layer 2).

Implements Eq. (1): Rt = clamp(λ·Rt−1 + Σᵢ wᵢ·sᵢ(t), 0, 100)

This is the analytical core of AACF. It is stateless with respect to
cross-session data — all state is passed in via arguments. This ensures
independent unit-testability (NFR6) and clean dependency injection.

The scoring engine is called from within the per-session lock in the
Tool Call Interceptor, so concurrent calls for the same session are
serialized at the caller side. The engine itself has no locking.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from typing import Dict

from aacf.config.schema import AACFConfig
from aacf.interceptor.trace import TraceEvent
from aacf.scoring.detectors.anomaly import AnomalyDetector
from aacf.scoring.detectors.deception import DeceptionDetector
from aacf.scoring.detectors.heuristic import HeuristicDetector

logger = logging.getLogger(__name__)

# Signal family names (keys in contribution dicts)
FAMILY_ANOMALY = "anomaly"
FAMILY_DECEPTION = "deception"
FAMILY_HEURISTIC = "heuristic"


@dataclass
class ScoreResult:
    """
    Result of a single scoring cycle.

    Attributes:
        new_risk: Updated risk score Rt ∈ [0, 100].
        prior_risk: Previous risk score Rt-1.
        contributions: Per-signal-family raw contributions (Section 20 sub-score logging).
        raw_signals: Raw detector outputs si ∈ [0, 1] before weighting.
        decayed_prior: λ·Rt-1 (the decay term).
        total_contribution: Σᵢ wᵢ·sᵢ(t).
    """

    new_risk: float
    prior_risk: float
    contributions: Dict[str, float] = field(default_factory=dict)
    raw_signals: Dict[str, float] = field(default_factory=dict)
    decayed_prior: float = 0.0
    total_contribution: float = 0.0


class ScoringEngine:
    """
    Dynamic Risk Scoring Engine implementing Algorithm 1.

    Score formula (Eq. 1):
        Rt = clamp(λ·Rt-1 + Σᵢ wᵢ·sᵢ(t), 0, 100)

    Three signal families (paper Section VII.B):
        (a) Behavioral anomaly — AnomalyDetector
        (b) Deception trigger — DeceptionDetector
        (c) Heuristic injection — HeuristicDetector

    Fail-safe rule (NFR5, Section 6.1): If any detector raises an exception,
    treat its contribution as its maximum configured weight — a silent
    failure must never look like "no risk".
    """

    def __init__(
        self,
        config: AACFConfig,
        anomaly_detector: AnomalyDetector,
        deception_detector: DeceptionDetector,
        heuristic_detector: HeuristicDetector,
    ) -> None:
        self._config = config
        self._anomaly = anomaly_detector
        self._deception = deception_detector
        self._heuristic = heuristic_detector

    async def score(
        self,
        trace: TraceEvent,
        session_id: str,
        prior_risk: float,
    ) -> ScoreResult:
        """
        Execute Algorithm 1 for one event.

        Args:
            trace: The current TraceEvent τt.
            session_id: Active session UUID.
            prior_risk: Previous risk score Rt-1.

        Returns:
            ScoreResult with new_risk and per-family contribution breakdown.
        """
        cfg = self._config.risk

        # ── Run detectors ──────────────────────────────────────────────────
        sa = self._safe_detect(self._anomaly.detect, trace, session_id, FAMILY_ANOMALY, cfg.weight_anomaly)
        sb = self._safe_detect(self._deception.detect, trace, session_id, FAMILY_DECEPTION, cfg.weight_deception)
        sc = self._safe_detect(self._heuristic.detect, trace, session_id, FAMILY_HEURISTIC, cfg.weight_heuristic)

        # ── Compute weighted contributions (sub-score logging, Section 20) ─
        contrib_a = cfg.weight_anomaly * sa
        contrib_b = cfg.weight_deception * sb
        contrib_c = cfg.weight_heuristic * sc
        total_contrib = contrib_a + contrib_b + contrib_c

        # ── Apply decay + accumulate ───────────────────────────────────────
        decayed = cfg.lambda_decay * prior_risk
        raw_new = decayed + total_contrib

        # ── Clamp to [0, 100] ──────────────────────────────────────────────
        new_risk = max(0.0, min(100.0, raw_new))

        logger.info(
            "ScoringEngine | session=%s seq=%d "
            "Rt-1=%.2f λ*Rt-1=%.2f contrib=%.2f (a=%.2f b=%.2f c=%.2f) Rt=%.2f",
            session_id,
            trace.seq_no,
            prior_risk,
            decayed,
            total_contrib,
            contrib_a,
            contrib_b,
            contrib_c,
            new_risk,
        )

        return ScoreResult(
            new_risk=new_risk,
            prior_risk=prior_risk,
            contributions={
                FAMILY_ANOMALY: contrib_a,
                FAMILY_DECEPTION: contrib_b,
                FAMILY_HEURISTIC: contrib_c,
            },
            raw_signals={
                FAMILY_ANOMALY: sa,
                FAMILY_DECEPTION: sb,
                FAMILY_HEURISTIC: sc,
            },
            decayed_prior=decayed,
            total_contribution=total_contrib,
        )

    def _safe_detect(
        self,
        detect_fn: any,
        trace: TraceEvent,
        session_id: str,
        family: str,
        max_weight: float,
    ) -> float:
        """
        Call a detector function with fail-safe handling.

        If the detector raises or returns an out-of-range value, return 1.0
        (maximum signal) rather than 0.0 — a silent failure must never look
        like "no risk" (NFR5, Section 6.1 fail-safe rule).

        Args:
            detect_fn: The detector's detect() method.
            trace: Current trace event.
            session_id: Session identifier.
            family: Signal family name for logging.
            max_weight: The weight for this family (used only for logging).

        Returns:
            Signal value ∈ [0.0, 1.0].
        """
        try:
            result = detect_fn(trace, session_id)
            if not isinstance(result, (int, float)) or math.isnan(result):
                raise ValueError(f"Detector returned non-numeric value: {result!r}")
            # Clamp to [0, 1] — out-of-range is treated as 1.0 (max)
            if result < 0.0 or result > 1.0:
                logger.warning(
                    "Detector %s returned out-of-range %.4f — clamping to 1.0 (fail-safe)",
                    family,
                    result,
                )
                return 1.0
            return float(result)
        except Exception as exc:
            logger.error(
                "Detector %s raised exception (fail-safe: returning 1.0): %s",
                family,
                exc,
                exc_info=True,
            )
            return 1.0  # Fail toward more restriction

    def update_config(self, config: AACFConfig) -> None:
        """Hot-reload handler: update config reference."""
        self._config = config
        logger.info("ScoringEngine config updated.")
