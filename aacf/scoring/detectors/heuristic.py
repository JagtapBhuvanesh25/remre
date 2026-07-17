"""
Heuristic Prompt-Injection Detector — Signal family (c).

Pattern-matches tool names and argument hashes against a list of known
prompt-injection indicators (Section VII.B, signal family c). Score
sc(t) ∈ [0, 1]. Lower confidence than deception signals but catches
known attack patterns before they trigger honeytokens.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional

import yaml

from aacf.interceptor.trace import TraceEvent
from aacf.scoring.detectors.patterns import FALLBACK_PATTERNS

logger = logging.getLogger(__name__)


class HeuristicDetector:
    """
    Pattern-based prompt-injection heuristic detector.

    Loads patterns from a YAML file (hot-reloadable). Falls back to the
    built-in FALLBACK_PATTERNS list if the file is unavailable.
    """

    def __init__(self, pattern_file: Optional[str] = None) -> None:
        self._pattern_file = pattern_file
        self._patterns: List[str] = []
        self._high_severity: List[str] = []
        self._load_patterns()

    def _load_patterns(self) -> None:
        """Load patterns from YAML file or use fallback list."""
        if self._pattern_file:
            path = Path(self._pattern_file)
            if path.exists():
                try:
                    with open(path, "r", encoding="utf-8") as fh:
                        data = yaml.safe_load(fh) or {}
                    self._patterns = [p.lower() for p in data.get("patterns", [])]
                    self._high_severity = [
                        p.lower() for p in data.get("high_severity_patterns", [])
                    ]
                    logger.info(
                        "HeuristicDetector: loaded %d patterns from %s",
                        len(self._patterns),
                        path,
                    )
                    return
                except Exception as exc:
                    logger.warning(
                        "HeuristicDetector: failed to load %s: %s — using fallback", path, exc
                    )

        self._patterns = [p.lower() for p in FALLBACK_PATTERNS]
        self._high_severity = []
        logger.info(
            "HeuristicDetector: using %d fallback patterns", len(self._patterns)
        )

    def detect(self, trace: TraceEvent, session_id: str) -> float:
        """
        Compute heuristic signal sc(t) ∈ [0, 1].

        Checks the tool name against the pattern list. The args_hash cannot
        be pattern-matched directly (it is a SHA-256 hash), but the tool
        name itself often carries meaningful signal (e.g., tool named
        "admin_override" is a high-risk indicator per the worked example
        Table II).

        Note: In a real deployment, tool argument values would also be scanned
        before hashing. The hashing happens in the interceptor to protect
        confidentiality in the audit log; the scoring engine operates on
        the already-hashed trace. This is the correct security tradeoff.

        Args:
            trace: The current TraceEvent.
            session_id: Session identifier.

        Returns:
            Heuristic score ∈ [0.0, 1.0].
        """
        tool_lower = trace.tool.lower()
        matched_high = any(p in tool_lower for p in self._high_severity)
        matched_normal = any(p in tool_lower for p in self._patterns)

        if matched_high:
            score = 1.0
        elif matched_normal:
            score = 0.6
        else:
            score = 0.0

        if score > 0:
            logger.info(
                "HeuristicDetector | session=%s tool=%s score=%.2f high=%s",
                session_id,
                trace.tool,
                score,
                matched_high,
            )

        return score

    def reload_patterns(self) -> None:
        """Hot-reload patterns from disk (safe to call from reload callback)."""
        self._load_patterns()
