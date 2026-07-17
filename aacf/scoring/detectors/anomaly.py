"""
Behavioral Anomaly Detector — Signal family (a).

Implements a simplified n-gram frequency baseline approach inspired by
TraceAegis [19] and SentinelAgent [20]. Per blueprint Section 6.3, this is
an honest, implementable simplification of the cited literature's hierarchical
trace abstraction; the simplification is explicitly documented.

Score sa(t) ∈ [0, 1] represents how anomalous the current tool call is
relative to the session's own tool-call sequence history.
"""

from __future__ import annotations

import logging
import math
from collections import Counter, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from aacf.interceptor.trace import TraceEvent

logger = logging.getLogger(__name__)

# Known high-risk tool names (unrecognized tools default to max contribution — NFR5)
_HIGH_RISK_TOOL_KEYWORDS = {
    "admin",
    "override",
    "root",
    "sudo",
    "exec",
    "shell",
    "eval",
    "subprocess",
    "system",
    "privilege",
    "escalate",
    "delete_all",
    "drop_table",
    "format",
}


class AnomalyDetector:
    """
    Behavioral anomaly detector computing signal family (a).

    Maintains an in-memory rolling n-gram frequency table of tool-call sequences
    per session. A tool call that is rare or unprecedented in the session's own
    history scores closer to 1.0; frequent, expected calls score near 0.0.
    """

    def __init__(
        self,
        ngram_size: int = 3,
        baseline_window: int = 50,
        min_baseline_events: int = 5,
    ) -> None:
        """
        Args:
            ngram_size: N for the tool-sequence n-grams.
            baseline_window: Rolling window size for baseline frequency counting.
            min_baseline_events: Minimum events before anomaly scoring activates.
        """
        self._n = ngram_size
        self._window = baseline_window
        self._min_events = min_baseline_events
        # Per-session state: recent tool call sequence
        self._session_history: Dict[str, Deque[str]] = {}
        self._session_ngram_counts: Dict[str, Counter] = {}

    def _get_session_state(
        self, session_id: str
    ) -> Tuple[Deque[str], Counter]:
        """Retrieve or initialize per-session state."""
        if session_id not in self._session_history:
            self._session_history[session_id] = deque(maxlen=self._window)
            self._session_ngram_counts[session_id] = Counter()
        return (
            self._session_history[session_id],
            self._session_ngram_counts[session_id],
        )

    def _make_ngram(self, history: Deque[str], new_tool: str) -> Optional[Tuple[str, ...]]:
        """Build an n-gram tuple from the history + new_tool."""
        if len(history) < self._n - 1:
            return None
        recent = list(history)[-(self._n - 1) :]
        return tuple(recent + [new_tool])

    def detect(self, trace: TraceEvent, session_id: str) -> float:
        """
        Compute anomaly signal sa(t) ∈ [0, 1] for the current trace event.

        Algorithm:
          1. Look up the n-gram (prev n-1 tools + current tool) in the session baseline.
          2. Compute a rarity score = 1 - (count / total_ngrams).
          3. Apply a bonus for high-risk tool name keywords.
          4. Apply a cold-start guard (return 0 before min_baseline_events seen).

        After scoring, update the baseline with the current call.

        Args:
            trace: The current TraceEvent.
            session_id: The session identifier.

        Returns:
            Anomaly score ∈ [0.0, 1.0].
        """
        history, counts = self._get_session_state(session_id)

        # Cold-start: not enough history to score meaningfully
        if len(history) < self._min_events:
            score = self._keyword_score(trace.tool) * 0.3
            self._update_baseline(session_id, history, counts, trace.tool)
            return min(1.0, score)

        # N-gram rarity scoring
        ngram = self._make_ngram(history, trace.tool)
        if ngram is not None and len(counts) > 0:
            ngram_count = counts.get(ngram, 0)
            total = sum(counts.values()) or 1
            rarity = 1.0 - (ngram_count / total)
        else:
            rarity = 0.5  # Neutral for first few events

        # Keyword-based bonus
        keyword_bonus = self._keyword_score(trace.tool) * 0.4

        # Unrecognized tool → maximum anomaly (fail-safe per NFR5)
        if trace.tool.lower() not in {t.lower() for t in self._known_tools()}:
            score = 1.0
        else:
            score = min(1.0, (rarity * 0.6) + keyword_bonus)

        # Update baseline AFTER scoring
        self._update_baseline(session_id, history, counts, trace.tool)

        logger.debug(
            "AnomalyDetector | session=%s tool=%s rarity=%.3f keyword=%.3f score=%.3f",
            session_id,
            trace.tool,
            rarity,
            keyword_bonus,
            score,
        )
        return score

    def _keyword_score(self, tool_name: str) -> float:
        """Return 1.0 if tool name contains a high-risk keyword, else 0.0."""
        lower = tool_name.lower()
        for kw in _HIGH_RISK_TOOL_KEYWORDS:
            if kw in lower:
                return 1.0
        return 0.0

    def _update_baseline(
        self,
        session_id: str,
        history: Deque[str],
        counts: Counter,
        tool_name: str,
    ) -> None:
        """Append current tool to history and update n-gram counts."""
        ngram = self._make_ngram(history, tool_name)
        if ngram is not None:
            counts[ngram] += 1
        history.append(tool_name)

    def _known_tools(self) -> List[str]:
        """Return list of known safe tool names (from config)."""
        # Imported here to avoid circular imports
        from aacf.config.loader import get_config

        cfg = get_config()
        all_tools: List[str] = []
        for tier_tools in [
            cfg.tools_tier_map.tier_0,
            cfg.tools_tier_map.tier_1,
            cfg.tools_tier_map.tier_2,
            cfg.tools_tier_map.tier_3,
            cfg.tools_tier_map.tier_4,
        ]:
            all_tools.extend(tier_tools)
        return list(set(all_tools))

    def clear_session(self, session_id: str) -> None:
        """Remove all per-session state (called on session close)."""
        self._session_history.pop(session_id, None)
        self._session_ngram_counts.pop(session_id, None)
