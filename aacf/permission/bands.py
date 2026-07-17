"""
Permission tier band lookup implementing Table I of the research paper.

Five tiers:
  Tier 0: score  0 – 19   (green  — full access)
  Tier 1: score 20 – 39   (yellow — no network egress)
  Tier 2: score 40 – 59   (orange — no writes, no network)
  Tier 3: score 60 – 79   (red    — read-only introspection)
  Tier 4: score 80 – 100  (black  — full block + human escalation)
"""

from __future__ import annotations

import bisect
from typing import List


class BandLookup:
    """
    Translates a continuous risk score into a discrete permission tier.
    Boundaries are configurable (read from config, never hardcoded).
    """

    def __init__(self, boundaries: List[float]) -> None:
        """
        Args:
            boundaries: Sorted ascending list of score thresholds separating tiers.
                        Example: [20.0, 40.0, 60.0, 80.0] → 5 tiers.
        """
        if boundaries != sorted(boundaries):
            raise ValueError("Band boundaries must be sorted ascending.")
        self._boundaries = boundaries

    def tier_of(self, risk_score: float) -> int:
        """
        Return the tier number (0-indexed) for the given risk score.

        Uses bisect_right so boundary values belong to the higher tier
        (i.e., score=20.0 → Tier 1, not Tier 0). This is the conservative
        choice consistent with the fail-safe principle (NFR5).

        Score strictly below a boundary stays in the lower tier.
        Score at or above a boundary enters the next tier.

        Args:
            risk_score: Current risk score Rt ∈ [0, 100].

        Returns:
            Tier number 0..N where N = len(boundaries).
        """
        return bisect.bisect_right(self._boundaries, risk_score - 1e-9)

    @property
    def num_tiers(self) -> int:
        """Number of distinct tiers."""
        return len(self._boundaries) + 1

    @property
    def boundaries(self) -> List[float]:
        """Read-only access to the band boundaries."""
        return list(self._boundaries)

    def tier_label(self, tier: int) -> str:
        """Human-readable label for a tier number."""
        labels = {
            0: "TIER_0_FULL_ACCESS",
            1: "TIER_1_NO_NET_EGRESS",
            2: "TIER_2_NO_WRITE_NO_NET",
            3: "TIER_3_READ_ONLY",
            4: "TIER_4_FULL_BLOCK",
        }
        return labels.get(tier, f"TIER_{tier}_CUSTOM")
