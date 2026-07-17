"""
Tool permission map — which tools are allowed at which tier.
Read from config. Used by the Permission Controller to decide allow/deny.
"""

from __future__ import annotations

from typing import List, Set

from aacf.config.schema import ToolsTierMap


class ToolPermissionMap:
    """
    Provides tier-to-allowed-tools lookups.

    Reads from the ToolsTierMap config model. No hardcoded tool names.
    Tier 4 always has an empty allow-list (full block).
    """

    def __init__(self, tier_map: ToolsTierMap) -> None:
        self._tier_map = tier_map

    def is_allowed(self, tool_name: str, tier: int) -> bool:
        """
        Return True if the tool is permitted at the given tier.

        Tier 4 always returns False (full block). Unrecognized tiers return False.

        Args:
            tool_name: Tool name to check.
            tier: Current permission tier.

        Returns:
            True if tool may execute at this tier.
        """
        if tier >= 4:
            return False
        allowed = self._tier_map.allowed_for_tier(tier)
        return tool_name in allowed

    def allowed_tools_for_tier(self, tier: int) -> List[str]:
        """Return the full list of allowed tools for a tier."""
        if tier >= 4:
            return []
        return self._tier_map.allowed_for_tier(tier)

    def all_known_tools(self) -> Set[str]:
        """Return all tools known across all tiers."""
        result: Set[str] = set()
        for t in range(5):
            result.update(self._tier_map.allowed_for_tier(t))
        return result
