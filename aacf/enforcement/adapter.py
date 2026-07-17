"""
Enforcement Adapter — Layer 4.

Translates Permission Controller tier decisions into concrete Docker container
configurations and manages the pre-warmed container pool.

Per Section 9.3 of the blueprint: "Permission Controller decision (Pt) →
Enforcement Adapter reads Pt → selects the pre-built profile bundle (seccomp JSON
+ AppArmor profile + cap_drop list + mount policy) matching that tier →
passes the bundle as container-creation parameters via the Docker SDK."

Enforcement is per-call (not live in-place) because Docker cannot hot-swap
seccomp/AppArmor on a running container. Every tool call gets a fresh container
from the pre-warmed pool.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Linux capabilities to drop for each tier.
# Higher tiers drop more capabilities (Table I enforcement).
_TIER_CAP_DROPS: Dict[int, List[str]] = {
    0: [],  # Full capabilities
    1: [    # Drop network-related capabilities
        "CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE", "CAP_NET_RAW",
        "CAP_NET_BROADCAST",
    ],
    2: [    # Drop network + write capabilities
        "CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE", "CAP_NET_RAW",
        "CAP_NET_BROADCAST", "CAP_DAC_OVERRIDE", "CAP_FOWNER",
        "CAP_FSETID", "CAP_CHOWN",
    ],
    3: [    # Drop almost everything, keep only read
        "CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE", "CAP_NET_RAW",
        "CAP_NET_BROADCAST", "CAP_DAC_OVERRIDE", "CAP_FOWNER",
        "CAP_FSETID", "CAP_CHOWN", "CAP_SETUID", "CAP_SETGID",
        "CAP_SETPCAP", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE",
        "CAP_SYS_ADMIN", "CAP_KILL", "CAP_IPC_LOCK", "CAP_MKNOD",
    ],
    4: [    # All capabilities dropped
        "ALL",
    ],
}


@dataclass
class ProfileBundle:
    """
    Complete security profile bundle for a given tier.
    Passed to Docker SDK when creating a sandboxed container.
    """

    tier: int
    seccomp_profile: Optional[Dict[str, Any]]
    apparmor_profile_name: Optional[str]
    cap_drops: List[str]
    read_only_rootfs: bool
    no_new_privileges: bool
    network_disabled: bool

    def to_docker_kwargs(self) -> Dict[str, Any]:
        """
        Convert bundle to Docker SDK container-creation kwargs.

        Returns:
            Dict suitable for use as **kwargs in docker.containers.run().
        """
        kwargs: Dict[str, Any] = {
            "cap_drop": self.cap_drops if self.cap_drops else [],
            "read_only": self.read_only_rootfs,
            "security_opt": [],
            "network_disabled": self.network_disabled,
        }

        # Seccomp profile
        if self.seccomp_profile:
            seccomp_json = json.dumps(self.seccomp_profile)
            kwargs["security_opt"].append(f"seccomp={seccomp_json}")

        # AppArmor profile
        if self.apparmor_profile_name:
            kwargs["security_opt"].append(
                f"apparmor={self.apparmor_profile_name}"
            )

        # No new privileges flag
        if self.no_new_privileges:
            kwargs["security_opt"].append("no-new-privileges")

        return kwargs


class ProfileBundleStore:
    """
    Loads and caches per-tier security profile bundles from disk.
    """

    def __init__(
        self,
        seccomp_profile_dir: str,
        apparmor_profile_dir: str,
    ) -> None:
        self._seccomp_dir = Path(seccomp_profile_dir)
        self._apparmor_dir = Path(apparmor_profile_dir)
        self._cache: Dict[int, ProfileBundle] = {}

    def get_bundle(self, tier: int) -> ProfileBundle:
        """
        Return (loading if necessary) the ProfileBundle for the given tier.

        Args:
            tier: Permission tier (0–4).

        Returns:
            ProfileBundle for the tier.
        """
        if tier not in self._cache:
            self._cache[tier] = self._load_bundle(tier)
        return self._cache[tier]

    def _load_bundle(self, tier: int) -> ProfileBundle:
        """Load bundle from disk for a tier."""
        # Seccomp profile
        seccomp_path = self._seccomp_dir / f"tier{tier}_seccomp.json"
        seccomp_data: Optional[Dict[str, Any]] = None
        if seccomp_path.exists():
            try:
                with open(seccomp_path, "r") as f:
                    seccomp_data = json.load(f)
                logger.debug("Loaded seccomp profile: %s", seccomp_path)
            except Exception as exc:
                logger.warning("Failed to load seccomp profile %s: %s", seccomp_path, exc)

        # AppArmor profile name (profile must be loaded into kernel separately)
        apparmor_path = self._apparmor_dir / f"tier{tier}.profile"
        apparmor_name: Optional[str] = None
        if apparmor_path.exists():
            apparmor_name = f"aacf-tier{tier}"

        cap_drops = _TIER_CAP_DROPS.get(tier, ["ALL"])

        return ProfileBundle(
            tier=tier,
            seccomp_profile=seccomp_data,
            apparmor_profile_name=apparmor_name,
            cap_drops=cap_drops,
            read_only_rootfs=(tier >= 2),       # Read-only FS for Tier 2+
            no_new_privileges=True,              # Always set
            network_disabled=(tier >= 1),        # No network for Tier 1+
        )

    def invalidate_cache(self) -> None:
        """Clear bundle cache (call after config reload)."""
        self._cache.clear()
