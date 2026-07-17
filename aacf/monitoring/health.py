"""
Health Service — liveness and readiness checks.
Checks DB connectivity, Docker/container pool status, and controller state.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict

logger = logging.getLogger(__name__)


class HealthService:
    """Aggregates health checks from all subsystems."""

    def __init__(self, engine: Any, container_pool: Any) -> None:
        self._engine = engine
        self._pool = container_pool

    async def check(self) -> Dict[str, Any]:
        """
        Run all health checks and return aggregate status.

        Returns:
            Dict with 'status' (healthy/degraded/unhealthy) and per-component details.
        """
        ts = datetime.now(timezone.utc).isoformat()
        checks: Dict[str, Any] = {}
        all_ok = True

        # DB check
        try:
            from sqlalchemy import text as sa_text
            async with self._engine.connect() as conn:
                await conn.execute(sa_text("SELECT 1"))
            checks["database"] = {"status": "ok"}
        except Exception as exc:
            checks["database"] = {"status": "error", "detail": str(exc)}
            all_ok = False

        # Docker/container pool check
        pool_status = self._pool.get_pool_status()
        checks["container_pool"] = pool_status
        if not pool_status.get("docker_available"):
            checks["container_pool"]["status"] = "simulation_mode"
            # Not fatal — simulation mode is acceptable for dev
        else:
            checks["container_pool"]["status"] = "ok"

        overall = "healthy" if all_ok else "degraded"

        return {
            "status": overall,
            "ts": ts,
            "checks": checks,
            "version": "1.0.0",
        }
