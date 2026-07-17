"""
Pre-warmed Container Pool Manager.

Maintains a small pool of unstarted containers per tier to hide Docker cold-start
latency. Per Section 6.7/9.4: default 2 per tier, configurable, capped to protect
laptop resources. Each container is torn down (not paused/reused) after a tool call
to avoid state leaking between calls (Section 9.5).
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any

logger = logging.getLogger(__name__)


@dataclass
class PooledContainer:
    """A pre-warmed container handle ready for use."""
    tier: int
    container_id: str
    created_at: float = field(default_factory=time.monotonic)
    # When True, container has been checked out and is in use
    in_use: bool = False


class ContainerPoolManager:
    """
    Pre-warmed Docker container pool manager.

    For each tier, maintains a pool of containers created with the correct
    seccomp/AppArmor/cap-drop bundle. When a tool call needs sandboxing,
    it pops a container from the pool, executes in it, tears it down, and
    the pool manager asynchronously replenishes the pool.

    This class depends on docker (optional import) and falls back to a
    no-sandbox stub if Docker is unavailable (e.g., testing environments).
    """

    def __init__(
        self,
        pool_size_per_tier: int,
        base_image: str,
        profile_store: Any,  # ProfileBundleStore
        container_timeout_seconds: int = 30,
        network_name: Optional[str] = None,
    ) -> None:
        self._pool_size = pool_size_per_tier
        self._base_image = base_image
        self._profile_store = profile_store
        self._timeout = container_timeout_seconds
        self._network_name = network_name

        self._pools: Dict[int, asyncio.Queue] = {
            tier: asyncio.Queue(maxsize=pool_size_per_tier + 5)
            for tier in range(5)
        }
        self._docker_client: Optional[Any] = None
        self._pool_depths: Dict[int, int] = {tier: 0 for tier in range(5)}
        self._last_spin_up_latency_ms: Dict[int, float] = {}
        self._docker_available = False

    async def initialize(self) -> None:
        """
        Initialize the Docker client and pre-warm the pool.
        Falls back gracefully if Docker is unavailable.
        """
        try:
            import docker
            self._docker_client = docker.from_env()
            self._docker_client.ping()
            self._docker_available = True
            logger.info("Docker available — pre-warming container pool (size=%d/tier)", self._pool_size)
            # Pre-warm all tiers concurrently
            tasks = [self._prewarm_tier(tier) for tier in range(5)]
            await asyncio.gather(*tasks, return_exceptions=True)
            logger.info("Container pool initialized.")
        except Exception as exc:
            logger.warning(
                "Docker unavailable (%s) — sandbox enforcement will run in simulation mode.", exc
            )
            self._docker_available = False

    async def _prewarm_tier(self, tier: int) -> None:
        """Pre-warm containers for a single tier."""
        for _ in range(self._pool_size):
            try:
                await self._create_and_pool(tier)
            except Exception as exc:
                logger.error("Failed to pre-warm Tier %d container: %s", tier, exc)

    async def _create_and_pool(self, tier: int) -> None:
        """
        Create a new container with the tier's profile bundle and add to pool.
        Creation is done in a thread executor to avoid blocking the event loop.
        """
        if not self._docker_available:
            return

        start = time.monotonic()
        loop = asyncio.get_event_loop()
        container = await loop.run_in_executor(
            None, self._create_container_sync, tier
        )
        elapsed_ms = (time.monotonic() - start) * 1000
        self._last_spin_up_latency_ms[tier] = elapsed_ms

        pooled = PooledContainer(
            tier=tier,
            container_id=container.id if hasattr(container, "id") else str(uuid.uuid4()),
        )
        try:
            self._pools[tier].put_nowait(pooled)
            self._pool_depths[tier] = self._pools[tier].qsize()
            logger.debug(
                "Pre-warmed Tier %d container %s (%.0fms)", tier, pooled.container_id[:12], elapsed_ms
            )
        except asyncio.QueueFull:
            # Pool is full — destroy the extra container
            try:
                loop.run_in_executor(None, lambda: container.remove(force=True))
            except Exception:
                pass

    def _create_container_sync(self, tier: int) -> Any:
        """
        Synchronous container creation (runs in thread executor).
        """
        bundle = self._profile_store.get_bundle(tier)
        docker_kwargs = bundle.to_docker_kwargs()

        container = self._docker_client.containers.create(
            image=self._base_image,
            command="sleep infinity",  # Idle placeholder; real command set on exec
            name=f"aacf-pool-t{tier}-{uuid.uuid4().hex[:8]}",
            detach=True,
            **docker_kwargs,
        )
        return container

    async def acquire(self, tier: int) -> Optional[PooledContainer]:
        """
        Acquire a pre-warmed container from the pool for the given tier.
        Returns None if Docker is unavailable (simulation mode).

        Args:
            tier: Required tier level.

        Returns:
            PooledContainer or None.
        """
        if not self._docker_available:
            return None

        try:
            container = self._pools[tier].get_nowait()
            container.in_use = True
            self._pool_depths[tier] = self._pools[tier].qsize()
            # Asynchronously replenish
            asyncio.create_task(self._create_and_pool(tier))
            return container
        except asyncio.QueueEmpty:
            # Pool empty — create on demand (cold-start path)
            logger.warning("Tier %d pool empty — creating container on demand (cold-start)", tier)
            start = time.monotonic()
            loop = asyncio.get_event_loop()
            try:
                container_obj = await loop.run_in_executor(
                    None, self._create_container_sync, tier
                )
                elapsed_ms = (time.monotonic() - start) * 1000
                self._last_spin_up_latency_ms[tier] = elapsed_ms
                return PooledContainer(
                    tier=tier,
                    container_id=container_obj.id,
                    in_use=True,
                )
            except Exception as exc:
                logger.error("On-demand container creation failed: %s", exc)
                return None

    async def release(self, container: PooledContainer) -> None:
        """
        Tear down and destroy the container after use.
        A fresh container will be created to replenish the pool (Section 9.5).
        """
        if not self._docker_available or container is None:
            return
        loop = asyncio.get_event_loop()
        try:
            await loop.run_in_executor(
                None, self._destroy_container_sync, container.container_id
            )
        except Exception as exc:
            logger.warning("Container %s teardown error: %s", container.container_id[:12], exc)

    def _destroy_container_sync(self, container_id: str) -> None:
        """Synchronous container removal (runs in thread executor)."""
        try:
            c = self._docker_client.containers.get(container_id)
            c.remove(force=True)
            logger.debug("Container %s destroyed.", container_id[:12])
        except Exception as exc:
            logger.debug("Container %s already removed: %s", container_id[:12], exc)

    def get_pool_status(self) -> Dict[str, Any]:
        """Return current pool status for monitoring/health endpoint."""
        return {
            "docker_available": self._docker_available,
            "pool_depths": {f"tier{t}": self._pools[t].qsize() for t in range(5)},
            "last_spin_up_latency_ms": {
                f"tier{t}": round(self._last_spin_up_latency_ms.get(t, 0), 1)
                for t in range(5)
            },
        }

    async def shutdown(self) -> None:
        """Drain and destroy all pooled containers on shutdown."""
        if not self._docker_available:
            return
        logger.info("Draining container pool...")
        for tier in range(5):
            while not self._pools[tier].empty():
                try:
                    c = self._pools[tier].get_nowait()
                    await self.release(c)
                except asyncio.QueueEmpty:
                    break
        logger.info("Container pool drained.")

    async def execute_in_sandbox(
        self,
        tier: int,
        session_id: str,
        command: str,
        input_data: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Execute a command in a sandboxed container at the given tier.

        Args:
            tier: Security tier level.
            session_id: Session identifier (for logging).
            command: Shell command to execute.
            input_data: Optional stdin data.
            timeout: Override timeout in seconds.

        Returns:
            Dict with 'stdout', 'stderr', 'exit_code', 'latency_ms'.
        """
        effective_timeout = timeout or self._timeout
        start = time.monotonic()

        if not self._docker_available:
            # Simulation mode: pretend to execute
            logger.info(
                "SIMULATION | execute_in_sandbox tier=%d session=%s cmd=%s",
                tier, session_id, command[:80]
            )
            return {
                "stdout": f"[SIMULATION MODE] Would execute: {command}",
                "stderr": "",
                "exit_code": 0,
                "latency_ms": 5,
                "simulation": True,
            }

        container_handle = await self.acquire(tier)
        try:
            if container_handle is None:
                return {
                    "stdout": "",
                    "stderr": "Container unavailable",
                    "exit_code": 1,
                    "latency_ms": 0,
                    "error": "container_unavailable",
                }

            loop = asyncio.get_event_loop()
            result = await asyncio.wait_for(
                loop.run_in_executor(
                    None,
                    lambda: self._run_in_container_sync(
                        container_handle.container_id,
                        command,
                        input_data,
                    ),
                ),
                timeout=effective_timeout,
            )
            latency_ms = int((time.monotonic() - start) * 1000)
            result["latency_ms"] = latency_ms
            return result

        except asyncio.TimeoutError:
            latency_ms = int((time.monotonic() - start) * 1000)
            logger.warning(
                "Container execution timeout (tier=%d session=%s timeout=%ds)",
                tier, session_id, effective_timeout
            )
            return {
                "stdout": "",
                "stderr": f"Execution timeout after {effective_timeout}s",
                "exit_code": 124,  # Standard timeout exit code
                "latency_ms": latency_ms,
                "error": "timeout",
            }
        finally:
            if container_handle:
                await self.release(container_handle)

    def _run_in_container_sync(
        self,
        container_id: str,
        command: str,
        input_data: Optional[str],
    ) -> Dict[str, Any]:
        """Synchronous container exec (runs in thread executor)."""
        try:
            container = self._docker_client.containers.get(container_id)
            container.start()
            result = container.exec_run(
                cmd=["sh", "-c", command],
                stdin=input_data is not None,
                stdout=True,
                stderr=True,
                demux=True,
            )
            stdout = (result.output[0] or b"").decode("utf-8", errors="replace")
            stderr = (result.output[1] or b"").decode("utf-8", errors="replace")
            return {
                "stdout": stdout,
                "stderr": stderr,
                "exit_code": result.exit_code or 0,
            }
        except Exception as exc:
            return {
                "stdout": "",
                "stderr": str(exc),
                "exit_code": 1,
                "error": str(exc),
            }
