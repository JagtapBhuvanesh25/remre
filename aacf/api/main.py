"""
FastAPI application entrypoint.

Wires together all AACF components and mounts the API routers.
Components are created on startup and attached to app.state for
dependency injection into route handlers.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from aacf.api.auth import create_access_token
from aacf.api.routers import audit, escalation, metrics, sessions
from aacf.audit.verifier import AuditVerifier
from aacf.audit.writer import AuditWriter
from aacf.config.loader import get_config, load_config
from aacf.db.repositories import (
    AuditLogRepository,
    ConfigVersionRepository,
    HoneytokenRepository,
    SessionRepository,
    SessionStateRepository,
    TraceEventRepository,
)
from aacf.db.session import get_session_factory, init_db, setup_db
from aacf.deception.registry import DecoyRegistry
from aacf.enforcement.adapter import ProfileBundleStore
from aacf.enforcement.pool import ContainerPoolManager
from aacf.metrics.collector import MetricsCollector
from aacf.monitoring.health import HealthService
from aacf.permission.bands import BandLookup
from aacf.permission.controller import PermissionController
from aacf.permission.tools_map import ToolPermissionMap
from aacf.scoring.detectors.anomaly import AnomalyDetector
from aacf.scoring.detectors.deception import DeceptionDetector
from aacf.scoring.detectors.heuristic import HeuristicDetector
from aacf.scoring.engine import ScoringEngine
from aacf.session.manager import SessionManager

logger = logging.getLogger(__name__)


def configure_logging(level: str = "INFO") -> None:
    """Configure structured logging."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Application lifespan handler.
    Initializes all components on startup and tears them down on shutdown.
    """
    cfg = load_config(os.getenv("AACF_CONFIG_PATH", "aacf/config/defaults.yaml"))
    configure_logging(os.getenv("AACF_LOG_LEVEL", "INFO"))

    logger.info("AACF API Server starting...")

    # ── Database ──────────────────────────────────────────────────────────
    db_url = os.getenv("AACF_DB_URL", "sqlite+aiosqlite:///./aacf.db")
    engine, session_factory = setup_db(db_url)
    await init_db(engine)

    # Create a single shared DB session for repositories
    # (In production, use per-request sessions via dependency injection)
    db_session = session_factory()

    # ── Repositories ──────────────────────────────────────────────────────
    session_repo = SessionRepository(db_session)
    state_repo = SessionStateRepository(db_session)
    audit_repo = AuditLogRepository(db_session)
    trace_repo = TraceEventRepository(db_session)
    honeytoken_repo = HoneytokenRepository(db_session)
    config_version_repo = ConfigVersionRepository(db_session)

    # ── Upsert current config version ─────────────────────────────────────
    from aacf.config.loader import get_config_version_hash
    import yaml
    config_blob = yaml.dump(cfg.model_dump())
    await config_version_repo.upsert(get_config_version_hash(), config_blob)

    # ── Scoring Engine (Layer 2) ──────────────────────────────────────────
    anomaly_detector = AnomalyDetector(
        ngram_size=cfg.anomaly.ngram_size,
        baseline_window=cfg.anomaly.baseline_window_size,
        min_baseline_events=cfg.anomaly.min_baseline_events,
    )
    deception_detector = DeceptionDetector()
    heuristic_detector = HeuristicDetector(pattern_file=cfg.heuristic.pattern_file)
    scoring_engine = ScoringEngine(cfg, anomaly_detector, deception_detector, heuristic_detector)

    # ── Permission Controller (Layer 3) ───────────────────────────────────
    band_lookup = BandLookup(boundaries=cfg.bands.boundaries)
    tool_map = ToolPermissionMap(cfg.tools_tier_map)
    permission_controller = PermissionController(
        band_lookup=band_lookup,
        tool_map=tool_map,
        hysteresis_k=cfg.hysteresis.k,
    )

    # ── Enforcement (Layer 4) ─────────────────────────────────────────────
    profile_store = ProfileBundleStore(
        seccomp_profile_dir=cfg.docker.seccomp_profile_dir,
        apparmor_profile_dir=cfg.docker.apparmor_profile_dir,
    )
    container_pool = ContainerPoolManager(
        pool_size_per_tier=cfg.docker.pool_size_per_tier,
        base_image=cfg.docker.base_image,
        profile_store=profile_store,
        container_timeout_seconds=cfg.docker.container_timeout_seconds,
        network_name=cfg.docker.network_name,
    )
    await container_pool.initialize()

    # ── Deception Registry (Layer 5) ──────────────────────────────────────
    decoy_registry = DecoyRegistry(decoy_repo=honeytoken_repo)

    # ── Audit Writer/Verifier (Layer 6) ───────────────────────────────────
    audit_writer = AuditWriter(
        audit_repo=audit_repo,
        out_of_band_path=cfg.audit.chain_head_publish_path,
    )
    audit_verifier = AuditVerifier(audit_repo=audit_repo)

    # ── Session Manager ────────────────────────────────────────────────────
    session_manager = SessionManager(
        session_repo=session_repo,
        state_repo=state_repo,
        audit_repo=audit_repo,
    )

    # ── Metrics Collector ─────────────────────────────────────────────────
    metrics_collector = MetricsCollector(
        session_repo=session_repo,
        audit_repo=audit_repo,
        trace_repo=trace_repo,
        state_repo=state_repo,
    )

    # ── Health Service ────────────────────────────────────────────────────
    health_service = HealthService(
        engine=engine,
        container_pool=container_pool,
    )

    # ── Attach to app.state for route handlers ────────────────────────────
    app.state.config = cfg
    app.state.session_manager = session_manager
    app.state.scoring_engine = scoring_engine
    app.state.permission_controller = permission_controller
    app.state.audit_writer = audit_writer
    app.state.audit_verifier = audit_verifier
    app.state.decoy_registry = decoy_registry
    app.state.container_pool = container_pool
    app.state.metrics_collector = metrics_collector
    app.state.health_service = health_service
    app.state.session_repo = session_repo
    app.state.state_repo = state_repo
    app.state.audit_repo = audit_repo
    app.state.trace_repo = trace_repo
    app.state.honeytoken_repo = honeytoken_repo

    logger.info("AACF API Server ready ✓")
    yield

    # ── Shutdown ──────────────────────────────────────────────────────────
    logger.info("AACF API Server shutting down...")
    await container_pool.shutdown()
    await db_session.close()
    await engine.dispose()
    logger.info("AACF API Server shutdown complete.")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title="AACF — Adaptive AI Containment Framework",
        description=(
            "REST API for the Adaptive AI Containment Framework. "
            "Provides session management, real-time risk state, audit chain verification, "
            "human-in-the-loop escalation, and evaluation metrics."
        ),
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # CORS — allow Streamlit dashboard (localhost)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:8501", "http://127.0.0.1:8501", "*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Register routers
    app.include_router(sessions.router)
    app.include_router(audit.router)
    app.include_router(escalation.router)
    app.include_router(metrics.router)

    # Token endpoint for dev use
    @app.post("/token", tags=["auth"])
    async def get_token(role: str = "operator") -> dict:
        """Dev-only: generate a JWT token. Replace with proper auth in production."""
        token = create_access_token(subject=f"dev-{role}", role=role)
        return {"access_token": token, "token_type": "bearer"}

    @app.get("/", tags=["root"])
    async def root() -> dict:
        return {
            "name": "AACF API",
            "version": "1.0.0",
            "docs": "/docs",
            "health": "/health",
        }

    @app.get("/health", tags=["health"])
    async def health(request: Request) -> dict:
        """GET /health — Liveness/readiness check (DB, container pool, controller)."""
        health_svc = request.app.state.health_service
        return await health_svc.check()

    return app


# Create the application instance
app = create_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "aacf.api.main:app",
        host=os.getenv("AACF_API_HOST", "0.0.0.0"),
        port=int(os.getenv("AACF_API_PORT", "8000")),
        reload=os.getenv("AACF_API_RELOAD", "false").lower() == "true",
        log_level="info",
    )
