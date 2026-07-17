#!/usr/bin/env python3
"""
Database initialization script.
Creates all tables and seeds the initial config version.
Run once before first use: python scripts/init_db.py
"""

import asyncio
import os
import sys
from pathlib import Path

# Ensure project root is in path
sys.path.insert(0, str(Path(__file__).parent.parent))

from aacf.config.loader import load_config, get_config_version_hash
from aacf.db.session import setup_db, init_db
from aacf.db.repositories import ConfigVersionRepository
import yaml
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)-8s | %(message)s")
logger = logging.getLogger(__name__)


async def main() -> None:
    cfg_path = os.getenv("AACF_CONFIG_PATH", "aacf/config/defaults.yaml")
    cfg = load_config(cfg_path)

    db_url = os.getenv("AACF_DB_URL", "sqlite+aiosqlite:///./aacf.db")
    logger.info("Initializing database: %s", db_url)

    engine, session_factory = setup_db(db_url)
    await init_db(engine)

    # Seed initial config version
    async with session_factory() as session:
        repo = ConfigVersionRepository(session)
        config_blob = yaml.dump(cfg.model_dump())
        version_id = get_config_version_hash()
        await repo.upsert(version_id, config_blob)
        logger.info("Config version seeded: %s", version_id[:16])

    await engine.dispose()
    logger.info("✅ Database initialized successfully.")


if __name__ == "__main__":
    asyncio.run(main())
