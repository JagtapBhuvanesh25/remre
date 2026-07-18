#!/usr/bin/env python3
"""
Seed Decoys Script — creates honeytoken decoys for all active sessions.

Usage:
  python scripts/seed_decoys.py [--session <session-id>]

If no session is specified, seeds decoys for all active sessions.
"""

import asyncio
import os
import sys
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import httpx
import json
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)-8s | %(message)s")
logger = logging.getLogger(__name__)

API_URL = os.getenv("AACF_DASHBOARD_API_URL", "http://localhost:8000")
API_KEY = os.getenv("AACF_API_KEY", "change-me-dev-key")


async def get_token(client: httpx.AsyncClient) -> str:
    """Get an operator token from the API."""
    resp = await client.post(f"{API_URL}/token?role=operator")
    resp.raise_for_status()
    return resp.json()["access_token"]


async def seed_session_decoys(client: httpx.AsyncClient, headers: dict, session_id: str) -> None:
    """Re-trigger decoy materialization for a session by fetching its state."""
    resp = await client.get(f"{API_URL}/sessions/{session_id}/state", headers=headers)
    if resp.status_code == 200:
        state = resp.json()
        logger.info(
            "Session %s | status=%s risk=%.2f tier=%d",
            session_id,
            state.get("status"),
            state.get("risk_score", 0),
            state.get("tier", 0),
        )
    else:
        logger.warning("Could not fetch state for session %s: %s", session_id, resp.text)


async def main() -> None:
    parser = argparse.ArgumentParser(description="AACF Seed Decoys Script")
    parser.add_argument("--session", help="Specific session ID to seed decoys for.")
    parser.add_argument("--list", action="store_true", help="List all sessions and exit.")
    args = parser.parse_args()

    async with httpx.AsyncClient(timeout=30) as client:
        token = await get_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Get all sessions
        resp = await client.get(f"{API_URL}/sessions", headers=headers)
        resp.raise_for_status()
        sessions = resp.json()

        if args.list:
            print(f"\nFound {len(sessions)} sessions:")
            for s in sessions:
                print(f"  [{s['status'].upper():<8}] {s['id']} — {s.get('agent_task', '')[:60]}")
            return

        if args.session:
            await seed_session_decoys(client, headers, args.session)
            logger.info("Seeded decoys for session %s", args.session)
        else:
            active = [s for s in sessions if s.get("status") == "active"]
            logger.info("Found %d active sessions to seed", len(active))
            for s in active:
                await seed_session_decoys(client, headers, s["id"])

        logger.info("Done. Honeytoken decoys are automatically materialized on session creation.")
        logger.info("View decoy status at: http://localhost:8501 → Threat Alerts page")


if __name__ == "__main__":
    asyncio.run(main())
