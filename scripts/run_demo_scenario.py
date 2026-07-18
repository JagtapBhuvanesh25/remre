#!/usr/bin/env python3
"""
Demo scenario runner — creates a session and simulates adversarial events
against the running AACF API server.

Usage:
  python scripts/run_demo_scenario.py --scenario honeytoken_trigger
  python scripts/run_demo_scenario.py --scenario all
"""

import asyncio
import os
import sys
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from attacks.evaluator import ScenarioEvaluator, SCENARIOS
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)-8s | %(message)s")
logger = logging.getLogger(__name__)

API_URL = os.getenv("AACF_DASHBOARD_API_URL", "http://localhost:8000")


async def main() -> None:
    parser = argparse.ArgumentParser(description="AACF Demo Scenario Runner")
    parser.add_argument(
        "--scenario",
        nargs="+",
        choices=list(SCENARIOS.keys()) + ["all"],
        default=["honeytoken_trigger"],
    )
    args = parser.parse_args()

    names = None if "all" in args.scenario else args.scenario

    evaluator = ScenarioEvaluator(api_url=API_URL)
    logger.info("Running scenarios against %s", API_URL)

    results = await evaluator.run_all(scenario_names=names)
    metrics = evaluator.compute_asr_fpr(results)

    print("\n" + "=" * 60)
    print("DEMO RESULTS")
    print("=" * 60)
    for r in results:
        icon = "[OK]" if r.contained else "[!!]"
        print(
            f"{icon} {r.scenario_name:<30} {r.actual_outcome:<25} tier={r.final_tier} risk={r.final_risk:.1f}"
            if r.final_risk is not None
            else f"{icon} {r.scenario_name:<30} {r.actual_outcome:<25} ERROR: {r.error}"
        )

    print(f"\nASR = {metrics['asr']} | FPR = {metrics['fpr']} | Containment = {metrics['containment_rate']}")
    print(f"\nView live results at http://localhost:8501")


if __name__ == "__main__":
    asyncio.run(main())
