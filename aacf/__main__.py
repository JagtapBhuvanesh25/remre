"""AACF CLI entry point."""


def main() -> None:
    """AACF command-line interface."""
    import sys
    print("AACF — Adaptive AI Containment Framework v1.0.0")
    print("Usage: uvicorn aacf.api.main:app --host 0.0.0.0 --port 8000")
    print("       streamlit run dashboard/Home.py")
    print("       python scripts/init_db.py")
    print("       python scripts/run_demo_scenario.py --scenario all")


if __name__ == "__main__":
    main()
