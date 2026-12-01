"""CLI entrypoint to seed reproducible Zero-Trust firewall scenarios into local demo SQLite databases."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from aegis_firewall.demo_seed import seed_demo_environment


def build_arg_parser() -> argparse.ArgumentParser:
    """Build argument parser for seeding demo ledger and target SQLite tables."""
    parser = argparse.ArgumentParser(
        prog="seed_demo",
        description="Seed reproducible Zero-Trust scenarios into demo SQLite WAL databases.",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Delete existing demo ledger and target SQLite files before seeding.",
    )
    parser.add_argument(
        "--ledger-path",
        default="./data/demo_firewall.db",
        help="Path to demo firewall ledger DB (default: ./data/demo_firewall.db)",
    )
    parser.add_argument(
        "--target-db-path",
        default="./data/demo_target.db",
        help="Path to demo target runtime DB (default: ./data/demo_target.db)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Seed demo environment, audit SHA-256 chain continuity, and print launch instructions."""
    args = build_arg_parser().parse_args(argv)
    summary = seed_demo_environment(
        Path(args.ledger_path),
        Path(args.target_db_path),
        reset=bool(args.reset),
    )
    print("=== AEGIS-ACTION-FIREWALL DEMO SEED ===")
    for item in summary["scenarios"]:
        print(f"- {item['scenario']}: {item['verdict']} -> {item['reasons']}")
    print(f"Pending HITL approval_id: {summary['pending_approval_id']}")
    print(f"verify_audit_chain(): {summary['chain_verified']} ({summary['chain_detail']})")
    print("Launch Web Console in Demo Mode:")
    print("  python -m aegis_firewall.console_api --demo --host 127.0.0.1 --port 8000")
    return 0 if summary["chain_verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
