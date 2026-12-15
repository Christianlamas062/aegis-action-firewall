"""Smoke test executing the offline 3-act Caracas Fintech demo (`--auto`)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys


def test_demo_caracas_fintech_auto_runs_cleanly_offline() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    demo_script = repo_root / "examples" / "demo_caracas_fintech.py"

    proc = subprocess.run(
        [sys.executable, str(demo_script), "--auto"],
        cwd=str(repo_root),
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30.0,
        check=False,
    )

    assert proc.returncode == 0, f"stderr={proc.stderr!r}\nstdout={proc.stdout!r}"
    out = proc.stdout
    assert "COMMITTED" in out
    assert "sockets_opened=1" in out
    assert "[REDACTED_AEGIS_SECRET]" in out
    assert "AKIA-DEMO-TREASURY-OFFLINE-9941" not in out
    assert "DENY_TAINTED_EGRESS" in out
    assert "sockets_opened=0" in out
    assert "netsh advfirewall" in out
    assert "OUTCOME_UNKNOWN" in out
    assert "DENY_STALE_FENCING_EPOCH" in out
