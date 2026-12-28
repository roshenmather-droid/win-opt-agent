"""CLI entry point for win-opt-agent (supports both python -m and frozen win-opt-agent.exe)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from win_opt_agent.agent.orchestrator import OptimizationOrchestrator


def _load_dotenv_if_present() -> None:
    """Load optional .env (GEMINI_API_KEY) from next to the .exe or working directory."""
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir / ".env")
        candidates.append(exe_dir.parent / ".env")
    candidates.append(Path.cwd() / ".env")

    for env_path in candidates:
        if not env_path.is_file():
            continue
        try:
            for raw_line in env_path.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key and val and key not in os.environ:
                    os.environ[key] = val
        except OSError:
            continue
        break


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="win-opt-agent",
        description="Human-in-the-Loop Windows 10/11 Diagnostic & Performance Optimization Agent.",
    )
    parser.add_argument(
        "--sessions-dir",
        type=Path,
        default=None,
        help="Directory where session reports, backups, and rollback scripts are saved.",
    )
    sub = parser.add_subparsers(dest="command")

    # audit
    p_audit = sub.add_parser("audit", help="Run a 100%% read-only system audit and generate report.html.")
    p_audit.add_argument("--no-gemini", action="store_true", help="Run strictly offline without calling Gemini.")
    p_audit.add_argument("--open-report", action="store_true", help="Open report.html in the default browser.")

    # optimize
    p_opt = sub.add_parser(
        "optimize",
        help="Audit PC, open interactive review UI / CLI gate, and execute ONLY human-approved actions.",
    )
    p_opt.add_argument(
        "--ui",
        choices=("web", "cli"),
        default="web",
        help="Review interface: 'web' (interactive report + verification dialog, default) or 'cli' (terminal).",
    )
    p_opt.add_argument(
        "--dry-run",
        action="store_true",
        help="Simulate the entire approval and execution flow without changing anything on the PC.",
    )
    p_opt.add_argument("--no-gemini", action="store_true", help="Run strictly offline without calling Gemini.")
    p_opt.add_argument(
        "--no-browser",
        action="store_true",
        help="Start the local review web UI without automatically launching a browser tab.",
    )

    # disk (fast dedicated Disk Space Saver & Optimizer)
    p_disk = sub.add_parser(
        "disk",
        help="Run a fast deep Disk Space Saver & Optimizer scan (caches, folder map, stale installers, SHA-256 duplicates, CompactOS, Storage Sense).",
    )
    p_disk.add_argument(
        "--ui",
        choices=("web", "cli"),
        default="web",
        help="Review interface: 'web' (opens directly on Disk Saver tab, default) or 'cli'.",
    )
    p_disk.add_argument("--dry-run", action="store_true", help="Simulate without changing anything on the PC.")
    p_disk.add_argument("--no-gemini", action="store_true", help="Run strictly offline without calling Gemini.")
    p_disk.add_argument("--no-browser", action="store_true", help="Do not auto-open a browser tab.")

    # rollback
    p_rb = sub.add_parser(
        "rollback",
        help="Preview and (after confirmation) run rollback.ps1 from a previous session folder.",
    )
    p_rb.add_argument("session_dir", type=Path, help="Path to a session directory (e.g., sessions/20261218_120000).")

    return parser


def main(argv: list[str] | None = None) -> int:
    _load_dotenv_if_present()
    effective_argv = list(sys.argv[1:] if argv is None else argv)

    # Double-clicking win-opt-agent.exe launches with no args -> default to interactive optimize mode!
    if not effective_argv:
        effective_argv = ["optimize", "--ui", "web"]

    parser = build_parser()
    args = parser.parse_args(effective_argv)

    orch = OptimizationOrchestrator(sessions_root=args.sessions_dir)

    if args.command == "audit":
        orch.run_audit(use_gemini=not args.no_gemini, open_report=args.open_report)
        return 0

    if args.command == "disk":
        orch.run_optimize(
            ui_mode=getattr(args, "ui", "web"),
            dry_run=getattr(args, "dry_run", False),
            use_gemini=not getattr(args, "no_gemini", False),
            open_browser=not getattr(args, "no_browser", False),
            disk_only=True,
        )
        return 0

    if args.command == "optimize" or args.command is None:
        orch.run_optimize(
            ui_mode=getattr(args, "ui", "web"),
            dry_run=getattr(args, "dry_run", False),
            use_gemini=not getattr(args, "no_gemini", False),
            open_browser=not getattr(args, "no_browser", False),
        )
        return 0

    if args.command == "rollback":
        ok = orch.run_rollback(args.session_dir)
        return 0 if ok else 1

    return 1


if __name__ == "__main__":
    exit_code = main()
    # Keep console open briefly if launched by double-clicking the frozen .exe
    if getattr(sys, "frozen", False) and len(sys.argv) <= 1:
        try:
            input("\nPress Enter to close...")
        except EOFError:
            pass
    sys.exit(exit_code)
