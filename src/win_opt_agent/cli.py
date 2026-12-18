"""CLI entry point for win-opt-agent."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from win_opt_agent.agent.orchestrator import OptimizationOrchestrator


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="win-opt-agent",
        description="Human-in-the-Loop Windows 10/11 Diagnostic & Performance Optimization Agent.",
    )
    parser.add_argument(
        "--sessions-dir",
        type=Path,
        default=None,
        help="Directory where session reports, backups, and rollback scripts are saved (default: ./sessions).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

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

    # rollback
    p_rb = sub.add_parser(
        "rollback",
        help="Preview and (after confirmation) run rollback.ps1 from a previous session folder.",
    )
    p_rb.add_argument("session_dir", type=Path, help="Path to a session directory (e.g., sessions/20261218_120000).")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    orch = OptimizationOrchestrator(sessions_root=args.sessions_dir)

    if args.command == "audit":
        orch.run_audit(use_gemini=not args.no_gemini, open_report=args.open_report)
        return 0

    if args.command == "optimize":
        orch.run_optimize(
            ui_mode=args.ui,
            dry_run=args.dry_run,
            use_gemini=not args.no_gemini,
            open_browser=not args.no_browser,
        )
        return 0

    if args.command == "rollback":
        ok = orch.run_rollback(args.session_dir)
        return 0 if ok else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
