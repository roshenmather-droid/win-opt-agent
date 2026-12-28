"""End-to-end orchestrator tying Observe -> Analyze -> Gemini -> HITL -> Execute -> Report."""

from __future__ import annotations

import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Callable

from rich.console import Console
from rich.panel import Panel

from win_opt_agent.agent.analyzer import DeterministicAnalyzer
from win_opt_agent.agent.gemini_advisor import GeminiAdvisor
from win_opt_agent.collectors.runner import PowerShellRunner, SubprocessPowerShellRunner
from win_opt_agent.collectors.telemetry import WindowsTelemetryCollector
from win_opt_agent.executor.runner import ControlledExecutor
from win_opt_agent.hitl.gate import CliApprovalGate
from win_opt_agent.models import AnalysisResult, ApprovalManifest, DeltaReport
from win_opt_agent.ui.report_builder import render_report_html
from win_opt_agent.ui.web_server import LocalReviewServer


def _default_sessions_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "sessions"
    return Path.cwd() / "sessions"


class OptimizationOrchestrator:
    """High-level coordinator for audit, optimize, and rollback workflows."""

    def __init__(
        self,
        *,
        runner: PowerShellRunner | None = None,
        gemini_advisor: GeminiAdvisor | None = None,
        sessions_root: Path | None = None,
        console: Console | None = None,
    ) -> None:
        native_default = runner is None and sys.platform == "win32"
        self.runner = runner or SubprocessPowerShellRunner()
        self.collector = WindowsTelemetryCollector(
            runner=self.runner, use_native=native_default
        )
        self.analyzer = DeterministicAnalyzer()
        self.gemini = gemini_advisor or GeminiAdvisor()
        self.executor = ControlledExecutor(
            runner=self.runner, collector=self.collector, use_native=native_default
        )
        self.sessions_root = sessions_root or _default_sessions_root()
        self.console = console or Console()

    def run_audit(
        self,
        *,
        use_gemini: bool = True,
        open_report: bool = False,
        disk_only: bool = False,
    ) -> tuple[AnalysisResult, Path]:
        """Run a 100% read-only audit and save snapshot.json, analysis.json, and report.html."""
        label = "deep disk space & optimization diagnostics" if disk_only else "read-only Windows diagnostics"
        self.console.print(f"[bold cyan]Phase 1/2: Collecting {label}...[/bold cyan]")

        def on_probe(idx: int, total: int, label_txt: str) -> None:
            self.console.print(f"  [{idx}/{total}] {label_txt}...")

        snapshot = (
            self.collector.collect_disk_only(progress_cb=on_probe)
            if disk_only
            else self.collector.collect_all(progress_cb=on_probe)
        )

        self.console.print("[bold cyan]Phase 2/2: Analyzing findings (Offline Rules + Gemini)...[/bold cyan]")
        analysis = self.analyzer.analyze(snapshot, sessions_root=self.sessions_root)
        analysis = self.gemini.enrich(analysis, enabled=use_gemini)

        session_dir = self.sessions_root / analysis.session_id
        session_dir.mkdir(parents=True, exist_ok=True)

        (session_dir / "snapshot.json").write_text(
            snapshot.model_dump_json(indent=2), encoding="utf-8"
        )
        (session_dir / "analysis.json").write_text(
            analysis.model_dump_json(indent=2), encoding="utf-8"
        )

        report_path = session_dir / "report.html"
        report_path.write_text(
            render_report_html(
                analysis,
                interactive=False,
                default_tab="disk" if disk_only else "actions",
            ),
            encoding="utf-8",
        )

        self.console.print(
            Panel(
                f"[bold]Health Score:[/bold] {analysis.health_score}/100\n"
                f"[bold]Findings:[/bold] {len(analysis.findings)} | "
                f"[bold]Reviewable Actions:[/bold] {len(analysis.proposals)} | "
                f"[bold]Aggressive Advisories (Read-Only):[/bold] {len(analysis.advisory_tweaks)}\n"
                f"[bold]Gemini Advisor:[/bold] {'Active (' + analysis.gemini_insights.model + ')' if analysis.gemini_insights.used else 'Offline Deterministic Mode'}\n"
                f"[bold]Report saved:[/bold] {report_path}",
                title="Audit Complete (Zero Changes Made)",
                border_style="green",
            )
        )
        if snapshot.probe_warnings:
            self.console.print(
                Panel(
                    "\n".join(f"- {w}" for w in snapshot.probe_warnings),
                    title=f"Probe Warnings ({len(snapshot.probe_warnings)})",
                    border_style="yellow",
                )
            )

        if open_report:
            webbrowser.open(report_path.resolve().as_uri())

        return analysis, session_dir

    def run_optimize(
        self,
        *,
        ui_mode: str = "web",
        dry_run: bool = False,
        use_gemini: bool = True,
        open_browser: bool = True,
        disk_only: bool = False,
        input_fn: Callable[[str], str] | None = None,
    ) -> tuple[AnalysisResult, DeltaReport | None, Path]:
        """Run full Observe -> Analyze -> HITL Review -> Checkpoint -> Execute -> Verify workflow."""
        analysis, session_dir = self.run_audit(
            use_gemini=use_gemini, open_report=False, disk_only=disk_only
        )

        delta_report: DeltaReport | None = None

        if ui_mode == "web":
            def on_execute(manifest: ApprovalManifest, progress_cb: Callable[[str], None]) -> DeltaReport:
                return self.executor.execute(
                    analysis, manifest, session_dir, progress_cb=progress_cb
                )

            server = LocalReviewServer(
                analysis,
                on_execute,
                dry_run=dry_run,
                default_tab="disk" if disk_only else "actions",
            )
            url = server.start(open_browser=open_browser)
            self.console.print(
                Panel(
                    f"[bold green]Interactive Review Report is open at:[/bold green] {url}\n\n"
                    "1. Review your PC health summary, findings, and read-only Aggressive Tweaks.\n"
                    "2. Tick the actions you want, then click [bold]Verify & Start Execution[/bold].\n"
                    "3. Nothing will execute until you confirm inside the verification dialog.\n"
                    "Press [bold]Ctrl+C[/bold] in this window at any time to close the review server.",
                    title="Human-in-the-Loop Review Ready",
                    border_style="cyan",
                )
            )
            _, delta_report = server.wait_until_closed()
        else:
            gate = CliApprovalGate(console=self.console, input_fn=input_fn)
            manifest = gate.review(analysis, dry_run=dry_run)
            if manifest.confirmed_by_human:
                delta_report = self.executor.execute(
                    analysis,
                    manifest,
                    session_dir,
                    progress_cb=lambda msg: self.console.print(f"  [cyan]{msg}[/cyan]"),
                )
            else:
                self.console.print("[yellow]No actions approved. Exiting with zero changes.[/yellow]")

        # Update static report.html with post-execution delta if anything ran
        if delta_report is not None:
            (session_dir / "report.html").write_text(
                render_report_html(
                    analysis,
                    interactive=False,
                    dry_run=dry_run,
                    delta_report=delta_report,
                ),
                encoding="utf-8",
            )
            self.console.print(
                f"[green]Updated final report saved to:[/green] {session_dir / 'report.html'}"
            )

        return analysis, delta_report, session_dir

    def run_rollback(
        self,
        session_dir: Path,
        *,
        input_fn: Callable[[str], str] | None = None,
    ) -> bool:
        """Preview rollback.ps1 and execute it ONLY after explicit human confirmation."""
        rollback_script = session_dir / "rollback.ps1"
        if not rollback_script.exists():
            self.console.print(f"[red]No rollback.ps1 found in {session_dir}[/red]")
            return False

        content = rollback_script.read_text(encoding="utf-8")
        self.console.print(Panel(content, title=f"Rollback Preview: {rollback_script}", border_style="yellow"))

        ask = input_fn or input
        confirm = ask("Execute this rollback script now? [y/N] > ").strip().lower()
        if confirm not in {"y", "yes"}:
            self.console.print("[yellow]Rollback cancelled by user.[/yellow]")
            return False

        ps_exe = (
            self.runner.executable
            if isinstance(self.runner, SubprocessPowerShellRunner)
            else "powershell.exe"
        )
        completed = subprocess.run(
            [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(rollback_script)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
        if completed.stdout:
            self.console.print(completed.stdout)
        if completed.stderr:
            self.console.print(f"[red]{completed.stderr}[/red]")
        return completed.returncode == 0
