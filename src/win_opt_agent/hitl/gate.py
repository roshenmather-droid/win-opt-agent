"""Interactive Rich terminal Human-in-the-Loop approval gate (--ui cli fallback)."""

from __future__ import annotations

from typing import Callable

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from win_opt_agent.models import (
    AnalysisResult,
    ApprovalDecision,
    ApprovalManifest,
    ApprovalStatus,
    RiskLevel,
)


class CliApprovalGate:
    """Walks the user through proposals interactively in the terminal and enforces explicit approval."""

    def __init__(
        self,
        console: Console | None = None,
        input_fn: Callable[[str], str] | None = None,
    ) -> None:
        self.console = console or Console()
        self.input_fn = input_fn or input

    def review(self, analysis: AnalysisResult, *, dry_run: bool = False) -> ApprovalManifest:
        self._print_summary(analysis, dry_run=dry_run)

        if not analysis.proposals:
            self.console.print("[green]No executable actions needed. Exiting cleanly.[/green]")
            return ApprovalManifest(
                session_id=analysis.session_id,
                dry_run=dry_run,
                confirmed_by_human=False,
                decisions=[],
            )

        decisions: list[ApprovalDecision] = []
        bulk_low_categories: set[str] = set()
        aborted = False

        for idx, prop in enumerate(analysis.proposals, start=1):
            if aborted:
                decisions.append(
                    ApprovalDecision(
                        proposal_id=prop.id,
                        status=ApprovalStatus.SKIPPED,
                        payload_hash=prop.payload_hash(),
                    )
                )
                continue

            # Bulk-low ONLY applies to LOW-risk items (MEDIUM/HIGH ALWAYS require individual confirmation)
            if prop.risk_level == RiskLevel.LOW and prop.category.value in bulk_low_categories:
                decisions.append(
                    ApprovalDecision(
                        proposal_id=prop.id,
                        status=ApprovalStatus.APPROVED,
                        payload_hash=prop.payload_hash(),
                        reviewer_note="Approved via category LOW-risk batch",
                    )
                )
                self.console.print(f"  [green][AUTO-LOW APPROVED][/green] {prop.title}")
                continue

            while True:
                risk_color = {
                    RiskLevel.LOW: "green",
                    RiskLevel.MEDIUM: "yellow",
                    RiskLevel.HIGH: "red",
                }.get(prop.risk_level, "magenta")

                self.console.print(
                    Panel(
                        f"[bold]{prop.title}[/bold]\n"
                        f"Category: [cyan]{prop.category.value}[/cyan] | "
                        f"Risk: [{risk_color}]{prop.risk_level.value}[/{risk_color}] | "
                        f"Impact: [blue]{prop.impact_summary}[/blue]\n"
                        f"{prop.description}\n"
                        f"[dim]Why: {prop.rationale}[/dim]",
                        title=f"Action {idx}/{len(analysis.proposals)}",
                    )
                )
                prompt = "[a] Approve  [s] Skip  [i] Inspect command  [l] Approve all LOW in category  [q] Abort > "
                choice = self.input_fn(prompt).strip().lower()

                if choice == "i":
                    self.console.print(f"  [bold]Command :[/bold] {prop.command_preview}")
                    self.console.print(f"  [bold]Rollback:[/bold] {prop.rollback_preview}")
                    continue
                if choice == "a":
                    decisions.append(
                        ApprovalDecision(
                            proposal_id=prop.id,
                            status=ApprovalStatus.APPROVED,
                            payload_hash=prop.payload_hash(),
                        )
                    )
                    break
                if choice == "l":
                    if prop.risk_level != RiskLevel.LOW:
                        self.console.print(
                            "[yellow]Only LOW-risk actions can be bulk-approved. "
                            "Please explicitly choose [a] or [s] for this MEDIUM/HIGH risk item.[/yellow]"
                        )
                        continue
                    bulk_low_categories.add(prop.category.value)
                    decisions.append(
                        ApprovalDecision(
                            proposal_id=prop.id,
                            status=ApprovalStatus.APPROVED,
                            payload_hash=prop.payload_hash(),
                            reviewer_note="Approved via category LOW-risk batch",
                        )
                    )
                    break
                if choice in {"s", ""}:
                    decisions.append(
                        ApprovalDecision(
                            proposal_id=prop.id,
                            status=ApprovalStatus.SKIPPED,
                            payload_hash=prop.payload_hash(),
                        )
                    )
                    break
                if choice == "q":
                    aborted = True
                    decisions.append(
                        ApprovalDecision(
                            proposal_id=prop.id,
                            status=ApprovalStatus.REJECTED,
                            payload_hash=prop.payload_hash(),
                        )
                    )
                    break
                self.console.print("[red]Invalid choice. Enter a, s, i, l, or q.[/red]")

        approved_count = sum(1 for d in decisions if d.status == ApprovalStatus.APPROVED)
        confirmed = False
        if approved_count > 0 and not aborted:
            mode_label = "DRY-RUN SIMULATION" if dry_run else "LIVE EXECUTION (Restore Point created first)"
            final = self.input_fn(
                f"\nFinal confirmation: proceed with {approved_count} approved action(s) in {mode_label}? [y/N] > "
            ).strip().lower()
            confirmed = final in {"y", "yes"}

        return ApprovalManifest(
            session_id=analysis.session_id,
            dry_run=dry_run,
            confirmed_by_human=confirmed,
            decisions=decisions,
        )

    def _print_summary(self, analysis: AnalysisResult, *, dry_run: bool) -> None:
        self.console.print(
            Panel(
                f"[bold]Health Score:[/bold] {analysis.health_score}/100 | "
                f"[bold]Mode:[/bold] {'DRY-RUN' if dry_run else 'LIVE'}\n"
                f"{analysis.gemini_insights.executive_summary}",
                title="win-opt-agent Diagnostic Summary",
                border_style="cyan",
            )
        )
        if analysis.advisory_tweaks:
            tbl = Table(title="Aggressive Tweaks (Advisory Only — Never Auto-Executed)")
            tbl.add_column("Tweak", style="magenta")
            tbl.add_column("Key Benefit", style="green")
            tbl.add_column("Primary Risk", style="red")
            for adv in analysis.advisory_tweaks:
                tbl.add_row(
                    adv.title,
                    adv.benefits[0] if adv.benefits else "",
                    adv.risks[0] if adv.risks else "",
                )
            self.console.print(tbl)
