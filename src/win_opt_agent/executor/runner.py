"""Controlled execution engine that runs ONLY human-approved, policy-verified actions."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from win_opt_agent.collectors.disk_scanner import (
    PYTHON_CLEANUP_TARGETS,
    clean_disk_target_python,
)
from win_opt_agent.collectors.native_win import execute_native_action
from win_opt_agent.collectors.runner import PowerShellRunner, SubprocessPowerShellRunner
from win_opt_agent.collectors.telemetry import WindowsTelemetryCollector
from win_opt_agent.executor.checkpoint import SafetyCheckpoint
from win_opt_agent.models import (
    ActionProposal,
    ActionType,
    AnalysisResult,
    ApprovalManifest,
    DeltaReport,
    ExecutionRecord,
)
from win_opt_agent.safety import SafetyPolicy


class ControlledExecutor:
    """Executes approved actions strictly against a verified ApprovalManifest."""

    def __init__(
        self,
        runner: PowerShellRunner,
        collector: WindowsTelemetryCollector | None = None,
        *,
        use_native: bool | None = None,
        use_python_disk_cleaner: bool | None = None,
    ) -> None:
        self.runner = runner
        self.collector = collector or WindowsTelemetryCollector(runner=runner)
        self.use_native = (
            use_native
            if use_native is not None
            else (isinstance(runner, SubprocessPowerShellRunner) and sys.platform == "win32")
        )
        self.checkpoint = SafetyCheckpoint(runner=runner, use_native=self.use_native)
        self.use_python_disk_cleaner = (
            use_python_disk_cleaner
            if use_python_disk_cleaner is not None
            else (self.use_native or isinstance(runner, SubprocessPowerShellRunner))
        )

    def execute(
        self,
        analysis: AnalysisResult,
        manifest: ApprovalManifest,
        session_dir: Path,
        *,
        progress_cb: Callable[[str], None] | None = None,
    ) -> DeltaReport:
        session_dir.mkdir(parents=True, exist_ok=True)
        audit_log_path = session_dir / "audit.jsonl"

        before_ram = analysis.snapshot.memory.available_gb
        before_disk = (
            analysis.snapshot.disk.volumes[0].free_gb
            if analysis.snapshot.disk.volumes
            else 0.0
        )
        before_startups = len(analysis.snapshot.memory.startup_items)

        # Hard invariant #1: refuse all execution unless explicitly confirmed by human
        if not manifest.confirmed_by_human:
            return DeltaReport(
                session_id=analysis.session_id,
                dry_run=manifest.dry_run,
                before_available_ram_gb=before_ram,
                after_available_ram_gb=before_ram,
                before_free_disk_gb=before_disk,
                after_free_disk_gb=before_disk,
                before_startup_count=before_startups,
                after_startup_count=before_startups,
                skipped_count=len(analysis.proposals),
            )

        approved_map = manifest.approved_map()
        approved_proposals = [p for p in analysis.proposals if p.id in approved_map]
        if not approved_proposals:
            return DeltaReport(
                session_id=analysis.session_id,
                dry_run=manifest.dry_run,
                before_available_ram_gb=before_ram,
                after_available_ram_gb=before_ram,
                before_free_disk_gb=before_disk,
                after_free_disk_gb=before_disk,
                before_startup_count=before_startups,
                after_startup_count=before_startups,
                skipped_count=len(analysis.proposals),
            )

        # Persist immutable approved manifest before changing anything
        (session_dir / "approved_plan.json").write_text(
            manifest.model_dump_json(indent=2), encoding="utf-8"
        )

        # Run pre-change Safety Checkpoint (Restore Point + Config Backup + optional Driver Backup)
        includes_drivers = any(
            p.action_type == ActionType.INSTALL_WU_DRIVER for p in approved_proposals
        )
        cp_result = self.checkpoint.create(
            analysis.session_id,
            session_dir,
            include_drivers=includes_drivers,
            dry_run=manifest.dry_run,
            progress_cb=progress_cb,
        )
        rollback_path = Path(cp_result.rollback_script_path)

        records: list[ExecutionRecord] = []
        succeeded = 0
        failed = 0
        skipped = len(analysis.proposals) - len(approved_proposals)

        for idx, prop in enumerate(approved_proposals, start=1):
            decision = approved_map[prop.id]
            started = datetime.now(timezone.utc).isoformat()

            # Hard invariant #2: payload hash verification prevents tampering after approval
            if decision.payload_hash != prop.payload_hash():
                rec = ExecutionRecord(
                    proposal_id=prop.id,
                    title=prop.title,
                    action_type=prop.action_type,
                    status="BLOCKED",
                    started_at=started,
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    exit_code=1,
                    stderr="Blocked: proposal parameters changed after approval (hash mismatch).",
                )
                records.append(rec)
                failed += 1
                self._append_audit(audit_log_path, rec)
                continue

            # Hard invariant #3: re-validate against SafetyPolicy (blocks advisory tweaks too!)
            verdict = SafetyPolicy.validate_proposal(prop, for_execution=True)
            if not verdict.allowed:
                rec = ExecutionRecord(
                    proposal_id=prop.id,
                    title=prop.title,
                    action_type=prop.action_type,
                    status="BLOCKED",
                    started_at=started,
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    exit_code=1,
                    stderr=f"Blocked by SafetyPolicy: {verdict.reason}",
                )
                records.append(rec)
                failed += 1
                self._append_audit(audit_log_path, rec)
                continue

            if progress_cb:
                prefix = "[DRY-RUN]" if manifest.dry_run else f"[{idx}/{len(approved_proposals)}]"
                progress_cb(f"{prefix} {prop.title}")

            if manifest.dry_run:
                rec = ExecutionRecord(
                    proposal_id=prop.id,
                    title=prop.title,
                    action_type=prop.action_type,
                    status="DRY_RUN",
                    started_at=started,
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    exit_code=0,
                    stdout=f"Would execute: {prop.command_preview}",
                    rollback_command=prop.rollback_preview,
                )
                records.append(rec)
                succeeded += 1
                self._append_audit(audit_log_path, rec)
                continue

            rec = self._run_single_action(prop, started)
            records.append(rec)
            self._append_audit(audit_log_path, rec)
            if rec.status == "SUCCESS":
                succeeded += 1
                SafetyCheckpoint.append_rollback(rollback_path, prop.title, rec.rollback_command)
            else:
                failed += 1

        # Post-run quick verification probe (skipped in dry-run)
        after_ram = before_ram
        after_disk = before_disk
        after_startups = before_startups
        if not manifest.dry_run and succeeded > 0:
            if progress_cb:
                progress_cb("Verifying post-optimization memory and disk metrics...")
            try:
                mem_after, disk_after = self.collector.collect_quick_metrics()
                if mem_after.total_gb > 0:
                    after_ram = mem_after.available_gb
                    after_startups = len(mem_after.startup_items)
                if disk_after.volumes:
                    after_disk = disk_after.volumes[0].free_gb
            except Exception:
                pass

        delta = DeltaReport(
            session_id=analysis.session_id,
            dry_run=manifest.dry_run,
            checkpoint=cp_result,
            executions=records,
            before_available_ram_gb=before_ram,
            after_available_ram_gb=after_ram,
            before_free_disk_gb=before_disk,
            after_free_disk_gb=after_disk,
            before_startup_count=before_startups,
            after_startup_count=after_startups,
            succeeded_count=succeeded,
            failed_count=failed,
            skipped_count=skipped,
        )
        (session_dir / "delta_report.json").write_text(
            delta.model_dump_json(indent=2), encoding="utf-8"
        )
        return delta

    def _run_single_action(self, prop: ActionProposal, started_at: str) -> ExecutionRecord:
        if self.use_native:
            ok, msg, rb = execute_native_action(prop.action_type.value, prop.parameters)
            return ExecutionRecord(
                proposal_id=prop.id,
                title=prop.title,
                action_type=prop.action_type,
                status="SUCCESS" if ok else "FAILED",
                started_at=started_at,
                finished_at=datetime.now(timezone.utc).isoformat(),
                exit_code=0 if ok else 1,
                stdout=msg,
                stderr="" if ok else msg,
                rollback_command=rb or prop.rollback_preview,
            )

        if (
            self.use_python_disk_cleaner
            and prop.action_type == ActionType.CLEAN_DISK_TARGET
            and str(prop.parameters.get("target_id", "")) in PYTHON_CLEANUP_TARGETS
        ):
            target_id = str(prop.parameters["target_id"])
            ok, msg = clean_disk_target_python(target_id)
            return ExecutionRecord(
                proposal_id=prop.id,
                title=prop.title,
                action_type=prop.action_type,
                status="SUCCESS" if ok else "FAILED",
                started_at=started_at,
                finished_at=datetime.now(timezone.utc).isoformat(),
                exit_code=0 if ok else 1,
                stdout=msg,
                stderr="" if ok else msg,
                rollback_command="# Non-destructive cache cleanup; applications regenerate caches automatically.",
            )

        script, ps_params, timeout = self._map_action_script(prop)
        out = self.runner.run_script(script, params=ps_params, timeout_seconds=timeout)
        finished = datetime.now(timezone.utc).isoformat()

        ok = out.exit_code == 0
        message = out.stdout.strip()
        rollback_cmd = prop.rollback_preview
        try:
            parsed = out.parse_json()
            if isinstance(parsed, dict):
                ok = bool(parsed.get("ok", ok))
                message = str(parsed.get("message", message))
                if parsed.get("rollback"):
                    rollback_cmd = str(parsed["rollback"])
        except Exception:
            pass

        return ExecutionRecord(
            proposal_id=prop.id,
            title=prop.title,
            action_type=prop.action_type,
            status="SUCCESS" if ok else "FAILED",
            started_at=started_at,
            finished_at=finished,
            exit_code=out.exit_code,
            stdout=message,
            stderr=out.stderr.strip(),
            rollback_command=rollback_cmd,
        )

    @staticmethod
    def _map_action_script(prop: ActionProposal) -> tuple[str, dict[str, Any], int]:
        p = prop.parameters
        atype = prop.action_type
        if atype == ActionType.CLEAN_DISK_TARGET:
            return "actions/clean_disk_target.ps1", {"TargetId": p["target_id"]}, 300
        if atype == ActionType.OPTIMIZE_VOLUME:
            return (
                "actions/optimize_volume.ps1",
                {"DriveLetter": p["drive_letter"], "Operation": p.get("operation", "ReTrim")},
                600,
            )
        if atype == ActionType.RECYCLE_FILES:
            return (
                "actions/recycle_files.ps1",
                {"Paths": ",".join(str(x) for x in p.get("paths", []))},
                120,
            )
        if atype == ActionType.ENABLE_STORAGE_SENSE:
            return "actions/enable_storage_sense.ps1", {}, 60
        if atype == ActionType.ENABLE_COMPACT_OS:
            return "actions/enable_compact_os.ps1", {"Mode": p.get("mode", "always")}, 900
        if atype == ActionType.STOP_PROCESS:
            return "actions/stop_process.ps1", {"ProcessName": p["process_name"]}, 60
        if atype == ActionType.DISABLE_STARTUP:
            return (
                "actions/manage_startup.ps1",
                {"Name": p["name"], "RegistryPath": p["registry_path"]},
                60,
            )
        if atype == ActionType.SET_SERVICE_MANUAL:
            return "actions/manage_service.ps1", {"ServiceName": p["service_name"]}, 60
        if atype == ActionType.DISABLE_SCHEDULED_TASK:
            return (
                "actions/manage_task.ps1",
                {"TaskName": p["task_name"], "TaskPath": p["task_path"]},
                60,
            )
        if atype == ActionType.INSTALL_WU_DRIVER:
            return "actions/update_wu_drivers.ps1", {"UpdateId": p["update_id"]}, 600
        if atype in {ActionType.UNINSTALL_APP, ActionType.UPGRADE_APP}:
            return (
                "actions/manage_app.ps1",
                {
                    "Operation": p["operation"],
                    "Source": p["source"],
                    "Identifier": p["identifier"],
                },
                300,
            )
        raise ValueError(f"Unsupported executable action type: {atype}")

    @staticmethod
    def _append_audit(audit_log_path: Path, rec: ExecutionRecord) -> None:
        with audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec.model_dump(mode="json")) + "\n")
