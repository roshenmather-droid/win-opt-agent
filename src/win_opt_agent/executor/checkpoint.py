"""Pre-execution safety checkpoint: Windows System Restore Point, config backup, and rollback.ps1."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable

from win_opt_agent.collectors.native_win import create_native_checkpoint
from win_opt_agent.collectors.runner import PowerShellRunner, SubprocessPowerShellRunner
from win_opt_agent.models import CheckpointResult


class SafetyCheckpoint:
    """Creates a Windows System Restore Point and exports state backups before the first change."""

    def __init__(
        self,
        runner: PowerShellRunner,
        *,
        use_native: bool | None = None,
    ) -> None:
        self.runner = runner
        self.use_native = (
            use_native
            if use_native is not None
            else (isinstance(runner, SubprocessPowerShellRunner) and sys.platform == "win32")
        )

    def create(
        self,
        session_id: str,
        session_dir: Path,
        *,
        include_drivers: bool = False,
        dry_run: bool = False,
        progress_cb: Callable[[str], None] | None = None,
    ) -> CheckpointResult:
        session_dir.mkdir(parents=True, exist_ok=True)
        rollback_path = session_dir / "rollback.ps1"
        self._init_rollback_script(rollback_path, session_id)

        if dry_run:
            msg = "Dry-run mode: skipped creating System Restore Point and backups."
            if progress_cb:
                progress_cb(msg)
            return CheckpointResult(
                restore_point_created=False,
                restore_point_message=msg,
                rollback_script_path=str(rollback_path),
            )

        backup_dir = session_dir / "backups"

        if self.use_native:
            if progress_cb:
                progress_cb("Creating Windows System Restore Point and exporting settings backup...")
            rp_ok, rp_msg, startup_path, services_path, driver_path = create_native_checkpoint(
                session_id,
                backup_dir,
                include_drivers=include_drivers,
            )
            return CheckpointResult(
                restore_point_created=rp_ok,
                restore_point_message=rp_msg,
                startup_backup_path=startup_path,
                services_backup_path=services_path,
                driver_backup_path=driver_path,
                rollback_script_path=str(rollback_path),
            )

        if progress_cb:
            progress_cb("Creating Windows System Restore Point...")

        rp_out = self.runner.run_script(
            "actions/create_restore_point.ps1",
            params={"Description": f"win-opt-agent {session_id}"},
            timeout_seconds=120,
        )
        rp_ok = False
        rp_msg = ""
        try:
            parsed = rp_out.parse_json()
            rp_ok = bool(parsed.get("ok", False))
            rp_msg = str(parsed.get("message", ""))
        except Exception:
            rp_msg = (rp_out.stderr or rp_out.stdout or "Unknown restore point response").strip()

        if progress_cb:
            progress_cb(
                "Backing up startup registry keys, service states"
                + (", and third-party drivers..." if include_drivers else "...")
            )

        bk_out = self.runner.run_script(
            "actions/backup_state.ps1",
            params={"BackupDir": str(backup_dir), "IncludeDrivers": include_drivers},
            timeout_seconds=300 if include_drivers else 90,
        )
        startup_path = ""
        services_path = ""
        driver_path = ""
        try:
            bk_parsed = bk_out.parse_json()
            startup_path = str(bk_parsed.get("startup_backup_path", ""))
            services_path = str(bk_parsed.get("services_backup_path", ""))
            driver_path = str(bk_parsed.get("driver_backup_path", ""))
        except Exception:
            pass

        return CheckpointResult(
            restore_point_created=rp_ok,
            restore_point_message=rp_msg,
            startup_backup_path=startup_path,
            services_backup_path=services_path,
            driver_backup_path=driver_path,
            rollback_script_path=str(rollback_path),
        )

    @staticmethod
    def _init_rollback_script(rollback_path: Path, session_id: str) -> None:
        header = (
            f"# Auto-generated rollback script for win-opt-agent session {session_id}\n"
            "# Run in an Administrator PowerShell window to undo reversible changes from this session.\n"
            "$ErrorActionPreference = 'Continue'\n"
            "Write-Host 'Rolling back win-opt-agent session changes...' -ForegroundColor Cyan\n\n"
        )
        rollback_path.write_text(header, encoding="utf-8")

    @staticmethod
    def append_rollback(rollback_path: Path, title: str, command: str) -> None:
        if not command or not command.strip():
            return
        with rollback_path.open("a", encoding="utf-8") as fh:
            fh.write(f"# Undo: {title}\n")
            fh.write(f"{command.strip()}\n\n")
