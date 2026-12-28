"""Read-only Windows telemetry collector (native Python/Win32 default, pluggable PowerShellRunner for tests)."""

from __future__ import annotations

import sys
from typing import Any

from win_opt_agent.collectors.disk_scanner import (
    scan_large_downloads,
    scan_reclaimable_buckets,
)
from win_opt_agent.collectors.native_win import (
    collect_apps_native,
    collect_disk_native,
    collect_drivers_native,
    collect_memory_native,
    collect_processes_services_native,
    collect_system_native,
)
from win_opt_agent.collectors.runner import PowerShellRunner, SubprocessPowerShellRunner
from win_opt_agent.models import (
    AppTelemetry,
    DiskTelemetry,
    DriverTelemetry,
    MemoryTelemetry,
    ProcessServiceTelemetry,
    SystemInfo,
    SystemSnapshot,
)


def _ensure_list(value: Any) -> list[Any]:
    """PowerShell ConvertTo-Json sometimes serializes a 1-item array as a single dict."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _normalize_dict_lists(data: dict[str, Any], list_keys: tuple[str, ...]) -> dict[str, Any]:
    out = dict(data)
    for k in list_keys:
        if k in out:
            out[k] = _ensure_list(out[k])
    return out


class WindowsTelemetryCollector:
    """Collects Windows diagnostics natively via Win32/winreg/psutil (or via injected runner in tests)."""

    def __init__(
        self,
        runner: PowerShellRunner | None = None,
        *,
        use_native: bool | None = None,
        enable_local_disk_scan: bool | None = None,
    ) -> None:
        self.runner = runner or SubprocessPowerShellRunner()
        # Default to native Win32/Python backend on Windows when no custom test runner was passed
        self.use_native = (
            use_native
            if use_native is not None
            else (runner is None and sys.platform == "win32")
        )
        self.enable_local_disk_scan = (
            enable_local_disk_scan
            if enable_local_disk_scan is not None
            else (self.use_native or isinstance(self.runner, SubprocessPowerShellRunner))
        )

    def _run_probe(self, script: str, warnings: list[str], timeout: int = 120) -> dict[str, Any]:
        try:
            result = self.runner.run_script(script, timeout_seconds=timeout)
        except OSError as exc:
            warnings.append(f"Probe '{script}' could not run: {exc}")
            return {}
        if result.exit_code != 0 and not result.stdout.strip():
            warnings.append(f"Probe '{script}' failed (exit {result.exit_code}): {result.stderr.strip()}")
            return {}
        try:
            parsed = result.parse_json()
            if isinstance(parsed, dict):
                return parsed
            warnings.append(f"Probe '{script}' returned non-object JSON payload.")
            return {}
        except Exception as exc:
            warnings.append(f"Probe '{script}' JSON parse error: {exc}")
            return {}

    def collect_system_info(self, warnings: list[str]) -> SystemInfo:
        if self.use_native:
            return collect_system_native()
        raw = self._run_probe("probes/get_system.ps1", warnings, timeout=45)
        return SystemInfo.model_validate(raw) if raw else SystemInfo()

    def collect_memory(self, warnings: list[str]) -> MemoryTelemetry:
        if self.use_native:
            return collect_memory_native()
        raw = self._run_probe("probes/get_memory.ps1", warnings, timeout=60)
        if not raw:
            return MemoryTelemetry()
        norm = _normalize_dict_lists(raw, ("ram_modules", "top_processes", "startup_items"))
        return MemoryTelemetry.model_validate(norm)

    def collect_disk(self, warnings: list[str]) -> DiskTelemetry:
        if self.use_native:
            return collect_disk_native(warnings)
        raw = self._run_probe("probes/get_disk.ps1", warnings, timeout=180)
        if raw:
            norm = _normalize_dict_lists(raw, ("volumes", "reclaimable_buckets", "large_files"))
            disk = DiskTelemetry.model_validate(norm)
        else:
            disk = DiskTelemetry()

        if self.enable_local_disk_scan:
            existing_ids = {b.target_id for b in disk.reclaimable_buckets}
            for bucket in scan_reclaimable_buckets():
                if bucket.target_id not in existing_ids:
                    disk.reclaimable_buckets.append(bucket)
            if not disk.large_files:
                disk.large_files = scan_large_downloads()

        return disk

    def collect_drivers(self, warnings: list[str]) -> DriverTelemetry:
        if self.use_native:
            return collect_drivers_native(warnings)
        raw = self._run_probe("probes/get_drivers.ps1", warnings, timeout=180)
        if not raw:
            return DriverTelemetry()
        norm = _normalize_dict_lists(
            raw, ("gpu_names", "errored_devices", "outdated_drivers", "pending_wu_drivers")
        )
        return DriverTelemetry.model_validate(norm)

    def collect_processes(self, warnings: list[str]) -> ProcessServiceTelemetry:
        if self.use_native:
            return collect_processes_services_native()
        raw = self._run_probe("probes/get_processes_services.ps1", warnings, timeout=90)
        if not raw:
            return ProcessServiceTelemetry()
        norm = _normalize_dict_lists(
            raw, ("top_cpu_processes", "high_handle_processes", "services", "scheduled_tasks")
        )
        return ProcessServiceTelemetry.model_validate(norm)

    def collect_apps(self, warnings: list[str]) -> AppTelemetry:
        if self.use_native:
            return collect_apps_native()
        raw = self._run_probe("probes/get_apps.ps1", warnings, timeout=150)
        if not raw:
            return AppTelemetry()
        norm = _normalize_dict_lists(
            raw, ("win32_apps", "appx_packages", "outdated_winget_apps")
        )
        return AppTelemetry.model_validate(norm)

    def collect_all(self, progress_cb: Any | None = None) -> SystemSnapshot:
        warnings: list[str] = []
        steps = [
            ("system", "Inspecting Windows OS & hardware", self.collect_system_info),
            ("memory", "Analyzing RAM, pagefile, and startup items", self.collect_memory),
            ("disk", "Scanning disk health, TRIM, and reclaimable caches", self.collect_disk),
            ("drivers", "Checking PnP drivers and official Windows Update drivers", self.collect_drivers),
            ("processes", "Auditing running processes, services, and scheduled tasks", self.collect_processes),
            ("apps", "Inventorying installed apps and winget upgrades", self.collect_apps),
        ]
        results: dict[str, Any] = {}
        for idx, (key, label, fn) in enumerate(steps, start=1):
            if progress_cb:
                progress_cb(idx, len(steps), label)
            results[key] = fn(warnings)

        return SystemSnapshot(
            system=results["system"],
            memory=results["memory"],
            disk=results["disk"],
            drivers=results["drivers"],
            processes=results["processes"],
            apps=results["apps"],
            probe_warnings=warnings,
        )

    def collect_disk_only(self, progress_cb: Any | None = None) -> SystemSnapshot:
        """Fast deep storage-only scan (skips slow driver/service/app probes)."""
        warnings: list[str] = []
        steps = [
            ("system", "Inspecting Windows OS & drive configuration", self.collect_system_info),
            ("disk", "Running deep disk space, cache, folder, stale installer & duplicate scan", self.collect_disk),
        ]
        results: dict[str, Any] = {}
        for idx, (key, label, fn) in enumerate(steps, start=1):
            if progress_cb:
                progress_cb(idx, len(steps), label)
            results[key] = fn(warnings)

        return SystemSnapshot(
            system=results["system"],
            disk=results["disk"],
            probe_warnings=warnings,
        )

    def collect_quick_metrics(self) -> tuple[MemoryTelemetry, DiskTelemetry]:
        """Lightweight post-execution re-probe for Before/After comparison."""
        warnings: list[str] = []
        return self.collect_memory(warnings), self.collect_disk(warnings)
