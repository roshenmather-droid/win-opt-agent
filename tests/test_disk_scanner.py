"""Tests for pure-Python disk scanner, relocated Downloads detection, cleanup, and missing-script resilience."""

from __future__ import annotations

import os
import time
from pathlib import Path

from win_opt_agent.collectors.disk_scanner import (
    CacheTargetSpec,
    clean_disk_target_python,
    resolve_downloads_dir,
    scan_large_downloads,
    scan_reclaimable_buckets,
)
from win_opt_agent.collectors.runner import SubprocessPowerShellRunner
from win_opt_agent.collectors.telemetry import WindowsTelemetryCollector


def test_resolve_downloads_dir_supports_relocated_folder(tmp_path: Path):
    relocated = tmp_path / "E_Downloads"
    relocated.mkdir()
    found = resolve_downloads_dir(
        env={"USERPROFILE": str(tmp_path / "Users" / "Alice")},
        reg_lookup=lambda: str(relocated),
    )
    assert found == relocated


def test_scan_and_clean_respects_file_age_cutoff(tmp_path: Path):
    temp_dir = tmp_path / "temp"
    temp_dir.mkdir()
    old_file = temp_dir / "old_cache.tmp"
    fresh_file = temp_dir / "fresh_active.tmp"
    old_file.write_bytes(b"x" * (2 * 1024 * 1024))  # 2 MB
    fresh_file.write_bytes(b"y" * (1 * 1024 * 1024))  # 1 MB

    # Age old_file to 48 hours ago; keep fresh_file at now
    old_ts = time.time() - (48 * 3600)
    os.utime(old_file, (old_ts, old_ts))

    specs = [
        CacheTargetSpec(
            target_id="user_temp",
            label="User Temp (>24h)",
            paths=(temp_dir,),
            older_than_hours=24,
            requires_admin=False,
            description="Temp files",
        )
    ]

    buckets = scan_reclaimable_buckets(specs=specs)
    assert len(buckets) == 1
    assert buckets[0].file_count == 1
    assert buckets[0].size_mb == 2.0

    ok, msg = clean_disk_target_python("user_temp", specs=specs)
    assert ok is True
    assert "Cleaned 1 file(s)" in msg
    assert not old_file.exists()
    assert fresh_file.exists()  # Fresh in-use file preserved!


def test_clean_disk_target_python_rejects_unwhitelisted_target():
    ok, msg = clean_disk_target_python("arbitrary_system32")
    assert ok is False
    assert "not a supported" in msg


def test_scan_large_downloads_finds_and_sorts_files(tmp_path: Path):
    dl = tmp_path / "Downloads"
    dl.mkdir()
    small = dl / "readme.txt"
    big = dl / "installer.iso"
    small.write_bytes(b"a" * 1024)
    big.write_bytes(b"b" * (2 * 1024 * 1024))

    found = scan_large_downloads(downloads_dir=dl, min_size_mb=1.0, limit=10)
    assert len(found) == 1
    assert found[0].path == str(big)
    assert found[0].size_mb == 2.0


def test_missing_powershell_script_returns_clean_warning_instead_of_crashing(tmp_path: Path):
    runner = SubprocessPowerShellRunner(scripts_root=tmp_path)
    out = runner.run_script("probes/get_disk.ps1")
    assert out.exit_code == 2
    assert "antivirus" in out.stderr.lower()

    # Collector must capture warning and NOT crash
    collector = WindowsTelemetryCollector(runner=runner, enable_local_disk_scan=False)
    warnings: list[str] = []
    disk = collector.collect_disk(warnings)
    assert disk.volumes == []
    assert len(warnings) == 1
    assert "get_disk.ps1" in warnings[0]
