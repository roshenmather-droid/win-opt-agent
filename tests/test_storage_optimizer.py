"""Comprehensive tests for the thorough Disk Space Saving & Optimization tool."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from win_opt_agent.agent.analyzer import DeterministicAnalyzer
from win_opt_agent.collectors.disk_scanner import (
    CacheTargetSpec,
    build_default_cache_specs,
    clean_disk_target_python,
    scan_reclaimable_buckets,
)
from win_opt_agent.collectors.native_win import _parse_vss_shadow_storage_gb
from win_opt_agent.collectors.storage_analyzer import (
    scan_exact_duplicates,
    scan_stale_installers,
    scan_top_folders,
    send_files_to_recycle_bin,
)
from win_opt_agent.collectors.telemetry import WindowsTelemetryCollector
from win_opt_agent.models import (
    ActionProposal,
    ActionType,
    Category,
    DiskTelemetry,
    DuplicateFileGroup,
    FolderUsageEntry,
    RiskLevel,
    StaleInstallerEntry,
    SystemSnapshot,
    VolumeInfo,
)
from win_opt_agent.safety import ALLOWED_DISK_TARGETS, SafetyPolicy
from win_opt_agent.ui.report_builder import render_report_html


def test_default_cache_specs_cover_all_groups_and_pass_safety(tmp_path: Path):
    env = {
        "TEMP": str(tmp_path / "Temp"),
        "LOCALAPPDATA": str(tmp_path / "LocalAppData"),
        "APPDATA": str(tmp_path / "Roaming"),
        "USERPROFILE": str(tmp_path / "User"),
        "SystemRoot": str(tmp_path / "Windows"),
        "ProgramData": str(tmp_path / "ProgramData"),
        "ProgramFiles(x86)": str(tmp_path / "ProgramFilesX86"),
    }
    specs = build_default_cache_specs(env=env)
    ids = {s.target_id for s in specs}
    # All discovered cache specs must be inside the hardcoded SafetyPolicy whitelist
    assert ids.issubset(ALLOWED_DISK_TARGETS)
    # Must span all 4 groups
    groups = {s.bucket_group for s in specs}
    assert groups == {"system", "browser", "apps", "developer"}
    assert {"thumbnail_cache", "directx_shader_cache", "teams_cache", "discord_cache", "spotify_cache", "vscode_cache"}.issubset(ids)


def test_thumbnail_cache_filter_only_touches_thumbcache_and_iconcache(tmp_path: Path):
    exp_dir = tmp_path / "Explorer"
    exp_dir.mkdir()
    thumb = exp_dir / "thumbcache_256.db"
    icon = exp_dir / "iconcache_32.db"
    other = exp_dir / "important_user_file.txt"
    thumb.write_bytes(b"a" * (1024 * 1024))
    icon.write_bytes(b"b" * (512 * 1024))
    other.write_bytes(b"keep me!" * 1000)

    specs = [
        CacheTargetSpec(
            target_id="thumbnail_cache",
            label="Thumbnail Cache",
            paths=(exp_dir,),
            older_than_hours=0,
            requires_admin=False,
            description="Thumbnails",
            filename_prefixes=("thumbcache_", "iconcache_"),
            allowed_extensions=(".db",),
        )
    ]
    buckets = scan_reclaimable_buckets(specs=specs)
    assert buckets[0].file_count == 2
    ok, _ = clean_disk_target_python("thumbnail_cache", specs=specs)
    assert ok is True
    assert not thumb.exists()
    assert not icon.exists()
    assert other.exists()  # Non-matching file untouched!


def test_scan_top_folders_sorts_by_size(tmp_path: Path):
    big_dir = tmp_path / "Videos"
    small_dir = tmp_path / "Docs"
    big_dir.mkdir()
    small_dir.mkdir()
    (big_dir / "movie.mp4").write_bytes(b"0" * (60 * 1024 * 1024))
    (small_dir / "notes.txt").write_bytes(b"1" * (1024 * 1024))

    top = scan_top_folders(
        custom_roots=[
            (big_dir, "User Videos", "user"),
            (small_dir, "User Docs", "user"),
        ]
    )
    assert len(top) == 1  # Docs < 50 MB threshold
    assert top[0].label == "User Videos"
    assert top[0].size_mb == 60.0


def test_scan_stale_installers_respects_age_size_and_extension(tmp_path: Path):
    dl = tmp_path / "Downloads"
    dl.mkdir()
    stale_iso = dl / "old_installer.iso"
    fresh_exe = dl / "new_setup.exe"
    old_doc = dl / "old_report.pdf"

    stale_iso.write_bytes(b"x" * (2 * 1024 * 1024))
    fresh_exe.write_bytes(b"y" * (2 * 1024 * 1024))
    old_doc.write_bytes(b"z" * (2 * 1024 * 1024))

    old_ts = time.time() - (45 * 86400)
    os.utime(stale_iso, (old_ts, old_ts))
    os.utime(old_doc, (old_ts, old_ts))

    found = scan_stale_installers([dl], min_age_days=30, min_size_mb=1.0)
    assert len(found) == 1
    assert found[0].name == "old_installer.iso"
    assert found[0].age_days >= 44


def test_scan_exact_duplicates_3stage_sha256_and_reversible_recycle(tmp_path: Path):
    dl = tmp_path / "Downloads"
    docs = tmp_path / "Documents"
    dl.mkdir()
    docs.mkdir()

    payload_a = os.urandom(128 * 1024) + (b"A" * (1024 * 1024))
    payload_same_size_diff = os.urandom(128 * 1024) + (b"B" * (1024 * 1024))

    orig = docs / "archive.zip"
    copy1 = dl / "archive (1).zip"
    diff_same_size = dl / "different.zip"

    orig.write_bytes(payload_a)
    copy1.write_bytes(payload_a)
    diff_same_size.write_bytes(payload_same_size_diff)

    # Make orig older so orig is guaranteed to be kept
    older_ts = time.time() - 3600
    os.utime(orig, (older_ts, older_ts))

    groups = scan_exact_duplicates([dl, docs], min_size_mb=1.0)
    assert len(groups) == 1
    grp = groups[0]
    assert grp.keep_path == str(orig)
    assert grp.duplicate_paths == [str(copy1)]
    assert grp.reclaimable_mb >= 1.0

    # Test reversible recycle move (original stays untouched!)
    trash = tmp_path / "RecycleBin"
    ok, msg = send_files_to_recycle_bin(grp.duplicate_paths, fallback_trash_dir=trash)
    assert ok is True
    assert orig.exists()
    assert not copy1.exists()
    assert (trash / "archive (1).zip").exists()


def test_parse_vss_shadow_storage_gb():
    sample = """
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{abc}\\
   Used Shadow Copy Storage space: 18.5 GB (4%)
   Allocated Shadow Copy Storage space: 20.0 GB (4%)
   Maximum Shadow Copy Storage space: 50.0 GB (10%)
"""
    assert _parse_vss_shadow_storage_gb(sample) == 18.5


@pytest.mark.parametrize(
    "bad_path",
    [
        "C:\\",
        "C:\\Windows\\System32\\kernel32.dll",
        "C:\\Program Files\\App\\app.exe",
        "C:\\Users\\Alice\\..\\Windows\\explorer.exe",
        "E:\\Downloads\\driver.sys",
        "E:\\Downloads\\settings.ini",
    ],
)
def test_safety_policy_blocks_unsafe_recycle_paths(bad_path: str):
    prop = ActionProposal(
        id="bad_recycle",
        category=Category.DISK,
        action_type=ActionType.RECYCLE_FILES,
        title="Bad recycle",
        description="Bad",
        rationale="Bad",
        risk_level=RiskLevel.MEDIUM,
        parameters={"paths": [bad_path]},
    )
    assert SafetyPolicy.validate_proposal(prop, for_execution=True).allowed is False


def test_analyzer_generates_thorough_disk_proposals_and_renders_disk_saver_tab():
    snap = SystemSnapshot(
        disk=DiskTelemetry(
            volumes=[
                VolumeInfo(
                    drive_letter="C",
                    size_gb=500.0,
                    free_gb=45.0,
                    free_percent=9.0,
                    media_type="NVMe",
                    last_optimized_days=1,  # Recently trimmed -> TRIM suppressed
                )
            ],
            trim_enabled=True,
            compact_os_enabled=False,
            storage_sense_enabled=False,
            windows_old_size_gb=18.4,
            shadow_storage_gb=22.0,
            top_folders=[
                FolderUsageEntry(path="E:\\Downloads", label="Downloads", size_mb=15360.0, file_count=412, drive_letter="E")
            ],
            stale_installers=[
                StaleInstallerEntry(
                    path="E:\\Downloads\\ubuntu.iso",
                    name="ubuntu.iso",
                    size_mb=4800.0,
                    age_days=90,
                    last_modified="2026-09-20",
                    extension=".iso",
                )
            ],
            duplicate_groups=[
                DuplicateFileGroup(
                    sha256="abcdef1234567890",
                    size_mb=350.0,
                    keep_path="C:\\Users\\Alice\\Videos\\clip.mp4",
                    duplicate_paths=["E:\\Downloads\\clip_copy.mp4"],
                    reclaimable_mb=350.0,
                )
            ],
        )
    )

    analysis = DeterministicAnalyzer().analyze(snap, session_id="disk_deep_test")
    prop_ids = {p.id for p in analysis.proposals}
    finding_ids = {f.id for f in analysis.findings}

    assert "disk_trim_C" not in prop_ids
    assert "disk_enable_storage_sense" in prop_ids
    assert "disk_enable_compact_os" in prop_ids
    assert "disk_recycle_installer_0" in prop_ids
    assert "disk_recycle_dup_0" in prop_ids
    assert "disk_windows_old" in finding_ids
    assert "disk_shadow_storage" in finding_ids

    html = render_report_html(analysis, interactive=True, default_tab="disk")
    assert "Disk Saver &amp; Optimizer" in html
    assert "Where Did My Space Go?" in html
    assert '"default_tab": "disk"' in html


def test_collect_disk_only_skips_slow_probes(mock_runner):
    collector = WindowsTelemetryCollector(runner=mock_runner)
    snap = collector.collect_disk_only()
    scripts_called = [s for s, _ in mock_runner.calls]
    assert scripts_called == ["probes/get_system.ps1", "probes/get_disk.ps1"]
    assert len(snap.disk.volumes) == 1
