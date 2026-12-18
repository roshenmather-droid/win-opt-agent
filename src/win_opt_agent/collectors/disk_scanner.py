"""Pure-Python disk cache measurement, relocated Downloads detection, and safe cache cleanup.

Keeping filesystem traversal and browser/dev cache paths in Python rather than
unsigned PowerShell scripts avoids antivirus infostealer heuristics and runs
significantly faster via os.scandir.
"""

from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from win_opt_agent.models import LargeFileEntry, ReclaimableBucket

# Targets handled directly in Python (pure directory/file cleanup, zero PowerShell needed).
PYTHON_CLEANUP_TARGETS: frozenset[str] = frozenset(
    {
        "user_temp",
        "windows_temp",
        "wer_reports",
        "crash_dumps",
        "chrome_cache",
        "edge_cache",
        "firefox_cache",
        "pip_cache",
        "npm_cache",
        "nuget_cache",
    }
)


@dataclass(frozen=True)
class CacheTargetSpec:
    target_id: str
    label: str
    paths: tuple[Path, ...]
    older_than_hours: int
    requires_admin: bool
    description: str


def resolve_downloads_dir(
    env: dict[str, str] | None = None,
    reg_lookup: Callable[[], str | None] | None = None,
) -> Path | None:
    """Resolve the user's real Downloads directory (including relocated drives like E:\\Downloads)."""
    env_map = env if env is not None else dict(os.environ)

    # 1. Check Windows User Shell Folders registry GUID {374DE290-123F-4565-9164-39C4925E467B}
    raw_reg_path: str | None = None
    if reg_lookup is not None:
        raw_reg_path = reg_lookup()
    elif sys.platform == "win32":
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "{374DE290-123F-4565-9164-39C4925E467B}")
                raw_reg_path = str(val)
        except OSError:
            raw_reg_path = None

    if raw_reg_path:
        expanded = os.path.expandvars(raw_reg_path)
        candidate = Path(expanded)
        if candidate.is_dir():
            return candidate

    # 2. Fallback to USERPROFILE\Downloads or HOME/Downloads
    user_profile = env_map.get("USERPROFILE") or env_map.get("HOME")
    if user_profile:
        candidate = Path(user_profile) / "Downloads"
        if candidate.is_dir():
            return candidate
    return None


def build_default_cache_specs(env: dict[str, str] | None = None) -> list[CacheTargetSpec]:
    """Build whitelisted temp/cache target definitions from Windows environment variables."""
    e = env if env is not None else dict(os.environ)
    temp_dir = e.get("TEMP") or e.get("TMP") or ""
    local_app = e.get("LOCALAPPDATA") or ""
    user_profile = e.get("USERPROFILE") or ""
    win_dir = e.get("SystemRoot") or r"C:\Windows"
    prog_data = e.get("ProgramData") or r"C:\ProgramData"

    specs: list[CacheTargetSpec] = []

    def _p(*parts: str) -> tuple[Path, ...]:
        if not parts[0]:
            return ()
        return (Path(*parts),)

    specs.append(
        CacheTargetSpec(
            target_id="user_temp",
            label="User Temp Files (>24h)",
            paths=_p(temp_dir),
            older_than_hours=24,
            requires_admin=False,
            description="Temporary files created by applications older than 24 hours.",
        )
    )
    specs.append(
        CacheTargetSpec(
            target_id="windows_temp",
            label="Windows System Temp (>24h)",
            paths=(Path(win_dir) / "Temp",),
            older_than_hours=24,
            requires_admin=True,
            description="System-wide temporary files older than 24 hours.",
        )
    )
    specs.append(
        CacheTargetSpec(
            target_id="windows_update_cache",
            label="Windows Update Download Cache",
            paths=(Path(win_dir) / "SoftwareDistribution" / "Download",),
            older_than_hours=24,
            requires_admin=True,
            description="Cached installer payloads already downloaded by Windows Update.",
        )
    )
    specs.append(
        CacheTargetSpec(
            target_id="wer_reports",
            label="Windows Error Reporting Logs",
            paths=(Path(prog_data) / "Microsoft" / "Windows" / "WER" / "ReportArchive",),
            older_than_hours=0,
            requires_admin=True,
            description="Archived application crash diagnostic reports.",
        )
    )
    specs.append(
        CacheTargetSpec(
            target_id="crash_dumps",
            label="System Crash Dumps",
            paths=(Path(win_dir) / "Minidump",),
            older_than_hours=0,
            requires_admin=True,
            description="Old kernel BSOD minidump files.",
        )
    )

    if local_app:
        specs.append(
            CacheTargetSpec(
                target_id="chrome_cache",
                label="Google Chrome Cache (Cache Only)",
                paths=(
                    Path(local_app) / "Google" / "Chrome" / "User Data" / "Default" / "Cache" / "Cache_Data",
                    Path(local_app) / "Google" / "Chrome" / "User Data" / "Default" / "Code Cache",
                ),
                older_than_hours=0,
                requires_admin=False,
                description="Temporary web cache only. Never touches bookmarks, cookies, history, or passwords.",
            )
        )
        specs.append(
            CacheTargetSpec(
                target_id="edge_cache",
                label="Microsoft Edge Cache (Cache Only)",
                paths=(
                    Path(local_app) / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache" / "Cache_Data",
                    Path(local_app) / "Microsoft" / "Edge" / "User Data" / "Default" / "Code Cache",
                ),
                older_than_hours=0,
                requires_admin=False,
                description="Temporary web cache only. Never touches bookmarks, cookies, history, or passwords.",
            )
        )
        # Firefox cache lives under LocalAppData\Mozilla\Firefox\Profiles\<profile>\cache2
        ff_root = Path(local_app) / "Mozilla" / "Firefox" / "Profiles"
        ff_caches: list[Path] = []
        if ff_root.is_dir():
            try:
                for entry in os.scandir(ff_root):
                    if entry.is_dir():
                        c2 = Path(entry.path) / "cache2"
                        if c2.is_dir():
                            ff_caches.append(c2)
            except OSError:
                pass
        if ff_caches:
            specs.append(
                CacheTargetSpec(
                    target_id="firefox_cache",
                    label="Mozilla Firefox Cache (Cache Only)",
                    paths=tuple(ff_caches),
                    older_than_hours=0,
                    requires_admin=False,
                    description="Temporary Firefox cache2 directory only. Never touches profiles, bookmarks, or cookies.",
                )
            )
        specs.append(
            CacheTargetSpec(
                target_id="pip_cache",
                label="Python pip Cache",
                paths=(Path(local_app) / "pip" / "Cache",),
                older_than_hours=0,
                requires_admin=False,
                description="Downloaded Python wheel archive cache.",
            )
        )
        specs.append(
            CacheTargetSpec(
                target_id="npm_cache",
                label="Node.js npm Cache",
                paths=(Path(local_app) / "npm-cache",),
                older_than_hours=0,
                requires_admin=False,
                description="Downloaded npm package cache.",
            )
        )

    if user_profile:
        specs.append(
            CacheTargetSpec(
                target_id="nuget_cache",
                label="NuGet Package Cache",
                paths=(Path(user_profile) / ".nuget" / "packages",),
                older_than_hours=0,
                requires_admin=False,
                description="Cached .NET NuGet packages.",
            )
        )

    return specs


def _iter_files_safe(root: Path):
    """Iterative os.scandir file walker immune to PermissionError and broken symlinks."""
    if not root.is_dir():
        return
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            yield entry
                    except OSError:
                        continue
        except OSError:
            continue


def measure_directories(paths: tuple[Path, ...], older_than_hours: int = 0) -> tuple[float, int]:
    """Return (size_mb, file_count) across one or more directories."""
    cutoff = time.time() - (older_than_hours * 3600) if older_than_hours > 0 else None
    total_bytes = 0
    file_count = 0
    for root in paths:
        for entry in _iter_files_safe(root):
            try:
                st = entry.stat(follow_symlinks=False)
                if cutoff is not None and st.st_mtime >= cutoff:
                    continue
                total_bytes += st.st_size
                file_count += 1
            except OSError:
                continue
    return round(total_bytes / (1024 * 1024), 1), file_count


def scan_reclaimable_buckets(specs: list[CacheTargetSpec] | None = None) -> list[ReclaimableBucket]:
    """Measure all whitelisted temp/cache directories in pure Python."""
    active_specs = specs if specs is not None else build_default_cache_specs()
    buckets: list[ReclaimableBucket] = []
    for spec in active_specs:
        size_mb, count = measure_directories(spec.paths, older_than_hours=spec.older_than_hours)
        buckets.append(
            ReclaimableBucket(
                target_id=spec.target_id,
                label=spec.label,
                path=str(spec.paths[0]) if spec.paths else "",
                size_mb=size_mb,
                file_count=count,
                requires_admin=spec.requires_admin,
                description=spec.description,
            )
        )
    return buckets


def scan_large_downloads(
    downloads_dir: Path | None = None,
    *,
    min_size_mb: float = 100.0,
    limit: int = 20,
) -> list[LargeFileEntry]:
    """Find top largest files (>min_size_mb) in the user's real Downloads folder."""
    target_dir = downloads_dir if downloads_dir is not None else resolve_downloads_dir()
    if target_dir is None or not target_dir.is_dir():
        return []

    min_bytes = int(min_size_mb * 1024 * 1024)
    found: list[tuple[int, str, float]] = []
    for entry in _iter_files_safe(target_dir):
        try:
            st = entry.stat(follow_symlinks=False)
            if st.st_size >= min_bytes:
                found.append((st.st_size, entry.path, st.st_mtime))
        except OSError:
            continue

    found.sort(key=lambda item: item[0], reverse=True)
    results: list[LargeFileEntry] = []
    for size_b, path_str, mtime in found[:limit]:
        mod_str = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%d")
        results.append(
            LargeFileEntry(
                path=path_str,
                size_mb=round(size_b / (1024 * 1024), 1),
                last_modified=mod_str,
            )
        )
    return results


def clean_disk_target_python(
    target_id: str,
    *,
    specs: list[CacheTargetSpec] | None = None,
) -> tuple[bool, str]:
    """Safely clean a whitelisted pure-filesystem cache target in Python."""
    if target_id not in PYTHON_CLEANUP_TARGETS:
        return False, f"Target '{target_id}' is not a supported pure-Python cleanup target."

    active_specs = specs if specs is not None else build_default_cache_specs()
    spec_map = {s.target_id: s for s in active_specs}
    spec = spec_map.get(target_id)
    if spec is None or not spec.paths:
        return True, f"Target '{target_id}' directory was not present; nothing to clean."

    cutoff = time.time() - (spec.older_than_hours * 3600) if spec.older_than_hours > 0 else None
    removed = 0
    skipped = 0
    freed_bytes = 0

    for root in spec.paths:
        for entry in list(_iter_files_safe(root)):
            try:
                st = entry.stat(follow_symlinks=False)
                if cutoff is not None and st.st_mtime >= cutoff:
                    continue
                os.unlink(entry.path)
                removed += 1
                freed_bytes += st.st_size
            except OSError:
                skipped += 1

    freed_mb = round(freed_bytes / (1024 * 1024), 1)
    return (
        True,
        f"Cleaned {removed} file(s) ({freed_mb} MB) from {spec.label}; {skipped} in-use/locked file(s) skipped.",
    )
