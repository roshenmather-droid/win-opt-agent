"""Pure-Python disk cache measurement, relocated Known Folder detection, and safe cache cleanup.

Keeping filesystem traversal and browser/app/dev cache paths in Python rather than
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
        # Windows system & OS caches
        "user_temp",
        "windows_temp",
        "windows_upgrade_logs",
        "wer_reports",
        "crash_dumps",
        "thumbnail_cache",
        "directx_shader_cache",
        "defender_scan_logs",
        # Browser caches (cache-only; never cookies/passwords/history)
        "chrome_cache",
        "edge_cache",
        "firefox_cache",
        "brave_cache",
        # Desktop app & gaming caches
        "teams_cache",
        "discord_cache",
        "spotify_cache",
        "steam_http_cache",
        # Developer & package caches
        "pip_cache",
        "npm_cache",
        "nuget_cache",
        "yarn_pnpm_cache",
        "gradle_maven_cache",
        "cargo_cache",
        "vscode_cache",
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
    bucket_group: str = "system"  # system | browser | apps | developer
    filename_prefixes: tuple[str, ...] = ()
    allowed_extensions: tuple[str, ...] = ()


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


def _find_chromium_profile_caches(user_data_root: Path) -> tuple[Path, ...]:
    """Find Cache_Data, Code Cache, and GPUCache across Default and Profile * directories only."""
    if not user_data_root.is_dir():
        return ()
    found: list[Path] = []
    try:
        for entry in os.scandir(user_data_root):
            if not entry.is_dir():
                continue
            if entry.name == "Default" or entry.name.startswith("Profile "):
                base = Path(entry.path)
                for rel in (
                    Path("Cache") / "Cache_Data",
                    Path("Code Cache"),
                    Path("GPUCache"),
                ):
                    c = base / rel
                    if c.is_dir():
                        found.append(c)
    except OSError:
        pass
    return tuple(found)


def build_default_cache_specs(env: dict[str, str] | None = None) -> list[CacheTargetSpec]:
    """Build 25+ whitelisted temp/cache target definitions from Windows environment variables."""
    e = env if env is not None else dict(os.environ)
    temp_dir = e.get("TEMP") or e.get("TMP") or ""
    local_app = e.get("LOCALAPPDATA") or ""
    roaming_app = e.get("APPDATA") or ""
    user_profile = e.get("USERPROFILE") or ""
    win_dir = e.get("SystemRoot") or r"C:\Windows"
    prog_data = e.get("ProgramData") or r"C:\ProgramData"
    prog_files_x86 = e.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"

    specs: list[CacheTargetSpec] = []

    def _p(*parts: str) -> tuple[Path, ...]:
        if not parts[0]:
            return ()
        return (Path(*parts),)

    # ------------------------------------------------------------------
    # 1. WINDOWS SYSTEM & OS CACHES
    # ------------------------------------------------------------------
    specs.append(
        CacheTargetSpec(
            target_id="user_temp",
            label="User Temp Files (>24h)",
            paths=_p(temp_dir),
            older_than_hours=24,
            requires_admin=False,
            bucket_group="system",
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
            bucket_group="system",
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
            bucket_group="system",
            description="Cached installer payloads already downloaded by Windows Update.",
        )
    )
    specs.append(
        CacheTargetSpec(
            target_id="delivery_optimization",
            label="Windows Delivery Optimization Cache",
            paths=(
                Path(win_dir)
                / "ServiceProfiles"
                / "NetworkService"
                / "AppData"
                / "Local"
                / "Microsoft"
                / "Windows"
                / "DeliveryOptimization"
                / "Cache",
            ),
            older_than_hours=0,
            requires_admin=True,
            bucket_group="system",
            description="Peer-to-peer Windows Update & Store download cache.",
        )
    )
    specs.append(
        CacheTargetSpec(
            target_id="windows_upgrade_logs",
            label="Windows CBS / DISM & Upgrade Logs (>7 days)",
            paths=(
                Path(win_dir) / "Logs" / "CBS",
                Path(win_dir) / "Logs" / "DISM",
                Path(win_dir) / "Panther",
            ),
            older_than_hours=168,
            requires_admin=True,
            bucket_group="system",
            allowed_extensions=(".log", ".cab", ".etl"),
            description="Archived Windows servicing and upgrade diagnostic logs older than 7 days.",
        )
    )

    wer_paths = [Path(prog_data) / "Microsoft" / "Windows" / "WER" / "ReportArchive"]
    if local_app:
        wer_paths.append(Path(local_app) / "Microsoft" / "Windows" / "WER" / "ReportArchive")
    specs.append(
        CacheTargetSpec(
            target_id="wer_reports",
            label="Windows Error Reporting Logs",
            paths=tuple(wer_paths),
            older_than_hours=0,
            requires_admin=True,
            bucket_group="system",
            description="Archived application crash diagnostic reports.",
        )
    )

    dump_paths = [Path(win_dir) / "Minidump"]
    if local_app:
        dump_paths.append(Path(local_app) / "CrashDumps")
    specs.append(
        CacheTargetSpec(
            target_id="crash_dumps",
            label="System & App Crash Dumps",
            paths=tuple(dump_paths),
            older_than_hours=0,
            requires_admin=True,
            bucket_group="system",
            description="Old kernel BSOD minidumps and application crash .dmp files.",
        )
    )

    specs.append(
        CacheTargetSpec(
            target_id="defender_scan_logs",
            label="Windows Defender Old Scan History Logs (>7 days)",
            paths=(Path(prog_data) / "Microsoft" / "Windows Defender" / "Scans" / "History" / "Results",),
            older_than_hours=168,
            requires_admin=True,
            bucket_group="system",
            description="Old scan result history logs only (never touches quarantine or Defender protection).",
        )
    )

    if local_app:
        specs.append(
            CacheTargetSpec(
                target_id="thumbnail_cache",
                label="Windows Thumbnail & Icon Cache",
                paths=(Path(local_app) / "Microsoft" / "Windows" / "Explorer",),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="system",
                filename_prefixes=("thumbcache_", "iconcache_"),
                allowed_extensions=(".db",),
                description="Cached Explorer image thumbnails and icons; Windows rebuilds them automatically.",
            )
        )
        specs.append(
            CacheTargetSpec(
                target_id="directx_shader_cache",
                label="DirectX, NVIDIA & AMD GPU Shader Cache",
                paths=(
                    Path(local_app) / "D3DSCache",
                    Path(local_app) / "NVIDIA" / "DXCache",
                    Path(local_app) / "NVIDIA" / "GLCache",
                    Path(local_app) / "AMD" / "DxCache",
                ),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="system",
                description="Compiled GPU shader caches that grow over time across games and driver updates.",
            )
        )

        # ------------------------------------------------------------------
        # 2. BROWSER CACHES (CACHE-ONLY — ALL PROFILES)
        # ------------------------------------------------------------------
        chrome_paths = _find_chromium_profile_caches(Path(local_app) / "Google" / "Chrome" / "User Data") or (
            Path(local_app) / "Google" / "Chrome" / "User Data" / "Default" / "Cache" / "Cache_Data",
            Path(local_app) / "Google" / "Chrome" / "User Data" / "Default" / "Code Cache",
        )
        specs.append(
            CacheTargetSpec(
                target_id="chrome_cache",
                label="Google Chrome Cache (All Profiles, Cache Only)",
                paths=chrome_paths,
                older_than_hours=0,
                requires_admin=False,
                bucket_group="browser",
                description="Temporary web/code/GPU cache only. Never touches bookmarks, cookies, history, or passwords.",
            )
        )

        edge_paths = _find_chromium_profile_caches(Path(local_app) / "Microsoft" / "Edge" / "User Data") or (
            Path(local_app) / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache" / "Cache_Data",
            Path(local_app) / "Microsoft" / "Edge" / "User Data" / "Default" / "Code Cache",
        )
        specs.append(
            CacheTargetSpec(
                target_id="edge_cache",
                label="Microsoft Edge Cache (All Profiles, Cache Only)",
                paths=edge_paths,
                older_than_hours=0,
                requires_admin=False,
                bucket_group="browser",
                description="Temporary web/code/GPU cache only. Never touches bookmarks, cookies, history, or passwords.",
            )
        )

        brave_paths = _find_chromium_profile_caches(
            Path(local_app) / "BraveSoftware" / "Brave-Browser" / "User Data"
        )
        if brave_paths:
            specs.append(
                CacheTargetSpec(
                    target_id="brave_cache",
                    label="Brave Browser Cache (All Profiles, Cache Only)",
                    paths=brave_paths,
                    older_than_hours=0,
                    requires_admin=False,
                    bucket_group="browser",
                    description="Temporary web/code/GPU cache only. Never touches bookmarks, cookies, or wallets.",
                )
            )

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
                    bucket_group="browser",
                    description="Temporary Firefox cache2 directory only. Never touches profiles, bookmarks, or cookies.",
                )
            )

        # ------------------------------------------------------------------
        # 3. DESKTOP APP & GAMING CACHES
        # ------------------------------------------------------------------
        teams_paths: list[Path] = [
            Path(local_app) / "Packages" / "MSTeams_8wekyb3d8bbwe" / "LocalCache" / "Microsoft" / "MSTeams" / "EBWebView" / "Default" / "Cache" / "Cache_Data",
        ]
        if roaming_app:
            teams_paths.extend(
                [
                    Path(roaming_app) / "Microsoft" / "Teams" / "Cache",
                    Path(roaming_app) / "Microsoft" / "Teams" / "Code Cache",
                    Path(roaming_app) / "Microsoft" / "Teams" / "GPUCache",
                ]
            )
        specs.append(
            CacheTargetSpec(
                target_id="teams_cache",
                label="Microsoft Teams Cache",
                paths=tuple(teams_paths),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="apps",
                description="Cached Teams media, web views, and GPU cache (Teams remains signed in).",
            )
        )

        if roaming_app:
            specs.append(
                CacheTargetSpec(
                    target_id="discord_cache",
                    label="Discord Cache",
                    paths=(
                        Path(roaming_app) / "discord" / "Cache" / "Cache_Data",
                        Path(roaming_app) / "discord" / "Code Cache",
                        Path(roaming_app) / "discord" / "GPUCache",
                    ),
                    older_than_hours=0,
                    requires_admin=False,
                    bucket_group="apps",
                    description="Cached Discord images and web bundles (never touches login or settings).",
                )
            )

        specs.append(
            CacheTargetSpec(
                target_id="spotify_cache",
                label="Spotify Offline Audio Stream Cache",
                paths=(
                    Path(local_app) / "Spotify" / "Data",
                    Path(local_app) / "Spotify" / "Storage",
                ),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="apps",
                description="Temporary streamed song cache (often grows to 2–10 GB; Spotify re-streams smoothly).",
            )
        )

        specs.append(
            CacheTargetSpec(
                target_id="steam_http_cache",
                label="Steam Web & Download Cache",
                paths=(
                    Path(prog_files_x86) / "Steam" / "appcache" / "httpcache",
                    Path(local_app) / "Steam" / "htmlcache" / "Cache" / "Cache_Data",
                ),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="apps",
                description="Steam store browser cache only (never touches installed games or save files).",
            )
        )

        # ------------------------------------------------------------------
        # 4. DEVELOPER & PACKAGE CACHES
        # ------------------------------------------------------------------
        specs.append(
            CacheTargetSpec(
                target_id="pip_cache",
                label="Python pip Cache",
                paths=(Path(local_app) / "pip" / "Cache",),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="developer",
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
                bucket_group="developer",
                description="Downloaded npm package cache.",
            )
        )
        specs.append(
            CacheTargetSpec(
                target_id="yarn_pnpm_cache",
                label="Yarn & pnpm Package Cache",
                paths=(
                    Path(local_app) / "Yarn" / "Cache",
                    Path(local_app) / "pnpm" / "store",
                ),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="developer",
                description="Cached JavaScript/TypeScript Yarn and pnpm package archives.",
            )
        )

    if roaming_app:
        specs.append(
            CacheTargetSpec(
                target_id="vscode_cache",
                label="VS Code Cache & Old Extension Archives",
                paths=(
                    Path(roaming_app) / "Code" / "Cache" / "Cache_Data",
                    Path(roaming_app) / "Code" / "CachedData",
                    Path(roaming_app) / "Code" / "CachedExtensionVSIXs",
                    Path(roaming_app) / "Code" / "GPUCache",
                ),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="developer",
                description="VS Code temporary caches and old extension installers (never touches settings or extensions).",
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
                bucket_group="developer",
                description="Cached .NET NuGet packages (restored on next build).",
            )
        )
        specs.append(
            CacheTargetSpec(
                target_id="gradle_maven_cache",
                label="Gradle & Maven Build Caches",
                paths=(
                    Path(user_profile) / ".gradle" / "caches",
                    Path(user_profile) / ".m2" / "repository",
                ),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="developer",
                description="Cached JVM/Android build artifacts (re-downloaded automatically on next build).",
            )
        )
        specs.append(
            CacheTargetSpec(
                target_id="cargo_cache",
                label="Rust Cargo Crate Cache",
                paths=(Path(user_profile) / ".cargo" / "registry" / "cache",),
                older_than_hours=0,
                requires_admin=False,
                bucket_group="developer",
                description="Downloaded Rust crate archives.",
            )
        )

    return specs


def _iter_files_safe(root: Path, *, max_entries: int | None = None):
    """Iterative os.scandir file walker immune to PermissionError and broken symlinks."""
    if not root.is_dir():
        return
    stack = [root]
    yielded = 0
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
                            yielded += 1
                            if max_entries is not None and yielded >= max_entries:
                                return
                    except OSError:
                        continue
        except OSError:
            continue


def _matches_spec_filters(entry_name: str, spec: CacheTargetSpec) -> bool:
    low = entry_name.lower()
    if spec.filename_prefixes and not any(low.startswith(p) for p in spec.filename_prefixes):
        return False
    if spec.allowed_extensions and not any(low.endswith(ext) for ext in spec.allowed_extensions):
        return False
    return True


def measure_directories(
    paths: tuple[Path, ...],
    older_than_hours: int = 0,
    *,
    spec: CacheTargetSpec | None = None,
) -> tuple[float, int]:
    """Return (size_mb, file_count) across one or more directories."""
    cutoff = time.time() - (older_than_hours * 3600) if older_than_hours > 0 else None
    total_bytes = 0
    file_count = 0
    for root in paths:
        for entry in _iter_files_safe(root):
            if spec is not None and not _matches_spec_filters(entry.name, spec):
                continue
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
        size_mb, count = measure_directories(
            spec.paths, older_than_hours=spec.older_than_hours, spec=spec
        )
        buckets.append(
            ReclaimableBucket(
                target_id=spec.target_id,
                label=spec.label,
                path=str(spec.paths[0]) if spec.paths else "",
                size_mb=size_mb,
                file_count=count,
                requires_admin=spec.requires_admin,
                description=spec.description,
                bucket_group=spec.bucket_group,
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
            if not _matches_spec_filters(entry.name, spec):
                continue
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
