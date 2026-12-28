"""Deep Windows storage space analyzer & reversible Recycle Bin file mover.

Provides:
- Top space-consuming folders breakdown ("Where did my gigabytes go?")
- Stale installer / disk image / archive discovery in Downloads & Desktop
- 3-stage exact SHA-256 duplicate file detection (size -> partial hash -> full SHA-256)
- Reversible Win32 Recycle Bin file mover (SHFileOperationW with FOF_ALLOWUNDO)
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from win_opt_agent.collectors.disk_scanner import _iter_files_safe, resolve_downloads_dir
from win_opt_agent.models import (
    DuplicateFileGroup,
    FolderUsageEntry,
    StaleInstallerEntry,
)

STALE_INSTALLER_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".msi", ".msix", ".msixbundle", ".iso", ".img", ".zip", ".7z", ".rar", ".cab"}
)


def _drive_letter_for(path: Path) -> str:
    s = str(path)
    if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
        return s[0].upper()
    return "C"


def _measure_folder_bounded(
    root: Path,
    *,
    max_entries: int = 120_000,
    deadline: float | None = None,
) -> tuple[float, int]:
    total_bytes = 0
    file_count = 0
    for entry in _iter_files_safe(root, max_entries=max_entries):
        if deadline is not None and (file_count & 2047) == 0 and time.monotonic() > deadline:
            break
        try:
            total_bytes += entry.stat(follow_symlinks=False).st_size
            file_count += 1
        except OSError:
            continue
    return round(total_bytes / (1024 * 1024), 1), file_count


def scan_top_folders(
    *,
    env: dict[str, str] | None = None,
    custom_roots: list[tuple[Path, str, str]] | None = None,
    time_budget_seconds: float = 8.0,
    limit: int = 14,
) -> list[FolderUsageEntry]:
    """Measure key user & system folders to answer 'Where did my disk space go?'."""
    deadline = time.monotonic() + time_budget_seconds
    candidates: list[tuple[Path, str, str]] = []

    if custom_roots is not None:
        candidates = custom_roots
    else:
        e = env if env is not None else dict(os.environ)
        user_profile = e.get("USERPROFILE") or ""
        local_app = e.get("LOCALAPPDATA") or ""
        roaming_app = e.get("APPDATA") or ""
        win_dir = e.get("SystemRoot") or r"C:\Windows"
        prog_files = e.get("ProgramFiles") or r"C:\Program Files"
        prog_x86 = e.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"
        prog_data = e.get("ProgramData") or r"C:\ProgramData"

        downloads_dir = resolve_downloads_dir(env=e)
        if downloads_dir is not None:
            candidates.append((downloads_dir, f"Downloads ({downloads_dir})", "user"))

        if user_profile:
            up = Path(user_profile)
            for name in ("Desktop", "Documents", "Videos", "Pictures", "Music"):
                p = up / name
                if p.is_dir():
                    candidates.append((p, f"User {name}", "user"))
            if downloads_dir is None and (up / "Downloads").is_dir():
                candidates.append((up / "Downloads", "Downloads", "user"))

        if local_app and Path(local_app).is_dir():
            candidates.append((Path(local_app), "AppData\\Local (App Caches & Data)", "apps"))
        if roaming_app and Path(roaming_app).is_dir():
            candidates.append((Path(roaming_app), "AppData\\Roaming (App Profiles)", "apps"))

        for p, label, cat in (
            (Path(prog_files), "Program Files (64-bit Apps)", "apps"),
            (Path(prog_x86), "Program Files (x86) & Games", "apps"),
            (Path(prog_data), "ProgramData (Shared App Data)", "apps"),
            (Path(win_dir) / "WinSxS", "Windows Component Store (WinSxS)", "system"),
            (Path(win_dir) / "Installer", "Windows Installer Cache", "system"),
            (Path(r"C:\Windows.old"), "Previous Windows Installation (Windows.old)", "system"),
        ):
            if p.is_dir():
                candidates.append((p, label, cat))

    entries: list[FolderUsageEntry] = []
    seen_paths: set[str] = set()
    for folder, label, cat in candidates:
        if time.monotonic() > deadline:
            break
        key = str(folder).lower()
        if key in seen_paths or not folder.is_dir():
            continue
        seen_paths.add(key)
        size_mb, count = _measure_folder_bounded(folder, deadline=deadline)
        if size_mb >= 50.0:
            entries.append(
                FolderUsageEntry(
                    path=str(folder),
                    label=label,
                    size_mb=size_mb,
                    file_count=count,
                    drive_letter=_drive_letter_for(folder),
                    category=cat,
                )
            )

    entries.sort(key=lambda item: item.size_mb, reverse=True)
    return entries[:limit]


def measure_windows_old_gb(win_old_path: Path | None = None) -> float:
    """Return size in GB of C:\\Windows.old if present (leftover from Windows feature upgrades)."""
    target = win_old_path or Path(r"C:\Windows.old")
    if not target.is_dir():
        return 0.0
    size_mb, _ = _measure_folder_bounded(target, max_entries=150_000, deadline=time.monotonic() + 3.0)
    return round(size_mb / 1024.0, 2)


def scan_stale_installers(
    search_dirs: list[Path] | None = None,
    *,
    min_age_days: int = 30,
    min_size_mb: float = 25.0,
    limit: int = 25,
) -> list[StaleInstallerEntry]:
    """Find forgotten installers, ISOs, and large archives older than min_age_days."""
    if search_dirs is None:
        dirs: list[Path] = []
        dl = resolve_downloads_dir()
        if dl is not None:
            dirs.append(dl)
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            desk = Path(user_profile) / "Desktop"
            if desk.is_dir():
                dirs.append(desk)
        search_dirs = dirs

    now_ts = time.time()
    min_bytes = int(min_size_mb * 1024 * 1024)
    cutoff_ts = now_ts - (min_age_days * 86400)
    found: list[StaleInstallerEntry] = []

    for root in search_dirs:
        if not root.is_dir():
            continue
        for entry in _iter_files_safe(root, max_entries=50_000):
            ext = Path(entry.name).suffix.lower()
            if ext not in STALE_INSTALLER_EXTENSIONS:
                continue
            try:
                st = entry.stat(follow_symlinks=False)
                if st.st_size < min_bytes or st.st_mtime > cutoff_ts:
                    continue
                age_days = max(0, int((now_ts - st.st_mtime) // 86400))
                mod_str = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d")
                found.append(
                    StaleInstallerEntry(
                        path=entry.path,
                        name=entry.name,
                        size_mb=round(st.st_size / (1024 * 1024), 1),
                        age_days=age_days,
                        last_modified=mod_str,
                        extension=ext,
                    )
                )
            except OSError:
                continue

    found.sort(key=lambda item: item.size_mb, reverse=True)
    return found[:limit]


def _partial_hash(path: Path, size: int, chunk: int = 65536) -> str | None:
    """Fast Stage-2 hash of first 64 KB + last 64 KB."""
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            h.update(fh.read(chunk))
            if size > chunk:
                fh.seek(max(chunk, size - chunk))
                h.update(fh.read(chunk))
        return h.hexdigest()
    except OSError:
        return None


def _full_sha256(path: Path, chunk: int = 1024 * 1024) -> str | None:
    """Stage-3 exact streaming SHA-256 verification."""
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while True:
                buf = fh.read(chunk)
                if not buf:
                    break
                h.update(buf)
        return h.hexdigest()
    except OSError:
        return None


def scan_exact_duplicates(
    search_dirs: list[Path] | None = None,
    *,
    min_size_mb: float = 10.0,
    max_groups: int = 15,
    time_budget_seconds: float = 6.0,
) -> list[DuplicateFileGroup]:
    """3-stage exact SHA-256 duplicate finder across user folders (zero false positives)."""
    if search_dirs is None:
        dirs: list[Path] = []
        dl = resolve_downloads_dir()
        if dl is not None:
            dirs.append(dl)
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            up = Path(user_profile)
            for name in ("Desktop", "Documents", "Pictures", "Videos"):
                p = up / name
                if p.is_dir():
                    dirs.append(p)
        search_dirs = dirs

    deadline = time.monotonic() + time_budget_seconds
    min_bytes = int(min_size_mb * 1024 * 1024)

    # Stage 1: Group by exact byte size
    by_size: dict[int, list[tuple[Path, float]]] = defaultdict(list)
    seen_real: set[str] = set()
    for root in search_dirs:
        if not root.is_dir():
            continue
        for entry in _iter_files_safe(root, max_entries=60_000):
            if time.monotonic() > deadline:
                break
            try:
                st = entry.stat(follow_symlinks=False)
                if st.st_size < min_bytes:
                    continue
                p_norm = os.path.normcase(os.path.abspath(entry.path))
                if p_norm in seen_real:
                    continue
                seen_real.add(p_norm)
                by_size[st.st_size].append((Path(entry.path), st.st_mtime))
            except OSError:
                continue

    # Stage 2: Partial hash only for size collisions
    by_partial: dict[tuple[int, str], list[tuple[Path, float]]] = defaultdict(list)
    for size, items in sorted(by_size.items(), key=lambda kv: kv[0] * len(kv[1]), reverse=True):
        if len(items) < 2:
            continue
        if time.monotonic() > deadline:
            break
        for p, mtime in items:
            ph = _partial_hash(p, size)
            if ph is not None:
                by_partial[(size, ph)].append((p, mtime))

    # Stage 3: Full SHA-256 exact match
    groups: list[DuplicateFileGroup] = []
    for (size, _), items in by_partial.items():
        if len(items) < 2:
            continue
        if time.monotonic() > deadline:
            break
        by_full: dict[str, list[tuple[Path, float]]] = defaultdict(list)
        for p, mtime in items:
            fh = _full_sha256(p)
            if fh is not None:
                by_full[fh].append((p, mtime))
        for sha, matches in by_full.items():
            if len(matches) < 2:
                continue
            # Keep the oldest (or shortest-path) original copy untouched
            matches.sort(key=lambda item: (item[1], len(str(item[0]))))
            keep_path = str(matches[0][0])
            dupes = [str(m[0]) for m in matches[1:]]
            size_mb = round(size / (1024 * 1024), 1)
            groups.append(
                DuplicateFileGroup(
                    sha256=sha[:16],
                    size_mb=size_mb,
                    keep_path=keep_path,
                    duplicate_paths=dupes,
                    reclaimable_mb=round(size_mb * len(dupes), 1),
                )
            )

    groups.sort(key=lambda g: g.reclaimable_mb, reverse=True)
    return groups[:max_groups]


def send_files_to_recycle_bin(
    paths: list[str],
    *,
    fallback_trash_dir: Path | None = None,
) -> tuple[bool, str]:
    """Reversibly move approved files to the Windows Recycle Bin (NEVER permanent unlink).

    Uses Win32 shell32.SHFileOperationW with FOF_ALLOWUNDO on Windows.
    `fallback_trash_dir` is used only for cross-platform unit testing on non-Windows hosts.
    """
    existing = [p for p in paths if Path(p).is_file()]
    if not existing:
        return True, "Selected file(s) were already moved or no longer exist."

    total_mb = round(sum(Path(p).stat().st_size for p in existing) / (1024 * 1024), 1)

    if sys.platform == "win32":
        class SHFILEOPSTRUCTW(ctypes.Structure):
            _fields_ = [
                ("hwnd", ctypes.c_void_p),
                ("wFunc", ctypes.c_uint),
                ("pFrom", ctypes.c_wchar_p),
                ("pTo", ctypes.c_wchar_p),
                ("fFlags", ctypes.c_uint16),
                ("fAnyOperationsAborted", ctypes.c_int),
                ("hNameMappings", ctypes.c_void_p),
                ("lpszProgressTitle", ctypes.c_wchar_p),
            ]

        FO_DELETE = 3
        FOF_SILENT = 0x0004
        FOF_NOCONFIRMATION = 0x0010
        FOF_ALLOWUNDO = 0x0040
        FOF_NOERRORUI = 0x0400

        # SHFileOperationW expects a double-NUL-terminated string list
        p_from = "\0".join(str(Path(p).resolve()) for p in existing) + "\0\0"
        op = SHFILEOPSTRUCTW()
        op.hwnd = None
        op.wFunc = FO_DELETE
        op.pFrom = p_from
        op.pTo = None
        op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI

        rc = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))  # type: ignore[attr-defined]
        if rc == 0 and not op.fAnyOperationsAborted:
            return (
                True,
                f"Moved {len(existing)} file(s) ({total_mb} MB) safely to the Windows Recycle Bin.",
            )
        return False, f"SHFileOperationW failed with code {rc} (aborted={bool(op.fAnyOperationsAborted)})."

    # Non-Windows test fallback (moves files into a safe trash folder so tests verify reversibility)
    if fallback_trash_dir is not None:
        fallback_trash_dir.mkdir(parents=True, exist_ok=True)
        for p in existing:
            src = Path(p)
            dest = fallback_trash_dir / src.name
            src.rename(dest)
        return True, f"Moved {len(existing)} file(s) ({total_mb} MB) to test Recycle Bin."

    return False, "Windows Recycle Bin (SHFileOperationW) is only available on Windows."
