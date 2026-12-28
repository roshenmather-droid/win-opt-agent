"""Native Windows telemetry & safe action engine using Win32 APIs, winreg, psutil, and direct OS binaries.

Avoids spawning `powershell.exe -ExecutionPolicy Bypass -File` for routine auditing
and execution, which dramatically reduces antivirus / Bitdefender Advanced Threat Defense
false-positive behavioral alerts while running much faster.
"""

from __future__ import annotations

import csv
import ctypes
import io
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from win_opt_agent.collectors.disk_scanner import (
    PYTHON_CLEANUP_TARGETS,
    clean_disk_target_python,
    scan_large_downloads,
    scan_reclaimable_buckets,
)
from win_opt_agent.collectors.storage_analyzer import (
    measure_windows_old_gb,
    scan_exact_duplicates,
    scan_stale_installers,
    scan_top_folders,
    send_files_to_recycle_bin,
)
from win_opt_agent.models import (
    AppTelemetry,
    DiskTelemetry,
    DriverEntry,
    DriverTelemetry,
    InstalledApp,
    MemoryTelemetry,
    OutdatedApp,
    PendingDriverUpdate,
    ProcessGroupMetric,
    ProcessServiceTelemetry,
    ReclaimableBucket,
    ScheduledTaskEntry,
    ServiceEntry,
    StartupItem,
    SystemInfo,
    VolumeInfo,
)


def _run_native_cmd(args: list[str], timeout: int = 90) -> tuple[int, str, str]:
    """Run an official Windows system binary directly (never via shell=True)."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=creationflags,
        )
        return completed.returncode, completed.stdout, completed.stderr
    except FileNotFoundError as exc:
        return 127, "", f"Command not found ({args[0]}): {exc}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(args[:3])}"
    except OSError as exc:
        return 1, "", str(exc)


def is_windows_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 1. SYSTEM INFO (100% Native Python + winreg + psutil)
# ---------------------------------------------------------------------------

def collect_system_native() -> SystemInfo:
    os_name = f"{platform.system()} {platform.release()}"
    os_version = platform.version()
    os_build = ""
    cpu_name = platform.processor() or "Unknown CPU"

    if sys.platform == "win32":
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            ) as k:
                prod, _ = winreg.QueryValueEx(k, "ProductName")
                build, _ = winreg.QueryValueEx(k, "CurrentBuildNumber")
                os_build = str(build)
                # Windows 11 still stores "Windows 10" in ProductName on many builds (>=22000 is Win11)
                prod_str = str(prod)
                if os_build.isdigit() and int(os_build) >= 22000 and "Windows 10" in prod_str:
                    prod_str = prod_str.replace("Windows 10", "Windows 11")
                os_name = prod_str
        except OSError:
            pass
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as k:
                val, _ = winreg.QueryValueEx(k, "ProcessorNameString")
                cpu_name = str(val).strip()
        except OSError:
            pass

    battery = None
    try:
        battery = psutil.sensors_battery()
    except Exception:
        battery = None

    return SystemInfo(
        hostname=socket.gethostname(),
        os_name=os_name,
        os_version=os_version,
        os_build=os_build,
        cpu_name=cpu_name,
        cpu_cores=psutil.cpu_count(logical=True) or 0,
        is_admin=is_windows_admin(),
        is_laptop=battery is not None,
    )


# ---------------------------------------------------------------------------
# 2. MEMORY & STARTUP ITEMS (100% Native psutil + winreg)
# ---------------------------------------------------------------------------

def _group_processes_native() -> tuple[int, list[ProcessGroupMetric]]:
    buckets: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "count": 0,
            "ws": 0,
            "priv": 0,
            "cpu": 0.0,
            "handles": 0,
            "path": "",
        }
    )
    total = 0
    attrs = ["name", "memory_info", "cpu_times", "exe"]
    if sys.platform == "win32":
        attrs.append("num_handles")
    for proc in psutil.process_iter(attrs):
        try:
            info = proc.info
            name = (info.get("name") or "").strip()
            if not name:
                continue
            if name.lower().endswith(".exe"):
                name = name[:-4]
            total += 1
            b = buckets[name]
            b["count"] += 1
            mem = info.get("memory_info")
            if mem is not None:
                b["ws"] += getattr(mem, "rss", 0)
                b["priv"] += getattr(mem, "private", getattr(mem, "vms", 0))
            ct = info.get("cpu_times")
            if ct is not None:
                b["cpu"] += getattr(ct, "user", 0.0) + getattr(ct, "system", 0.0)
            b["handles"] += int(info.get("num_handles") or 0)
            if not b["path"] and info.get("exe"):
                b["path"] = str(info["exe"])
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    metrics: list[ProcessGroupMetric] = []
    for name, b in buckets.items():
        metrics.append(
            ProcessGroupMetric(
                name=name,
                instance_count=b["count"],
                working_set_mb=round(b["ws"] / (1024 * 1024), 1),
                private_mb=round(b["priv"] / (1024 * 1024), 1),
                cpu_seconds=round(b["cpu"], 1),
                handles=b["handles"],
                path=b["path"],
            )
        )
    return total, metrics


def _read_startup_items_winreg() -> list[StartupItem]:
    if sys.platform != "win32":
        return []
    import winreg  # type: ignore[import-not-found]

    items: list[StartupItem] = []
    run_keys = (
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU", r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM", r"HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM", r"HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    )
    for hive, subkey, scope, ps_path in run_keys:
        try:
            with winreg.OpenKey(hive, subkey) as k:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, idx)
                        idx += 1
                        items.append(
                            StartupItem(
                                name=str(name),
                                command=str(val),
                                location=ps_path,
                                registry_path=ps_path,
                                scope=scope,
                            )
                        )
                    except OSError:
                        break
        except OSError:
            continue
    return items


def collect_memory_native() -> MemoryTelemetry:
    vm = psutil.virtual_memory()
    sm = psutil.swap_memory()
    _, grouped = _group_processes_native()
    top_ram = sorted(grouped, key=lambda p: p.working_set_mb, reverse=True)[:25]

    sysmain_running = None
    if sys.platform == "win32":
        try:
            svc = psutil.win_service_get("SysMain")  # type: ignore[attr-defined]
            sysmain_running = svc.status() == "running"
        except Exception:
            pass

    return MemoryTelemetry(
        total_gb=round(vm.total / (1024**3), 2),
        available_gb=round(vm.available / (1024**3), 2),
        used_percent=round(vm.percent, 1),
        pagefile_allocated_mb=round(sm.total / (1024**2), 1),
        pagefile_used_mb=round(sm.used / (1024**2), 1),
        sysmain_running=sysmain_running,
        top_processes=top_ram,
        startup_items=_read_startup_items_winreg(),
    )


# ---------------------------------------------------------------------------
# 3. DISK, RECYCLE BIN, TRIM, WinSxS & CACHES (100% Native Python + Direct OS Tools)
# ---------------------------------------------------------------------------

def _query_recycle_bin_win32() -> tuple[float, int] | None:
    """Query Recycle Bin byte size & item count via official Win32 SHQueryRecycleBinW."""
    if sys.platform != "win32":
        return None
    try:
        class SHQUERYRBINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", ctypes.c_uint32),
                ("i64Size", ctypes.c_int64),
                ("i64NumItems", ctypes.c_int64),
            ]

        info = SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(SHQUERYRBINFO)
        hr = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))  # type: ignore[attr-defined]
        if hr == 0:
            return round(info.i64Size / (1024 * 1024), 1), int(info.i64NumItems)
    except Exception:
        pass
    return None


def _detect_primary_media_type() -> str:
    """Lightweight read-only check for SSD/NVMe vs HDD without -ExecutionPolicy Bypass."""
    if sys.platform != "win32":
        return "Unknown"
    code, out, _ = _run_native_cmd(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-PhysicalDisk | Select-Object -First 1 | ForEach-Object { if ($_.BusType -eq 'NVMe') {'NVMe'} else {$_.MediaType} })",
        ],
        timeout=20,
    )
    if code == 0 and out.strip():
        val = out.strip().splitlines()[-1].strip()
        if val in {"NVMe", "SSD", "HDD"}:
            return val
    return "SSD"  # Safe modern Windows default


def _parse_defrag_event_log(text: str, *, now: datetime | None = None) -> dict[str, int]:
    """Parse wevtutil Event ID 258 text output into {drive_letter: days_since_last_optimized}."""
    ref_now = now or datetime.now(timezone.utc)
    result: dict[str, int] = {}
    blocks = re.split(r"(?m)^Event\[\d+\]:", text)
    for block in blocks:
        if not block.strip():
            continue
        date_m = re.search(r"Date:\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", block)
        # Matches "(C:)" or "Windows (C:)" or "volume C:" in Event ID 258 description
        drv_m = re.search(r"\(([A-Z]):\)|\b([A-Z]):\\", block)
        if not date_m or not drv_m:
            continue
        drive = (drv_m.group(1) or drv_m.group(2)).upper()
        try:
            dt = datetime.strptime(date_m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            days = max(0, (ref_now - dt).days)
            if drive not in result or days < result[drive]:
                result[drive] = days
        except ValueError:
            continue
    return result


def _query_last_optimized_days_win() -> dict[str, int]:
    """Read Windows Optimize Drives Event Log (Event ID 258) via official wevtutil.exe."""
    if sys.platform != "win32":
        return {}
    code, out, _ = _run_native_cmd(
        [
            "wevtutil.exe",
            "qe",
            "Microsoft-Windows-Defrag/Operational",
            "/q:*[System[(EventID=258)]]",
            "/c:20",
            "/rd:true",
            "/f:text",
        ],
        timeout=20,
    )
    if code == 0 and out.strip():
        return _parse_defrag_event_log(out)
    return {}


def collect_disk_native(warnings: list[str]) -> DiskTelemetry:
    volumes: list[VolumeInfo] = []
    media_type = _detect_primary_media_type()
    last_opt_map = _query_last_optimized_days_win()

    for part in psutil.disk_partitions(all=False):
        if sys.platform == "win32" and "fixed" not in part.opts.lower():
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        drive = part.device.rstrip("\\:").upper()
        if sys.platform == "win32" and len(drive) != 1:
            continue
        size_gb = round(usage.total / (1024**3), 2)
        free_gb = round(usage.free / (1024**3), 2)
        free_pct = round((usage.free / usage.total) * 100, 1) if usage.total > 0 else 0.0
        drive_key = drive or "C"
        volumes.append(
            VolumeInfo(
                drive_letter=drive_key,
                file_system=part.fstype or "NTFS",
                size_gb=size_gb,
                free_gb=free_gb,
                free_percent=free_pct,
                media_type=media_type,
                health_status="Healthy",
                last_optimized_days=last_opt_map.get(drive_key),
            )
        )

    # TRIM check via direct fsutil.exe
    trim_enabled: bool | None = None
    if sys.platform == "win32":
        code, out, _ = _run_native_cmd(["fsutil.exe", "behavior", "query", "DisableDeleteNotify"], timeout=15)
        if code == 0:
            m = re.search(r"NTFS DisableDeleteNotify\s*=\s*(\d)", out) or re.search(
                r"DisableDeleteNotify\s*=\s*(\d)", out
            )
            if m:
                trim_enabled = m.group(1) == "0"

    # Hibernation file size via direct os.stat
    hiber_gb = 0.0
    if sys.platform == "win32":
        try:
            hiber_gb = round(os.stat(r"C:\hiberfil.sys").st_size / (1024**3), 2)
        except OSError:
            hiber_gb = 0.0

    # Reclaimable caches (100% pure Python) + Win32 Recycle Bin
    buckets: list[ReclaimableBucket] = scan_reclaimable_buckets()
    rb = _query_recycle_bin_win32()
    if rb is not None:
        buckets.append(
            ReclaimableBucket(
                target_id="recycle_bin",
                label="Recycle Bin",
                path="Recycle Bin",
                size_mb=rb[0],
                file_count=rb[1],
                requires_admin=False,
                description="Deleted files waiting in the Windows Recycle Bin.",
            )
        )

    # WinSxS check via direct dism.exe (admin only)
    winsxs_mb: float | None = None
    winsxs_rec = False
    if sys.platform == "win32" and is_windows_admin():
        code, out, _ = _run_native_cmd(
            ["dism.exe", "/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
            timeout=120,
        )
        if code == 0:
            if re.search(r"Component Store Cleanup Recommended\s*:\s*Yes", out, re.IGNORECASE):
                winsxs_rec = True
            m = re.search(r"Backups and Disabled Features\s*:\s*([\d\.]+)\s*(GB|MB)", out, re.IGNORECASE)
            if m:
                val = float(m.group(1))
                winsxs_mb = round(val * 1024, 1) if m.group(2).upper() == "GB" else round(val, 1)

    large_files = scan_large_downloads()
    top_folders = scan_top_folders()
    stale_installers = scan_stale_installers()
    duplicate_groups = scan_exact_duplicates()
    windows_old_gb = measure_windows_old_gb() if sys.platform == "win32" else 0.0

    return DiskTelemetry(
        volumes=volumes,
        trim_enabled=trim_enabled,
        compact_os_enabled=_query_compact_os_status(),
        storage_sense_enabled=_query_storage_sense_enabled(),
        hiberfil_size_gb=hiber_gb,
        windows_old_size_gb=windows_old_gb,
        shadow_storage_gb=_query_shadow_storage_gb(),
        winsxs_reclaimable_mb=winsxs_mb,
        winsxs_cleanup_recommended=winsxs_rec,
        reclaimable_buckets=buckets,
        large_files=large_files,
        top_folders=top_folders,
        stale_installers=stale_installers,
        duplicate_groups=duplicate_groups,
    )


def _query_compact_os_status() -> bool | None:
    """Query whether Windows NTFS CompactOS compression is enabled via official compact.exe."""
    if sys.platform != "win32":
        return None
    code, out, _ = _run_native_cmd(["compact.exe", "/CompactOS:query"], timeout=20)
    if code != 0:
        return None
    low = out.lower()
    if "not in the compact state" in low:
        return False
    if "in the compact state" in low:
        return True
    return None


def _query_storage_sense_enabled() -> bool | None:
    """Read HKCU Windows Storage Sense enabled flag via winreg."""
    if sys.platform != "win32":
        return None
    try:
        import winreg  # type: ignore[import-not-found]

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy",
        ) as k:
            val, _ = winreg.QueryValueEx(k, "01")
            return bool(int(val))
    except OSError:
        return False


def _parse_vss_shadow_storage_gb(text: str) -> float | None:
    """Parse `vssadmin list shadowstorage` used space into GB."""
    matches = re.findall(r"Used Shadow Copy Storage space:\s*([\d\.]+)\s*(B|KB|MB|GB|TB)", text, re.IGNORECASE)
    if not matches:
        return None
    total_gb = 0.0
    unit_to_gb = {"B": 1 / (1024**3), "KB": 1 / (1024**2), "MB": 1 / 1024, "GB": 1.0, "TB": 1024.0}
    for num, unit in matches:
        total_gb += float(num) * unit_to_gb.get(unit.upper(), 0.0)
    return round(total_gb, 2)


def _query_shadow_storage_gb() -> float | None:
    if sys.platform != "win32" or not is_windows_admin():
        return None
    code, out, _ = _run_native_cmd(["vssadmin.exe", "list", "shadowstorage"], timeout=20)
    if code == 0 and out.strip():
        return _parse_vss_shadow_storage_gb(out)
    return None


# ---------------------------------------------------------------------------
# 4. DRIVERS (Native winreg + pnputil.exe + Read-Only Windows Update COM)
# ---------------------------------------------------------------------------

def _parse_pnputil_problem_devices(output: str) -> list[DriverEntry]:
    devices: list[DriverEntry] = []
    blocks = re.split(r"\r?\n\s*\r?\n", output)
    for block in blocks:
        kv: dict[str, str] = {}
        for line in block.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                kv[k.strip().lower()] = v.strip()
        if "instance id" not in kv:
            continue
        prob_str = kv.get("problem code", "0")
        m = re.search(r"(\d+)", prob_str)
        prob_code = int(m.group(1)) if m else 1
        devices.append(
            DriverEntry(
                device_name=kv.get("device description") or kv.get("instance id", "Unknown Device"),
                device_class=kv.get("class name", ""),
                manufacturer=kv.get("manufacturer name", ""),
                problem_code=prob_code,
                status=kv.get("status", "Problem"),
            )
        )
    return devices


def collect_drivers_native(warnings: list[str]) -> DriverTelemetry:
    sys_mfr = ""
    sys_model = ""
    bios_ver = ""
    bios_date = ""
    gpu_names: list[str] = []
    outdated: list[DriverEntry] = []
    errored: list[DriverEntry] = []
    pending_wu: list[PendingDriverUpdate] = []
    wu_err: str | None = None

    if sys.platform == "win32":
        import winreg  # type: ignore[import-not-found]

        # System vendor/model & BIOS via winreg (zero PowerShell!)
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\BIOS",
            ) as k:
                for attr, field in (
                    ("SystemManufacturer", "mfr"),
                    ("SystemProductName", "model"),
                    ("BIOSVersion", "ver"),
                    ("BIOSReleaseDate", "date"),
                ):
                    try:
                        val, _ = winreg.QueryValueEx(k, attr)
                        s = str(val).strip()
                        if field == "mfr":
                            sys_mfr = s
                        elif field == "model":
                            sys_model = s
                        elif field == "ver":
                            bios_ver = s
                        elif field == "date":
                            bios_date = s
                    except OSError:
                        pass
        except OSError:
            pass

        # GPU & Display driver inventory via Display Class registry key
        now = datetime.now(timezone.utc)
        display_class_key = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, display_class_key) as root:
                idx = 0
                while True:
                    try:
                        subname = winreg.EnumKey(root, idx)
                        idx += 1
                    except OSError:
                        break
                    if not subname.isdigit():
                        continue
                    try:
                        with winreg.OpenKey(root, subname) as sub:
                            desc = str(winreg.QueryValueEx(sub, "DriverDesc")[0]).strip()
                            if desc and desc not in gpu_names:
                                gpu_names.append(desc)
                            ver = ""
                            date_str = ""
                            prov = ""
                            try:
                                ver = str(winreg.QueryValueEx(sub, "DriverVersion")[0])
                            except OSError:
                                pass
                            try:
                                date_str = str(winreg.QueryValueEx(sub, "DriverDate")[0])
                            except OSError:
                                pass
                            try:
                                prov = str(winreg.QueryValueEx(sub, "ProviderName")[0])
                            except OSError:
                                pass
                            age_days = None
                            if date_str:
                                for fmt in ("%m-%d-%Y", "%Y-%m-%d", "%m/%d/%Y"):
                                    try:
                                        dt = datetime.strptime(date_str, fmt).replace(tzinfo=timezone.utc)
                                        age_days = (now - dt).days
                                        date_str = dt.strftime("%Y-%m-%d")
                                        break
                                    except ValueError:
                                        continue
                            if age_days is not None and age_days >= 730 and "microsoft" not in prov.lower():
                                outdated.append(
                                    DriverEntry(
                                        device_name=desc,
                                        device_class="Display",
                                        manufacturer=prov,
                                        driver_version=ver,
                                        driver_date=date_str,
                                        age_days=age_days,
                                        is_signed=True,
                                    )
                                )
                    except OSError:
                        continue
        except OSError:
            pass

        # Errored PnP devices via official pnputil.exe (zero PowerShell!)
        code, out, _ = _run_native_cmd(["pnputil.exe", "/enum-devices", "/problem"], timeout=30)
        if code == 0 and out.strip():
            errored = _parse_pnputil_problem_devices(out)

        # Official Windows Update driver query via read-only COM call (no -ExecutionPolicy Bypass -File!)
        wu_cmd = (
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
            "$s=New-Object -ComObject Microsoft.Update.Session;"
            "$r=$s.CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Driver' and IsHidden=0\");"
            "@($r.Updates|ForEach-Object{[ordered]@{"
            "update_id=[string]$_.Identity.UpdateID;title=[string]$_.Title;"
            "driver_class=[string]$_.DriverClass;driver_manufacturer=[string]$_.DriverManufacturer;"
            "driver_model=[string]$_.DriverModel;"
            "driver_ver_date=if($_.DriverVerDate){([datetime]$_.DriverVerDate).ToString('yyyy-MM-dd')}else{''};"
            "size_mb=[math]::Round(([double]$_.MaxDownloadSize)/1MB,1);"
            "reboot_required=[bool]$_.RebootRequired}})|ConvertTo-Json -Depth 4 -Compress"
        )
        code, out, err = _run_native_cmd(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", wu_cmd],
            timeout=120,
        )
        if code == 0 and out.strip():
            try:
                parsed = json.loads(out.lstrip("\ufeff").strip())
                items = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) and parsed else [])
                pending_wu = [PendingDriverUpdate.model_validate(item) for item in items]
            except Exception as exc:
                wu_err = f"Could not parse Windows Update driver response: {exc}"
        elif err.strip():
            wu_err = err.strip()[:200]

    return DriverTelemetry(
        system_manufacturer=sys_mfr,
        system_model=sys_model,
        gpu_names=gpu_names,
        bios_version=bios_ver,
        bios_date=bios_date,
        errored_devices=errored,
        outdated_drivers=outdated,
        pending_wu_drivers=pending_wu,
        wu_query_error=wu_err,
    )


# ---------------------------------------------------------------------------
# 5. PROCESSES, SERVICES & SCHEDULED TASKS (Native psutil + schtasks.exe)
# ---------------------------------------------------------------------------

def _parse_schtasks_csv(csv_text: str) -> list[ScheduledTaskEntry]:
    tasks: list[ScheduledTaskEntry] = []
    seen: set[str] = set()
    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        full_name = (row.get("TaskName") or "").strip()
        status = (row.get("Status") or "").strip()
        if not full_name or full_name == "TaskName" or status.lower() == "disabled":
            continue
        if full_name.lower().startswith("\\microsoft\\windows\\"):
            continue
        if full_name in seen:
            continue
        seen.add(full_name)
        parts = full_name.rsplit("\\", 1)
        task_path = (parts[0] + "\\") if len(parts) == 2 and parts[0] else "\\"
        task_name = parts[-1]
        tasks.append(
            ScheduledTaskEntry(
                task_name=task_name,
                task_path=task_path,
                state=status or "Ready",
                author=(row.get("Author") or "").strip(),
                execute=(row.get("Task To Run") or "").strip(),
                description=(row.get("Comment") or "").strip(),
            )
        )
        if len(tasks) >= 80:
            break
    return tasks


def collect_processes_services_native() -> ProcessServiceTelemetry:
    total_procs, grouped = _group_processes_native()
    uptime_hours = round((time.time() - psutil.boot_time()) / 3600.0, 1)
    top_cpu = sorted(grouped, key=lambda p: p.cpu_seconds, reverse=True)[:20]
    high_handles = sorted(
        [p for p in grouped if p.handles >= 1500],
        key=lambda p: p.handles,
        reverse=True,
    )[:15]

    services: list[ServiceEntry] = []
    if sys.platform == "win32" and hasattr(psutil, "win_service_iter"):
        for svc in psutil.win_service_iter():  # type: ignore[attr-defined]
            try:
                info = svc.as_dict()
                start_type = str(info.get("start_type") or "")
                status = str(info.get("status") or "")
                if start_type.lower() == "automatic" or status.lower() == "running":
                    services.append(
                        ServiceEntry(
                            name=str(info.get("name") or ""),
                            display_name=str(info.get("display_name") or ""),
                            state="Running" if status.lower() == "running" else status.title(),
                            start_mode="Auto" if start_type.lower() == "automatic" else start_type.title(),
                            path_name=str(info.get("binpath") or ""),
                            description=str(info.get("description") or ""),
                        )
                    )
            except Exception:
                continue

    tasks: list[ScheduledTaskEntry] = []
    if sys.platform == "win32":
        code, out, _ = _run_native_cmd(["schtasks.exe", "/Query", "/FO", "CSV", "/V"], timeout=45)
        if code == 0 and out.strip():
            tasks = _parse_schtasks_csv(out)

    return ProcessServiceTelemetry(
        total_process_count=total_procs,
        uptime_hours=uptime_hours,
        top_cpu_processes=top_cpu,
        high_handle_processes=high_handles,
        services=services,
        scheduled_tasks=tasks,
    )


# ---------------------------------------------------------------------------
# 6. APPS (Native winreg + winget.exe)
# ---------------------------------------------------------------------------

def _parse_winget_upgrade_output(raw_text: str) -> list[OutdatedApp]:
    outdated: list[OutdatedApp] = []
    in_table = False
    for line in raw_text.splitlines():
        if re.match(r"^-{5,}", line.strip()):
            in_table = True
            continue
        if not in_table:
            continue
        if re.match(r"^\d+\s+upgrades?\s+available", line.strip(), re.IGNORECASE):
            break
        trimmed = line.strip()
        if not trimmed:
            continue
        cols = re.split(r"\s{2,}", trimmed)
        if len(cols) >= 4 and "." in cols[1]:
            outdated.append(
                OutdatedApp(
                    name=cols[0].strip(),
                    winget_id=cols[1].strip(),
                    installed_version=cols[2].strip(),
                    available_version=cols[3].strip(),
                )
            )
    return outdated


def collect_apps_native() -> AppTelemetry:
    win32_apps: list[InstalledApp] = []
    seen_names: set[str] = set()

    if sys.platform == "win32":
        import winreg  # type: ignore[import-not-found]

        uninstall_roots = (
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        )
        for hive, root_path in uninstall_roots:
            try:
                with winreg.OpenKey(hive, root_path) as root:
                    idx = 0
                    while True:
                        try:
                            subname = winreg.EnumKey(root, idx)
                            idx += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(root, subname) as sub:
                                try:
                                    sys_comp = winreg.QueryValueEx(sub, "SystemComponent")[0]
                                    if sys_comp:
                                        continue
                                except OSError:
                                    pass
                                name = str(winreg.QueryValueEx(sub, "DisplayName")[0]).strip()
                                if not name or name in seen_names:
                                    continue
                                seen_names.add(name)
                                pub = ""
                                ver = ""
                                size_mb = 0.0
                                inst_date = ""
                                uninst = ""
                                for k_name, target in (
                                    ("Publisher", "pub"),
                                    ("DisplayVersion", "ver"),
                                    ("EstimatedSize", "size"),
                                    ("InstallDate", "date"),
                                    ("UninstallString", "uninst"),
                                ):
                                    try:
                                        v = winreg.QueryValueEx(sub, k_name)[0]
                                        if target == "pub":
                                            pub = str(v)
                                        elif target == "ver":
                                            ver = str(v)
                                        elif target == "size":
                                            size_mb = round(float(v) / 1024.0, 1)
                                        elif target == "date":
                                            inst_date = str(v)
                                        elif target == "uninst":
                                            uninst = str(v)
                                    except (OSError, ValueError, TypeError):
                                        pass
                                win32_apps.append(
                                    InstalledApp(
                                        name=name,
                                        publisher=pub,
                                        version=ver,
                                        estimated_size_mb=size_mb,
                                        install_date=inst_date,
                                        source="Win32",
                                        identifier=subname,
                                        uninstall_string=uninst,
                                    )
                                )
                        except OSError:
                            continue
            except OSError:
                continue

    # Winget upgrades via direct winget.exe (zero PowerShell!)
    winget_available = False
    outdated: list[OutdatedApp] = []
    if sys.platform == "win32":
        code, out, _ = _run_native_cmd(
            ["winget.exe", "upgrade", "--accept-source-agreements", "--disable-interactivity"],
            timeout=90,
        )
        if code != 127:
            winget_available = True
            if out.strip():
                outdated = _parse_winget_upgrade_output(out)

    # Appx Store apps (optional lightweight read-only check without -ExecutionPolicy Bypass)
    appx_apps: list[InstalledApp] = []
    if sys.platform == "win32":
        appx_cmd = (
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
            "@(Get-AppxPackage|Where-Object{-not $_.IsFramework -and -not $_.NonRemovable}|"
            "ForEach-Object{[ordered]@{name=[string]$_.Name;publisher=[string]$_.Publisher;"
            "version=[string]$_.Version;source='Appx';identifier=[string]$_.PackageFullName}})|"
            "ConvertTo-Json -Depth 3 -Compress"
        )
        code, out, _ = _run_native_cmd(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", appx_cmd],
            timeout=45,
        )
        if code == 0 and out.strip():
            try:
                parsed = json.loads(out.lstrip("\ufeff").strip())
                items = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) and parsed else [])
                appx_apps = [InstalledApp.model_validate(item) for item in items]
            except Exception:
                pass

    return AppTelemetry(
        win32_apps=win32_apps,
        appx_packages=appx_apps,
        outdated_winget_apps=outdated,
        winget_available=winget_available,
    )


# ---------------------------------------------------------------------------
# NATIVE SAFE ACTION EXECUTORS (Zero `-ExecutionPolicy Bypass -File`!)
# ---------------------------------------------------------------------------

def execute_native_action(action_type: str, params: dict[str, Any]) -> tuple[bool, str, str]:
    """Execute an approved, safety-validated action using native Python/Win32/OS binaries.

    Returns (ok, message, rollback_command).
    """
    if action_type == "clean_disk_target":
        target_id = str(params["target_id"])
        if target_id in PYTHON_CLEANUP_TARGETS:
            ok, msg = clean_disk_target_python(target_id)
            return ok, msg, "# Non-destructive cache cleanup; apps rebuild caches automatically."
        if target_id == "recycle_bin" and sys.platform == "win32":
            # SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND = 0x7
            hr = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x7)  # type: ignore[attr-defined]
            if hr in (0, -2147418113):  # S_OK or already empty
                return True, "Emptied the Windows Recycle Bin.", "# Recycle Bin items cannot be restored once emptied."
            return False, f"SHEmptyRecycleBinW returned code {hr}.", ""
        if target_id == "winsxs_safe":
            code, out, err = _run_native_cmd(
                ["dism.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                timeout=600,
            )
            ok = code == 0
            return (
                ok,
                "Completed safe DISM StartComponentCleanup (updates remain uninstallable)." if ok else (err or out),
                "# Superseded Windows components cleaned; installed updates remain uninstallable.",
            )
        if target_id == "windows_update_cache":
            _run_native_cmd(["sc.exe", "stop", "wuauserv"], timeout=30)
            ok, msg = _clean_wu_download_dir()
            _run_native_cmd(["sc.exe", "start", "wuauserv"], timeout=30)
            return ok, msg, "# Windows Update re-downloads needed files automatically."
        if target_id == "delivery_optimization":
            code, out, err = _run_native_cmd(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Delete-DeliveryOptimizationCache -Force"],
                timeout=120,
            )
            return code == 0, "Cleared Delivery Optimization cache." if code == 0 else (err or out), ""

    if action_type == "optimize_volume":
        drive = str(params["drive_letter"]).upper()
        op = str(params.get("operation", "ReTrim"))
        flag = "/L" if op == "ReTrim" else "/O"
        code, out, err = _run_native_cmd(["defrag.exe", f"{drive}:", flag], timeout=600)
        return (
            code == 0,
            f"Completed {op} optimization on drive {drive}:\\." if code == 0 else (err or out),
            "# Volume optimization does not alter user files.",
        )

    if action_type == "recycle_files":
        paths = [str(p) for p in params.get("paths", [])]
        ok, msg = send_files_to_recycle_bin(paths)
        return (
            ok,
            msg,
            "# Open Windows Recycle Bin to restore any recycled file(s) with one click.",
        )

    if action_type == "enable_compact_os":
        code, out, err = _run_native_cmd(["compact.exe", "/CompactOS:always"], timeout=900)
        return (
            code == 0,
            "Enabled Windows CompactOS NTFS compression on system binaries." if code == 0 else (err or out),
            "compact.exe /CompactOS:never",
        )

    if action_type == "enable_storage_sense" and sys.platform == "win32":
        import winreg  # type: ignore[import-not-found]

        subkey = r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy"
        recycle_days = int(params.get("recycle_days", 30))
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, subkey) as k:
                winreg.SetValueEx(k, "01", 0, winreg.REG_DWORD, 1)  # Enable Storage Sense
                winreg.SetValueEx(k, "04", 0, winreg.REG_DWORD, 1)  # Clean temporary files
                winreg.SetValueEx(k, "08", 0, winreg.REG_DWORD, 1)  # Clean Recycle Bin automatically
                winreg.SetValueEx(k, "256", 0, winreg.REG_DWORD, recycle_days)  # 30-day threshold
            return (
                True,
                f"Enabled Windows Storage Sense (auto temp cleanup & {recycle_days}-day Recycle Bin hygiene).",
                r"Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy' -Name '01' -Value 0",
            )
        except OSError as exc:
            return False, f"Failed to enable Storage Sense: {exc}", ""

    if action_type == "stop_process":
        proc_name = str(params["process_name"]).strip()
        if proc_name.lower().endswith(".exe"):
            proc_name = proc_name[:-4]
        stopped = 0
        for p in psutil.process_iter(["name"]):
            try:
                nm = (p.info.get("name") or "").lower()
                if nm == f"{proc_name.lower()}.exe" or nm == proc_name.lower():
                    p.terminate()
                    stopped += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return True, f"Requested graceful stop for {stopped} instance(s) of '{proc_name}'.", f"# Relaunch '{proc_name}' from Start Menu anytime."

    if action_type == "disable_startup" and sys.platform == "win32":
        import winreg  # type: ignore[import-not-found]

        name = str(params["name"])
        reg_path = str(params["registry_path"])
        hive_map = {
            r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run": (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            r"HKLM:\Software\Microsoft\Windows\CurrentVersion\Run": (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            r"HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run": (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        }
        if reg_path not in hive_map:
            return False, f"Unsupported startup registry path: {reg_path}", ""
        hive, subkey = hive_map[reg_path]
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
                orig_val, _ = winreg.QueryValueEx(k, name)
                winreg.DeleteValue(k, name)
            escaped_val = str(orig_val).replace("'", "''")
            escaped_name = name.replace("'", "''")
            rb = f"Set-ItemProperty -Path '{reg_path}' -Name '{escaped_name}' -Value '{escaped_val}'"
            return True, f"Disabled startup entry '{name}' from {reg_path}.", rb
        except OSError as exc:
            return False, f"Failed to disable startup '{name}': {exc}", ""

    if action_type == "set_service_manual":
        svc_name = str(params["service_name"])
        orig_mode = str(params.get("original_start_mode", "Automatic"))
        code, out, err = _run_native_cmd(["sc.exe", "config", svc_name, "start=", "demand"], timeout=30)
        sc_orig = "auto" if orig_mode.lower().startswith("auto") else "demand"
        return (
            code == 0,
            f"Set service '{svc_name}' startup type to Manual." if code == 0 else (err or out),
            f"sc.exe config \"{svc_name}\" start= {sc_orig}",
        )

    if action_type == "disable_scheduled_task":
        t_path = str(params["task_path"])
        t_name = str(params["task_name"])
        full_tn = f"{t_path}{t_name}" if t_path.endswith("\\") else f"{t_path}\\{t_name}"
        code, out, err = _run_native_cmd(["schtasks.exe", "/Change", "/TN", full_tn, "/DISABLE"], timeout=30)
        return (
            code == 0,
            f"Disabled scheduled task '{full_tn}'." if code == 0 else (err or out),
            f"schtasks.exe /Change /TN \"{full_tn}\" /ENABLE",
        )

    if action_type in {"uninstall_app", "upgrade_app"}:
        op = str(params["operation"])
        src = str(params["source"])
        ident = str(params["identifier"])
        if src == "Winget":
            args = (
                ["winget.exe", "uninstall", "--id", ident, "--exact", "--silent", "--accept-source-agreements"]
                if op == "uninstall"
                else ["winget.exe", "upgrade", "--id", ident, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements"]
            )
            code, out, err = _run_native_cmd(args, timeout=300)
            rb = f"winget.exe install --id \"{ident}\" --exact" if op == "uninstall" else "# Upgraded via winget."
            return code == 0, f"Completed winget {op} for '{ident}'." if code == 0 else (err or out), rb
        if src == "Appx" and op == "uninstall":
            code, out, err = _run_native_cmd(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", f"Remove-AppxPackage -Package '{ident}'"],
                timeout=120,
            )
            return code == 0, f"Uninstalled Microsoft Store app '{ident}'." if code == 0 else (err or out), "# Reinstall anytime from the Microsoft Store."

    if action_type == "install_wu_driver":
        uid = str(params["update_id"])
        ps_cmd = (
            "$s=New-Object -ComObject Microsoft.Update.Session;"
            "$r=$s.CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Driver'\");"
            f"$t=$null;foreach($u in $r.Updates){{if([string]$u.Identity.UpdateID -eq '{uid}'){{$t=$u;break}}}};"
            "if(-not $t){throw 'Driver update not found'};"
            "$c=New-Object -ComObject Microsoft.Update.UpdateColl;$c.Add($t)|Out-Null;"
            "$d=$s.CreateUpdateDownloader();$d.Updates=$c;$dr=$d.Download();"
            "if($dr.ResultCode -ne 2){throw \"Download failed: $($dr.ResultCode)\"};"
            "$i=$s.CreateUpdateInstaller();$i.Updates=$c;$ir=$i.Install();"
            "if($ir.ResultCode -ne 2){throw \"Install failed: $($ir.ResultCode)\"};"
            "Write-Output \"Installed $($t.Title)\""
        )
        code, out, err = _run_native_cmd(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            timeout=600,
        )
        return (
            code == 0,
            out.strip() or f"Installed Windows Update driver {uid}.",
            "# Roll back in Device Manager -> Driver -> Roll Back Driver or via pnputil from session backups.",
        )

    return False, f"Unsupported native action '{action_type}'.", ""


def _clean_wu_download_dir() -> tuple[bool, str]:
    dl_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SoftwareDistribution" / "Download"
    cutoff = time.time() - (24 * 3600)
    removed = 0
    skipped = 0
    if dl_dir.is_dir():
        for root, _, files in os.walk(dl_dir):
            for f in files:
                p = Path(root) / f
                try:
                    if p.stat().st_mtime < cutoff:
                        p.unlink()
                        removed += 1
                except OSError:
                    skipped += 1
    return True, f"Cleaned {removed} file(s) from Windows Update Download cache ({skipped} skipped)."


def create_native_checkpoint(
    session_id: str,
    backup_dir: Path,
    *,
    include_drivers: bool = False,
) -> tuple[bool, str, str, str, str]:
    """Create System Restore Point + reg/service/driver backups without -ExecutionPolicy Bypass -File."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    startup_dir = backup_dir / "startup_reg"
    startup_dir.mkdir(parents=True, exist_ok=True)

    # 1. Registry startup exports via official reg.exe
    _run_native_cmd(
        ["reg.exe", "export", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", str(startup_dir / "hkcu_run.reg"), "/y"],
        timeout=30,
    )
    _run_native_cmd(
        ["reg.exe", "export", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", str(startup_dir / "hklm_run.reg"), "/y"],
        timeout=30,
    )

    # 2. Services JSON backup via native psutil
    services_path = backup_dir / "services_backup.json"
    svc_snapshot: list[dict[str, Any]] = []
    if sys.platform == "win32" and hasattr(psutil, "win_service_iter"):
        for s in psutil.win_service_iter():  # type: ignore[attr-defined]
            try:
                svc_snapshot.append(s.as_dict())
            except Exception:
                continue
    services_path.write_text(json.dumps(svc_snapshot, indent=2), encoding="utf-8")

    # 3. Third-party driver export via official pnputil.exe (if driver updates approved)
    driver_backup_str = ""
    if include_drivers:
        drv_dir = backup_dir / "driver_backup"
        drv_dir.mkdir(parents=True, exist_ok=True)
        _run_native_cmd(["pnputil.exe", "/export-driver", "*", str(drv_dir)], timeout=300)
        driver_backup_str = str(drv_dir)

    # 4. System Restore Point via PowerShell Checkpoint-Computer (no -ExecutionPolicy Bypass -File!)
    rp_ok = False
    rp_msg = "System Restore Point requires Windows Administrator privileges."
    if sys.platform == "win32":
        desc = f"win-opt-agent {session_id}".replace("'", "")
        code, out, err = _run_native_cmd(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"Enable-ComputerRestore -Drive 'C:\\' -ErrorAction SilentlyContinue; "
                f"Checkpoint-Computer -Description '{desc}' -RestorePointType 'MODIFY_SETTINGS'",
            ],
            timeout=120,
        )
        if code == 0:
            rp_ok = True
            rp_msg = f"System Restore Point created: {desc}"
        else:
            rp_msg = f"Could not create System Restore Point (may require Admin or 24h cooldown): {(err or out).strip()[:200]}"

    return rp_ok, rp_msg, str(startup_dir), str(services_path), driver_backup_str
