"""Shared realistic Windows 11 telemetry fixtures and mock PowerShell runner."""

from __future__ import annotations

import json
from typing import Any

import pytest

from win_opt_agent.collectors.runner import CommandOutput


def realistic_probe_payloads() -> dict[str, dict[str, Any]]:
    return {
        "probes/get_system.ps1": {
            "hostname": "ALICE-DESKTOP",
            "os_name": "Microsoft Windows 11 Pro",
            "os_version": "10.0.22631",
            "os_build": "22631",
            "cpu_name": "Intel(R) Core(TM) i7-12700K",
            "cpu_cores": 20,
            "is_admin": True,
            "is_laptop": False,
        },
        "probes/get_memory.ps1": {
            "total_gb": 16.0,
            "available_gb": 2.1,
            "used_percent": 86.9,
            "pagefile_allocated_mb": 4096.0,
            "pagefile_used_mb": 2150.0,
            "memory_compression_enabled": True,
            "sysmain_running": True,
            "ram_modules": [
                {"manufacturer": "Corsair", "capacity_gb": 8.0, "speed_mhz": 3200, "slot": "DIMM_A1"},
                {"manufacturer": "Corsair", "capacity_gb": 8.0, "speed_mhz": 3200, "slot": "DIMM_B1"},
            ],
            "top_processes": [
                {
                    "name": "chrome",
                    "instance_count": 28,
                    "working_set_mb": 3420.5,
                    "private_mb": 3100.0,
                    "cpu_seconds": 412.0,
                    "handles": 6200,
                    "company": "Google LLC",
                    "path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                },
                {
                    "name": "ms-teams",
                    "instance_count": 6,
                    "working_set_mb": 890.0,
                    "private_mb": 810.0,
                    "cpu_seconds": 95.0,
                    "handles": 1400,
                    "company": "Microsoft Corporation",
                    "path": "C:\\Users\\Alice\\AppData\\Local\\Microsoft\\Teams\\ms-teams.exe",
                },
                {
                    "name": "dwm",
                    "instance_count": 1,
                    "working_set_mb": 920.0,
                    "private_mb": 850.0,
                    "cpu_seconds": 210.0,
                    "handles": 1800,
                    "company": "Microsoft Corporation",
                    "path": "C:\\Windows\\System32\\dwm.exe",
                },
            ],
            "startup_items": [
                {
                    "name": "Spotify",
                    "command": "\"C:\\Users\\Alice\\AppData\\Roaming\\Spotify\\Spotify.exe\" --autostart",
                    "location": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "registry_path": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "scope": "HKCU",
                },
                {
                    "name": "Discord",
                    "command": "\"C:\\Users\\Alice\\AppData\\Local\\Discord\\Update.exe\" --processStart Discord.exe",
                    "location": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "registry_path": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "scope": "HKCU",
                },
                {
                    "name": "Steam",
                    "command": "\"C:\\Program Files (x86)\\Steam\\steam.exe\" -silent",
                    "location": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "registry_path": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "scope": "HKCU",
                },
                {
                    "name": "SecurityHealth",
                    "command": "%windir%\\system32\\SecurityHealthSystray.exe",
                    "location": "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "registry_path": "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "scope": "HKLM",
                },
            ],
        },
        "probes/get_disk.ps1": {
            "volumes": [
                {
                    "drive_letter": "C",
                    "label": "Windows",
                    "file_system": "NTFS",
                    "size_gb": 476.0,
                    "free_gb": 51.0,
                    "free_percent": 10.7,
                    "media_type": "NVMe",
                    "health_status": "Healthy",
                    "wear_percent": 6,
                    "temperature_c": 41,
                }
            ],
            "trim_enabled": True,
            "hiberfil_size_gb": 6.4,
            "winsxs_reclaimable_mb": 1450.0,
            "winsxs_cleanup_recommended": True,
            "reclaimable_buckets": [
                {
                    "target_id": "user_temp",
                    "label": "User Temp Files (>24h)",
                    "path": "C:\\Users\\Alice\\AppData\\Local\\Temp",
                    "size_mb": 1240.0,
                    "file_count": 830,
                    "requires_admin": False,
                    "description": "Old temp files.",
                },
                {
                    "target_id": "windows_update_cache",
                    "label": "Windows Update Download Cache",
                    "path": "C:\\Windows\\SoftwareDistribution\\Download",
                    "size_mb": 1620.0,
                    "file_count": 214,
                    "requires_admin": True,
                    "description": "Old Windows Update installer downloads.",
                },
                {
                    "target_id": "recycle_bin",
                    "label": "Recycle Bin",
                    "path": "Recycle Bin",
                    "size_mb": 850.0,
                    "file_count": 42,
                    "requires_admin": False,
                    "description": "Files in Recycle Bin.",
                },
            ],
            "large_files": [
                {
                    "path": "C:\\Users\\Alice\\Downloads\\ubuntu-24.04-desktop.iso",
                    "size_mb": 5900.0,
                    "last_modified": "2026-06-12",
                }
            ],
        },
        "probes/get_drivers.ps1": {
            "system_manufacturer": "Dell Inc.",
            "system_model": "XPS 8950",
            "gpu_names": ["NVIDIA GeForce RTX 3070"],
            "bios_version": "1.14.0",
            "bios_date": "2023-08-15",
            "errored_devices": [
                {
                    "device_name": "Intel(R) Wireless Bluetooth(R)",
                    "device_class": "Bluetooth",
                    "manufacturer": "Intel Corporation",
                    "problem_code": 43,
                    "status": "Error",
                }
            ],
            "outdated_drivers": [
                {
                    "device_name": "NVIDIA GeForce RTX 3070",
                    "device_class": "Display",
                    "manufacturer": "NVIDIA",
                    "driver_version": "31.0.15.3623",
                    "driver_date": "2023-06-08",
                    "age_days": 1280,
                    "is_signed": True,
                }
            ],
            "total_signed_drivers": 142,
            "pending_wu_drivers": [
                {
                    "update_id": "11111111-2222-3333-4444-555555555555",
                    "title": "Intel - Bluetooth - 23.80.0.3",
                    "driver_class": "Bluetooth",
                    "driver_manufacturer": "Intel",
                    "driver_model": "Wireless Bluetooth",
                    "driver_ver_date": "2026-10-01",
                    "size_mb": 14.2,
                    "reboot_required": True,
                }
            ],
            "wu_query_error": None,
        },
        "probes/get_processes_services.ps1": {
            "total_process_count": 218,
            "uptime_hours": 240.5,
            "top_cpu_processes": [],
            "high_handle_processes": [
                {
                    "name": "chrome",
                    "instance_count": 28,
                    "working_set_mb": 3420.5,
                    "private_mb": 3100.0,
                    "cpu_seconds": 412.0,
                    "handles": 6200,
                }
            ],
            "services": [
                {
                    "name": "Fax",
                    "display_name": "Fax",
                    "state": "Running",
                    "start_mode": "Auto",
                },
                {
                    "name": "AdobeARMservice",
                    "display_name": "Adobe Acrobat Update Service",
                    "state": "Running",
                    "start_mode": "Auto",
                },
                {
                    "name": "WinDefend",
                    "display_name": "Microsoft Defender Antivirus Service",
                    "state": "Running",
                    "start_mode": "Auto",
                },
            ],
            "scheduled_tasks": [
                {
                    "task_name": "AdobeGCInvoker-1.0",
                    "task_path": "\\",
                    "state": "Ready",
                    "author": "Adobe",
                    "execute": "C:\\Program Files\\Common Files\\Adobe\\AdobeGCClient\\AGCInvokerUtility.exe",
                    "description": "Adobe updater helper",
                }
            ],
        },
        "probes/get_apps.ps1": {
            "win32_apps": [
                {
                    "name": "Google Chrome",
                    "publisher": "Google LLC",
                    "version": "130.0.1",
                    "estimated_size_mb": 420.0,
                    "source": "Win32",
                    "identifier": "GoogleChrome",
                }
            ],
            "appx_packages": [
                {
                    "name": "king.com.CandyCrushSaga",
                    "publisher": "King",
                    "version": "1.2.3",
                    "source": "Appx",
                    "identifier": "king.com.CandyCrushSaga_1.2.3_x64__kgqvnymyfvs32",
                },
                {
                    "name": "Microsoft.WindowsStore",
                    "publisher": "Microsoft",
                    "version": "22401.0",
                    "source": "Appx",
                    "identifier": "Microsoft.WindowsStore_22401.0_x64__8wekyb3d8bbwe",
                },
            ],
            "outdated_winget_apps": [
                {
                    "name": "7-Zip",
                    "winget_id": "7zip.7zip",
                    "installed_version": "23.01",
                    "available_version": "24.08",
                }
            ],
            "winget_available": True,
        },
    }


class MockPowerShellRunner:
    """Records every script invocation and returns deterministic JSON payloads."""

    def __init__(self, probe_payloads: dict[str, Any] | None = None) -> None:
        self.probe_payloads = probe_payloads or realistic_probe_payloads()
        self.calls: list[tuple[str, dict[str, Any] | None]] = []
        self.post_exec_boost = False

    def run_script(
        self,
        relative_script_path: str,
        params: dict[str, Any] | None = None,
        timeout_seconds: int = 120,
    ) -> CommandOutput:
        self.calls.append((relative_script_path, params))

        if relative_script_path in self.probe_payloads:
            payload = json.loads(json.dumps(self.probe_payloads[relative_script_path]))
            if self.post_exec_boost and relative_script_path == "probes/get_disk.ps1":
                payload["volumes"][0]["free_gb"] = 53.8
            if self.post_exec_boost and relative_script_path == "probes/get_memory.ps1":
                payload["available_gb"] = 3.4
                payload["startup_items"] = payload["startup_items"][1:]
            return CommandOutput(exit_code=0, stdout=json.dumps(payload), stderr="")

        if relative_script_path == "actions/create_restore_point.ps1":
            return CommandOutput(
                exit_code=0,
                stdout=json.dumps({"ok": True, "message": "System Restore Point created."}),
                stderr="",
            )

        if relative_script_path == "actions/backup_state.ps1":
            self.post_exec_boost = True
            return CommandOutput(
                exit_code=0,
                stdout=json.dumps(
                    {
                        "ok": True,
                        "startup_backup_path": "backups/startup_reg",
                        "services_backup_path": "backups/services_backup.json",
                        "driver_backup_path": "backups/driver_backup" if (params or {}).get("IncludeDrivers") else "",
                    }
                ),
                stderr="",
            )

        # Action scripts return structured JSON with rollback commands
        self.post_exec_boost = True
        rollback = f"# Rollback for {relative_script_path}"
        if relative_script_path == "actions/manage_service.ps1":
            svc = (params or {}).get("ServiceName", "")
            rollback = f"Set-Service -Name '{svc}' -StartupType Automatic"
        elif relative_script_path == "actions/manage_startup.ps1":
            name = (params or {}).get("Name", "")
            reg = (params or {}).get("RegistryPath", "")
            rollback = f"Set-ItemProperty -Path '{reg}' -Name '{name}' -Value 'C:\\app.exe'"

        return CommandOutput(
            exit_code=0,
            stdout=json.dumps(
                {
                    "ok": True,
                    "message": f"Executed {relative_script_path} successfully.",
                    "rollback": rollback,
                }
            ),
            stderr="",
        )


@pytest.fixture
def mock_runner() -> MockPowerShellRunner:
    return MockPowerShellRunner()
