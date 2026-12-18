"""Unit tests for the native Windows collector/parser backend and zero-Bypass invariant."""

from __future__ import annotations

import os
from pathlib import Path

from win_opt_agent.cli import _load_dotenv_if_present
from win_opt_agent.collectors import native_win


def test_native_psutil_collectors_run_cleanly():
    sys_info = native_win.collect_system_native()
    assert sys_info.hostname != ""
    assert sys_info.cpu_cores >= 1

    mem = native_win.collect_memory_native()
    assert mem.total_gb > 0
    assert 0 <= mem.used_percent <= 100

    procs = native_win.collect_processes_services_native()
    assert procs.total_process_count > 0
    assert procs.uptime_hours >= 0


def test_parse_pnputil_problem_devices():
    sample = """
Microsoft PnP Utility

Instance ID:                USB\\VID_8087&PID_0032\\5&12345
Device Description:         Intel(R) Wireless Bluetooth(R)
Class Name:                 Bluetooth
Manufacturer Name:          Intel Corporation
Status:                     Problem
Problem Code:               43 (0x0000002B)
"""
    devices = native_win._parse_pnputil_problem_devices(sample)
    assert len(devices) == 1
    assert devices[0].device_name == "Intel(R) Wireless Bluetooth(R)"
    assert devices[0].problem_code == 43
    assert devices[0].device_class == "Bluetooth"


def test_parse_schtasks_csv_skips_windows_and_disabled():
    csv_sample = (
        '"HostName","TaskName","Next Run Time","Status","Author","Task To Run","Comment"\n'
        '"PC","\\Microsoft\\Windows\\Defrag\\ScheduledDefrag","N/A","Ready","Microsoft","defrag.exe","Core"\n'
        '"PC","\\AdobeGCInvoker-1.0","12/19/2026","Ready","Adobe","C:\\Program Files\\Adobe\\invoker.exe","Updater"\n'
        '"PC","\\DisabledTask","N/A","Disabled","Vendor","foo.exe","Off"\n'
    )
    tasks = native_win._parse_schtasks_csv(csv_sample)
    assert len(tasks) == 1
    assert tasks[0].task_name == "AdobeGCInvoker-1.0"
    assert tasks[0].task_path == "\\"
    assert "invoker.exe" in tasks[0].execute


def test_parse_winget_upgrade_output():
    raw = """
Name              Id               Version  Available  Source
-------------------------------------------------------------
7-Zip 23.01       7zip.7zip        23.01    24.08      winget
Google Chrome     Google.Chrome    129.0    131.0      winget
2 upgrades available.
"""
    outdated = native_win._parse_winget_upgrade_output(raw)
    assert len(outdated) == 2
    assert outdated[0].winget_id == "7zip.7zip"
    assert outdated[1].available_version == "131.0"


def test_native_backend_never_uses_execution_policy_bypass():
    src = Path(native_win.__file__).read_text(encoding="utf-8")
    assert '"-ExecutionPolicy"' not in src
    assert "'-ExecutionPolicy'" not in src
    assert '"Bypass"' not in src


def test_cli_loads_dotenv_from_cwd(tmp_path: Path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("GEMINI_API_KEY=test_key_123\nGEMINI_MODEL=gemini-2.5-flash\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)

    _load_dotenv_if_present()
    assert os.environ.get("GEMINI_API_KEY") == "test_key_123"
    assert os.environ.get("GEMINI_MODEL") == "gemini-2.5-flash"
