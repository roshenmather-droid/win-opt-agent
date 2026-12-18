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


def test_parse_defrag_event_log_extracts_drive_days():
    from datetime import datetime, timezone

    sample = """
Event[0]:
  Log Name: Microsoft-Windows-Defrag/Operational
  Date: 2026-12-17T10:15:00.0000000Z
  Event ID: 258
  Description:
The storage optimizer successfully completed retrim on Windows (C:)

Event[1]:
  Log Name: Microsoft-Windows-Defrag/Operational
  Date: 2026-12-01T08:00:00.0000000Z
  Event ID: 258
  Description:
The storage optimizer successfully completed retrim on Data (E:)
"""
    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    parsed = native_win._parse_defrag_event_log(sample, now=now)
    assert parsed["C"] == 1
    assert parsed["E"] == 17


def test_analyzer_suppresses_trim_when_recently_optimized(mock_runner, tmp_path: Path):
    import json
    from datetime import datetime, timedelta, timezone

    from win_opt_agent.agent.analyzer import DeterministicAnalyzer
    from win_opt_agent.collectors.telemetry import WindowsTelemetryCollector
    from win_opt_agent.models import ActionType, VolumeInfo

    snap = WindowsTelemetryCollector(runner=mock_runner).collect_all()
    # Add a second SSD drive E:
    snap.disk.volumes.append(
        VolumeInfo(
            drive_letter="E",
            size_gb=1000.0,
            free_gb=600.0,
            free_percent=60.0,
            media_type="NVMe",
            health_status="Healthy",
            last_optimized_days=14,  # 14 days ago -> SHOULD still propose TRIM
        )
    )
    # Mark C: as trimmed 0 days ago via a prior session audit.jsonl
    sess_dir = tmp_path / "20261218_040000"
    sess_dir.mkdir()
    recent_ts = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    (sess_dir / "audit.jsonl").write_text(
        json.dumps(
            {
                "proposal_id": "disk_trim_C",
                "title": "Run SSD TRIM optimization on drive C:",
                "action_type": ActionType.OPTIMIZE_VOLUME.value,
                "status": "SUCCESS",
                "started_at": recent_ts,
                "finished_at": recent_ts,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    analysis = DeterministicAnalyzer().analyze(snap, session_id="recheck", sessions_root=tmp_path)
    proposal_ids = {p.id for p in analysis.proposals}
    assert "disk_trim_C" not in proposal_ids  # Recently trimmed -> suppressed!
    assert "disk_trim_E" in proposal_ids      # 14 days old -> still suggested!

