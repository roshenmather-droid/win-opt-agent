"""Tests for read-only Windows telemetry collectors and JSON normalization."""

from __future__ import annotations

import json

from win_opt_agent.collectors.runner import CommandOutput
from win_opt_agent.collectors.telemetry import WindowsTelemetryCollector


def test_collect_all_parses_realistic_snapshot(mock_runner):
    collector = WindowsTelemetryCollector(runner=mock_runner)
    snap = collector.collect_all()

    assert snap.system.hostname == "ALICE-DESKTOP"
    assert snap.system.is_admin is True
    assert snap.memory.total_gb == 16.0
    assert snap.memory.used_percent == 86.9
    assert len(snap.memory.startup_items) == 4
    assert len(snap.disk.volumes) == 1
    assert snap.disk.volumes[0].drive_letter == "C"
    assert len(snap.drivers.errored_devices) == 1
    assert len(snap.drivers.pending_wu_drivers) == 1
    assert snap.apps.winget_available is True
    assert snap.probe_warnings == []


def test_handles_powershell_single_object_and_utf8_bom():
    """PowerShell ConvertTo-Json turns 1-element arrays into bare JSON objects; collector must normalize."""

    class SingleObjectRunner:
        def run_script(self, script, params=None, timeout_seconds=120):
            if script == "probes/get_disk.ps1":
                single = {
                    "volumes": {"drive_letter": "C", "size_gb": 256.0, "free_gb": 80.0, "free_percent": 31.2},
                    "reclaimable_buckets": {"target_id": "user_temp", "label": "Temp", "size_mb": 200.0},
                    "large_files": None,
                }
                return CommandOutput(exit_code=0, stdout="\ufeff" + json.dumps(single), stderr="")
            return CommandOutput(exit_code=0, stdout="{}", stderr="")

    collector = WindowsTelemetryCollector(runner=SingleObjectRunner())
    snap = collector.collect_all()
    assert len(snap.disk.volumes) == 1
    assert snap.disk.volumes[0].drive_letter == "C"
    assert len(snap.disk.reclaimable_buckets) == 1
    assert snap.disk.large_files == []


def test_graceful_warning_on_failed_probe():
    class FailingProbeRunner:
        def run_script(self, script, params=None, timeout_seconds=120):
            if script == "probes/get_drivers.ps1":
                return CommandOutput(exit_code=1, stdout="", stderr="Access Denied")
            return CommandOutput(exit_code=0, stdout="{}", stderr="")

    collector = WindowsTelemetryCollector(runner=FailingProbeRunner())
    snap = collector.collect_all()
    assert len(snap.probe_warnings) == 1
    assert "get_drivers.ps1" in snap.probe_warnings[0]
