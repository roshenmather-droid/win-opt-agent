"""Adversarial security tests for SafetyPolicy firewall."""

from __future__ import annotations

import pytest

from win_opt_agent.models import ActionProposal, ActionType, Category, RiskLevel
from win_opt_agent.safety import SafetyPolicy


def _make_prop(
    action_type: ActionType,
    params: dict,
    *,
    risk: RiskLevel = RiskLevel.LOW,
    advisory_only: bool = False,
) -> ActionProposal:
    return ActionProposal(
        id="test_id",
        category=Category.DISK,
        action_type=action_type,
        title="Test Action",
        description="Test",
        rationale="Test",
        risk_level=risk,
        advisory_only=advisory_only,
        parameters=params,
    )


@pytest.mark.parametrize("proc", ["lsass", "csrss", "explorer.exe", "MsMpEng", "System", "svchost"])
def test_blocks_protected_processes(proc: str):
    prop = _make_prop(ActionType.STOP_PROCESS, {"process_name": proc})
    verdict = SafetyPolicy.validate_proposal(prop, for_execution=True)
    assert verdict.allowed is False


@pytest.mark.parametrize("svc", ["WinDefend", "RpcSs", "Dhcp", "wuauserv", "EventLog", "mpssvc"])
def test_blocks_protected_services(svc: str):
    prop = _make_prop(
        ActionType.SET_SERVICE_MANUAL,
        {"service_name": svc, "target_start_mode": "Manual"},
    )
    assert SafetyPolicy.validate_proposal(prop, for_execution=True).allowed is False


def test_blocks_disabling_service_instead_of_manual():
    prop = _make_prop(
        ActionType.SET_SERVICE_MANUAL,
        {"service_name": "Fax", "target_start_mode": "Disabled"},
    )
    assert SafetyPolicy.validate_proposal(prop, for_execution=True).allowed is False


@pytest.mark.parametrize(
    "params",
    [
        {"target_id": "system32_wipe"},
        {"target_id": "user_temp", "path": "C:\\Windows\\System32"},
        {"target_id": "user_temp", "path": "C:\\Users\\Alice\\Documents"},
        {"target_id": "user_temp", "path": "..\\..\\Windows"},
    ],
)
def test_blocks_unsafe_disk_targets(params: dict):
    prop = _make_prop(ActionType.CLEAN_DISK_TARGET, params)
    assert SafetyPolicy.validate_proposal(prop, for_execution=True).allowed is False


@pytest.mark.parametrize("payload", ["Fax; calc.exe", "Fax && whoami", "$(Remove-Item C:\\)", "Fax | Out-Null"])
def test_blocks_shell_injection_metacharacters(payload: str):
    prop = _make_prop(
        ActionType.SET_SERVICE_MANUAL,
        {"service_name": payload, "target_start_mode": "Manual"},
    )
    assert SafetyPolicy.validate_proposal(prop, for_execution=True).allowed is False


def test_blocks_core_windows_scheduled_tasks():
    prop = _make_prop(
        ActionType.DISABLE_SCHEDULED_TASK,
        {"task_name": "ScheduledDefrag", "task_path": "\\Microsoft\\Windows\\Defrag\\"},
    )
    assert SafetyPolicy.validate_proposal(prop, for_execution=True).allowed is False


def test_blocks_protected_store_apps():
    prop = _make_prop(
        ActionType.UNINSTALL_APP,
        {
            "operation": "uninstall",
            "source": "Appx",
            "identifier": "Microsoft.WindowsStore_22401_x64",
            "app_name": "Microsoft.WindowsStore",
        },
    )
    assert SafetyPolicy.validate_proposal(prop, for_execution=True).allowed is False


def test_advisory_aggressive_tweaks_allowed_for_display_but_blocked_for_execution():
    adv = _make_prop(
        ActionType.ADVISORY_ONLY,
        {},
        risk=RiskLevel.ADVISORY,
        advisory_only=True,
    )
    assert SafetyPolicy.validate_proposal(adv, for_execution=False).allowed is True
    assert SafetyPolicy.validate_proposal(adv, for_execution=True).allowed is False
