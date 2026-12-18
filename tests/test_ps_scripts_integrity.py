"""Static integrity & Windows PowerShell 5.1 compatibility checks for all .ps1 scripts."""

from __future__ import annotations

import re
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
PS_ROOT = REPO_ROOT / "src" / "win_opt_agent" / "powershell"


def _all_ps1_files() -> list[Path]:
    files = list(PS_ROOT.rglob("*.ps1"))
    for root_ps in ("run.ps1", "build_exe.ps1"):
        p = REPO_ROOT / root_ps
        if p.exists():
            files.append(p)
    return sorted(files)


def test_expected_powershell_scripts_exist():
    expected = [
        "probes/get_system.ps1",
        "probes/get_memory.ps1",
        "probes/get_disk.ps1",
        "probes/get_drivers.ps1",
        "probes/get_processes_services.ps1",
        "probes/get_apps.ps1",
        "actions/create_restore_point.ps1",
        "actions/backup_state.ps1",
        "actions/clean_disk_target.ps1",
        "actions/optimize_volume.ps1",
        "actions/stop_process.ps1",
        "actions/manage_startup.ps1",
        "actions/manage_service.ps1",
        "actions/manage_task.ps1",
        "actions/update_wu_drivers.ps1",
        "actions/manage_app.ps1",
    ]
    for rel in expected:
        assert (PS_ROOT / rel).is_file(), f"Missing PowerShell script: {rel}"


def test_no_powershell7_only_operators_or_invoke_expression():
    """Windows 10/11 defaults to PowerShell 5.1, where ??, &&, || cause syntax errors."""
    for ps_file in _all_ps1_files():
        content = ps_file.read_text(encoding="utf-8")
        # Strip comment lines before checking operators
        code_lines = [
            line for line in content.splitlines() if not line.lstrip().startswith("#")
        ]
        code = "\n".join(code_lines)

        assert "??" not in code, f"PS 7-only '??' operator found in {ps_file.name}"
        assert " && " not in code, f"PS 7-only '&&' operator found in {ps_file.name}"
        assert " || " not in code, f"PS 7-only '||' operator found in {ps_file.name}"
        assert not re.search(r"(?i)\bInvoke-Expression\b|\biex\b", code), (
            f"Disallowed Invoke-Expression found in {ps_file.name}"
        )
        assert code.count("{") == code.count("}"), f"Unbalanced braces in {ps_file.name}"


def test_no_antivirus_triggering_browser_paths_in_powershell():
    """Browser cache paths stay in pure Python so unsigned .ps1 files do not trigger AV infostealer heuristics."""
    forbidden_fragments = (
        "chrome\\user data",
        "edge\\user data",
        "firefox\\profiles",
    )
    for ps_file in _all_ps1_files():
        lowered = ps_file.read_text(encoding="utf-8").lower()
        for frag in forbidden_fragments:
            assert frag not in lowered, (
                f"AV-sensitive browser path '{frag}' found in {ps_file.name}; keep browser cache scanning in Python."
            )
