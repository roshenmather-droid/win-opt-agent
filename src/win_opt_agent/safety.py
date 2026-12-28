"""Hardcoded safety firewall for win-opt-agent.

Every ActionProposal — whether from deterministic rules or Gemini — MUST pass
SafetyPolicy.validate_proposal() before it can be shown for execution or executed.
Advisory/aggressive tweaks are structurally blocked from execution.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from win_opt_agent.models import ActionProposal, ActionType, RiskLevel

# Processes that must NEVER be stopped or killed under any circumstances.
PROTECTED_PROCESSES: frozenset[str] = frozenset(
    p.lower()
    for p in {
        "system",
        "idle",
        "registry",
        "smss",
        "csrss",
        "wininit",
        "winlogon",
        "services",
        "lsass",
        "lsaiso",
        "svchost",
        "dwm",
        "explorer",
        "fontdrvhost",
        "sihost",
        "taskhostw",
        "ctfmon",
        "memory compression",
        "msmpeng",
        "mpdefendercoreservice",
        "nissrv",
        "securityhealthservice",
        "securityhealthsystray",
        "audiodg",
        "conhost",
        "runtimebroker",
        "searchindexer",
        "spoolsv",
        "wlanext",
        "wudfhost",
        "python",
        "python3",
        "powershell",
        "pwsh",
    }
)

# Core Windows OS, networking, security, and update services that must NEVER be disabled.
PROTECTED_SERVICES: frozenset[str] = frozenset(
    s.lower()
    for s in {
        "rpcss",
        "rpceptmapper",
        "dcomlaunch",
        "lsm",
        "samss",
        "eventlog",
        "plugplay",
        "power",
        "profsvc",
        "schedule",
        "systemeventsbroker",
        "timebrokersvc",
        "usermgr",
        "dhcp",
        "dnscache",
        "nlasvc",
        "nsi",
        "netprofm",
        "wlansvc",
        "lanmanworkstation",
        "lanmanserver",
        "bfe",
        "mpssvc",
        "windefend",
        "wdnissvc",
        "securityhealthservice",
        "cryptsvc",
        "wuauserv",
        "bits",
        "trustedinstaller",
        "msiserver",
        "vss",
        "swprv",
        "audiosrv",
        "audioendpointbuilder",
        "themes",
        "uxsms",
        "winmgmt",
        "w32time",
        "gpsvc",
        "vaultsvc",
        "keyiso",
        "staterepository",
        "coremessagingregistrar",
        "appinfo",
        "brokerinfrastructure",
    }
)

# Whitelisted disk cleanup targets supported natively in Python or via safe OS binaries.
ALLOWED_DISK_TARGETS: frozenset[str] = frozenset(
    {
        # Windows system & OS caches
        "user_temp",
        "windows_temp",
        "windows_update_cache",
        "delivery_optimization",
        "windows_upgrade_logs",
        "wer_reports",
        "crash_dumps",
        "thumbnail_cache",
        "directx_shader_cache",
        "defender_scan_logs",
        "recycle_bin",
        "winsxs_safe",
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

# Protected system directories that RECYCLE_FILES must NEVER touch.
RECYCLE_FORBIDDEN_DIRS = (
    "\\windows\\",
    "\\program files",
    "\\programdata\\",
    "\\system volume information",
    "\\$recycle.bin",
    "\\appdata\\",
    "/etc/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "..",
)

# Critical system/binary extensions that RECYCLE_FILES must NEVER touch.
RECYCLE_FORBIDDEN_EXTS: frozenset[str] = frozenset(
    {".sys", ".dll", ".drv", ".efi", ".reg", ".lnk", ".ini", ".dat", ".db", ".sqlite", ".mui"}
)

# Protected system apps that must NEVER be proposed for uninstallation.
PROTECTED_APPS: frozenset[str] = frozenset(
    a.lower()
    for a in {
        "microsoft.windowsstore",
        "microsoft.desktopappinstaller",
        "microsoft.vclibs",
        "microsoft.ui.xaml",
        "microsoft.net.native",
        "microsoft.windows.shellexperiencehost",
        "microsoft.windows.startmenuexperiencehost",
        "microsoft.windows.sechealthui",
        "microsoft.windowsterminal",
        "microsoft.windowsnotepad",
        "windows defender",
        "microsoft edge webview2",
        "microsoft visual c++",
    }
)

# Disallowed shell injection metacharacters in any parameter value.
DANGEROUS_PARAM_PATTERN = re.compile(r"[;&|`$<>]|\$\(|\r|\n|\x00")

# Forbidden filesystem fragments (if any custom path ever appears).
FORBIDDEN_PATH_FRAGMENTS = (
    "\\windows\\system32",
    "\\windows\\syswow64",
    "\\program files",
    "\\users\\default",
    "\\documents",
    "\\desktop",
    "\\pictures",
    "\\videos",
    "\\music",
    "..",
)


@dataclass(frozen=True)
class PolicyVerdict:
    allowed: bool
    reason: str = ""


class SafetyPolicy:
    """Enforces immutable safety invariants across proposals and execution."""

    @classmethod
    def validate_proposal(
        cls,
        proposal: ActionProposal,
        *,
        for_execution: bool = False,
    ) -> PolicyVerdict:
        # 1. Advisory / aggressive tweaks can NEVER be executed.
        if proposal.advisory_only or proposal.risk_level == RiskLevel.ADVISORY or proposal.action_type == ActionType.ADVISORY_ONLY:
            if for_execution:
                return PolicyVerdict(
                    allowed=False,
                    reason="Aggressive/advisory tweaks are read-only and structurally blocked from automated execution.",
                )
            return PolicyVerdict(allowed=True)

        # 2. Check all string parameters for command injection or unsafe characters.
        for key, value in proposal.parameters.items():
            if isinstance(value, str):
                if DANGEROUS_PARAM_PATTERN.search(value):
                    return PolicyVerdict(
                        allowed=False,
                        reason=f"Parameter '{key}' contains disallowed shell metacharacters.",
                    )
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str) and DANGEROUS_PARAM_PATTERN.search(item):
                        return PolicyVerdict(
                            allowed=False,
                            reason=f"List item in parameter '{key}' contains disallowed shell metacharacters.",
                        )

        # 3. Action-specific strict checks.
        atype = proposal.action_type
        params = proposal.parameters

        if atype == ActionType.CLEAN_DISK_TARGET:
            target = str(params.get("target_id", "")).strip()
            if target not in ALLOWED_DISK_TARGETS:
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Disk cleanup target '{target}' is not in the safe whitelist.",
                )
            # Ensure no forbidden path override slipped in
            path_val = str(params.get("path", "")).lower()
            if path_val and any(frag in path_val for frag in FORBIDDEN_PATH_FRAGMENTS):
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Path '{path_val}' touches a protected Windows or user directory.",
                )

        elif atype == ActionType.OPTIMIZE_VOLUME:
            drive = str(params.get("drive_letter", "")).strip().upper()
            if not re.fullmatch(r"[A-Z]", drive):
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Invalid drive letter '{drive}'.",
                )

        elif atype == ActionType.RECYCLE_FILES:
            paths = params.get("paths")
            if not isinstance(paths, list) or not paths or len(paths) > 50:
                return PolicyVerdict(
                    allowed=False,
                    reason="RECYCLE_FILES requires a non-empty list of up to 50 file paths.",
                )
            for raw_p in paths:
                p_str = str(raw_p).strip()
                norm_win = p_str.replace("/", "\\").lower()
                # Reject drive roots (e.g. C:\ or /) and relative/traversal paths
                if len(p_str) <= 3 or re.fullmatch(r"[a-z]:\\?", norm_win):
                    return PolicyVerdict(
                        allowed=False,
                        reason=f"Refusing to recycle root or invalid path '{p_str}'.",
                    )
                if any(frag in norm_win or frag in p_str.lower() for frag in RECYCLE_FORBIDDEN_DIRS):
                    return PolicyVerdict(
                        allowed=False,
                        reason=f"Refusing to recycle file in protected system directory: '{p_str}'.",
                    )
                dot_idx = p_str.rfind(".")
                ext = p_str[dot_idx:].lower() if dot_idx != -1 else ""
                if ext in RECYCLE_FORBIDDEN_EXTS:
                    return PolicyVerdict(
                        allowed=False,
                        reason=f"Refusing to recycle protected system/binary extension '{ext}'.",
                    )

        elif atype == ActionType.ENABLE_COMPACT_OS:
            mode = str(params.get("mode", "always")).strip().lower()
            if mode != "always":
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Unsupported CompactOS mode '{mode}'.",
                )

        elif atype == ActionType.ENABLE_STORAGE_SENSE:
            # Official HKCU Storage Sense enablement is always safe & reversible
            pass

        elif atype == ActionType.STOP_PROCESS:
            proc_name = str(params.get("process_name", "")).strip().lower()
            if proc_name.endswith(".exe"):
                proc_name = proc_name[:-4]
            if not proc_name or proc_name in PROTECTED_PROCESSES:
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Process '{proc_name}' is protected and cannot be terminated.",
                )

        elif atype == ActionType.SET_SERVICE_MANUAL:
            svc_name = str(params.get("service_name", "")).strip().lower()
            if not svc_name or svc_name in PROTECTED_SERVICES:
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Service '{svc_name}' is a protected core Windows service.",
                )
            # Only allow switching to Manual (never Disabled by default via agent)
            target_mode = str(params.get("target_start_mode", "Manual")).strip()
            if target_mode != "Manual":
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Automated service changes are restricted to 'Manual' startup mode (got '{target_mode}').",
                )

        elif atype == ActionType.DISABLE_STARTUP:
            name = str(params.get("name", "")).strip()
            scope = str(params.get("scope", "")).strip()
            if not name or scope not in {"HKCU", "HKLM"}:
                return PolicyVerdict(
                    allowed=False,
                    reason="Startup disable requires a valid entry name and HKCU/HKLM scope.",
                )
            lowered = name.lower()
            if any(p in lowered for p in ("defender", "securityhealth", "antivirus", "windows security")):
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Startup entry '{name}' appears security-critical and is protected.",
                )

        elif atype == ActionType.DISABLE_SCHEDULED_TASK:
            task_path = str(params.get("task_path", "")).strip()
            task_name = str(params.get("task_name", "")).strip()
            if not task_name:
                return PolicyVerdict(allowed=False, reason="Scheduled task name is required.")
            if task_path.lower().startswith("\\microsoft\\windows\\"):
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Core Microsoft Windows scheduled task '{task_path}{task_name}' is protected.",
                )

        elif atype == ActionType.INSTALL_WU_DRIVER:
            update_id = str(params.get("update_id", "")).strip()
            if not re.fullmatch(r"[0-9a-fA-F\-]{8,64}", update_id):
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Invalid Windows Update ID '{update_id}'. Only official Windows Update IDs are allowed.",
                )

        elif atype in {ActionType.UNINSTALL_APP, ActionType.UPGRADE_APP}:
            identifier = str(params.get("identifier", "")).strip()
            app_name = str(params.get("app_name", "")).strip().lower()
            source = str(params.get("source", "")).strip()
            if not identifier or source not in {"Appx", "Winget"}:
                return PolicyVerdict(
                    allowed=False,
                    reason="App actions require a valid Appx or Winget identifier.",
                )
            lowered_id = identifier.lower()
            if any(p in lowered_id or p in app_name for p in PROTECTED_APPS):
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Application '{identifier}' is a protected Windows component.",
                )

        return PolicyVerdict(allowed=True)

    @classmethod
    def filter_proposals(
        cls, proposals: list[ActionProposal]
    ) -> tuple[list[ActionProposal], list[dict[str, str]]]:
        """Split proposals into safe proposals and policy-blocked records."""
        safe: list[ActionProposal] = []
        blocked: list[dict[str, str]] = []
        for prop in proposals:
            verdict = cls.validate_proposal(prop, for_execution=False)
            if verdict.allowed:
                safe.append(prop)
            else:
                blocked.append(
                    {
                        "proposal_id": prop.id,
                        "title": prop.title,
                        "reason": verdict.reason,
                    }
                )
        return safe, blocked
