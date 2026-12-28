"""Offline deterministic diagnostic & recommendation engine for Windows 10/11.

Produces:
- Quantified health score (0-100)
- Categorized findings (Memory, Disk, Drivers, Processes/Services, Apps)
- Safe, policy-validated ActionProposals ready for Human-in-the-Loop approval
- Rich Aggressive Tweaks marked strictly `advisory_only=True` (NEVER executed)
  with detailed benefits, risks, when-to-consider, when-to-avoid, and manual instructions.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from win_opt_agent.models import (
    ActionProposal,
    ActionType,
    AnalysisResult,
    Category,
    Finding,
    RiskLevel,
    Severity,
    SystemSnapshot,
)
from win_opt_agent.safety import PROTECTED_PROCESSES, PROTECTED_SERVICES, SafetyPolicy

# Curated optional Windows & common third-party services safe to switch from Automatic -> Manual
REVIEWABLE_SERVICES: dict[str, tuple[str, str]] = {
    "fax": (
        "Windows Fax Service",
        "Legacy fax modem support; rarely needed on modern home or office PCs.",
    ),
    "retaildemo": (
        "Retail Demo Service",
        "Store kiosk demonstration mode service; unused on personal PCs.",
    ),
    "mapsbroker": (
        "Downloaded Maps Manager",
        "Background sync for offline Windows Maps; safe on Manual if you do not use Windows Maps.",
    ),
    "xblauthmanager": (
        "Xbox Live Auth Manager",
        "Can start on-demand (Manual) when launching Xbox/Game Pass apps instead of running at boot.",
    ),
    "xblgamesave": (
        "Xbox Live Game Save",
        "Can start on-demand (Manual) when playing Xbox/Microsoft Store games.",
    ),
    "xboxnetapisvc": (
        "Xbox Live Networking Service",
        "Can start on-demand (Manual) when launching Xbox multiplayer games.",
    ),
    "adobeupdateservice": (
        "Adobe Acrobat Update Service",
        "Always-on background updater for Adobe Reader/Acrobat; safe on Manual.",
    ),
    "adobearmservice": (
        "Adobe Acrobat Update Service (ARM)",
        "Background updater for Adobe products; safe on Manual.",
    ),
    "gupdate": (
        "Google Update Service (gupdate)",
        "Background updater; Chrome still updates when opened.",
    ),
    "edgeupdate": (
        "Microsoft Edge Update Service",
        "Background updater; Edge still updates when opened.",
    ),
    "bonjour service": (
        "Apple Bonjour Service",
        "Local network discovery installed with iTunes/Apple software; safe on Manual if unused.",
    ),
}

# Known non-essential startup keywords commonly safe for users to disable at login
REVIEWABLE_STARTUP_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("spotify", "Spotify desktop auto-launch at sign-in slows boot and consumes RAM immediately."),
    ("discord", "Discord auto-launches in the background at sign-in; easily opened manually when needed."),
    ("steam", "Steam client auto-launches at sign-in and uses background RAM/network."),
    ("epicgameslauncher", "Epic Games Launcher starts automatically at login."),
    ("teams", "Microsoft Teams auto-starts at login and typically consumes 250–600 MB of RAM."),
    ("onedrive", "OneDrive starts automatically at sign-in (only disable if you do not rely on continuous sync)."),
    ("adobe", "Adobe background launcher/updater starts automatically at sign-in."),
    ("ccxprocess", "Adobe Creative Cloud helper starts automatically at login."),
    ("ituneshelper", "Apple iTunes helper starts at login even when no Apple device is connected."),
    ("skype", "Skype auto-launches in the background at sign-in."),
    ("cortana", "Legacy Cortana auto-launch entry."),
    ("bingwallpaper", "Bing Wallpaper background app runs at login."),
    ("edgeautolaunch", "Microsoft Edge background pre-launch consumes RAM before you open it."),
    ("utorrent", "Torrent client auto-starts at sign-in and can saturate disk/network."),
    ("qbittorrent", "Torrent client auto-starts at sign-in."),
)

# Common pre-installed Appx bloatware / trialware candidates (never auto-removed; user chooses!)
BLOATWARE_APPX_PATTERNS: dict[str, str] = {
    "king.com.candycrush": "Pre-installed casual game (Candy Crush)",
    "microsoft.bingnews": "Microsoft News (pre-installed feed app)",
    "microsoft.bingweather": "Microsoft Weather (pre-installed feed app)",
    "microsoft.bingfinance": "Microsoft Money/Finance (pre-installed feed app)",
    "microsoft.bingsports": "Microsoft Sports (pre-installed feed app)",
    "microsoft.microsoftsolitairecollection": "Microsoft Solitaire Collection (ad-supported pre-installed game)",
    "clipchamp.clipchamp": "Microsoft Clipchamp video editor (often pre-installed and unused)",
    "microsoft.gethelp": "Microsoft Get Help support app",
    "microsoft.getstarted": "Microsoft Tips / Get Started onboarding app",
    "microsoft.people": "Legacy Windows People app",
    "microsoft.549981c3f5f10": "Legacy Cortana app (deprecated by Microsoft)",
    "spotifyab.spotifymusic": "Pre-installed Spotify stub/app",
    "disney.37853fc22b2ce": "Pre-installed Disney+ shortcut app",
    "bytedancep.tiktok": "Pre-installed TikTok app",
    "mcafee": "Pre-installed McAfee security trialware (Windows Defender is already built in)",
}

# Official OEM / GPU driver portals (NEVER third-party driver boosters)
VENDOR_DRIVER_PORTALS: dict[str, tuple[str, str]] = {
    "dell": ("Dell Command | Update / SupportAssist", "https://www.dell.com/support/home/drivers"),
    "lenovo": ("Lenovo Commercial Vantage / System Update", "https://pcsupport.lenovo.com/"),
    "hp": ("HP Support Assistant", "https://support.hp.com/drivers"),
    "hewlett-packard": ("HP Support Assistant", "https://support.hp.com/drivers"),
    "asus": ("MyASUS / ASUS Driver Hub", "https://www.asus.com/support/download-center/"),
    "acer": ("Acer Care Center / Drivers", "https://www.acer.com/support/drivers-and-manuals"),
    "msi": ("MSI Center / Support", "https://www.msi.com/support/download"),
    "microsoft": ("Windows Update (Surface Drivers)", "https://support.microsoft.com/surface"),
    "nvidia": ("NVIDIA App / Official GeForce Drivers", "https://www.nvidia.com/drivers"),
    "amd": ("AMD Software: Adrenalin Edition", "https://www.amd.com/en/support"),
    "radeon": ("AMD Software: Adrenalin Edition", "https://www.amd.com/en/support"),
    "intel": ("Intel Driver & Support Assistant (DSA)", "https://www.intel.com/content/www/us/en/support/detect.html"),
}


def load_recent_volume_optimizations(
    sessions_root: Path | None,
    *,
    now: datetime | None = None,
) -> dict[str, int]:
    """Scan prior sessions/*/audit.jsonl and return {drive_letter: days_since_last_optimized}."""
    if sessions_root is None or not sessions_root.is_dir():
        return {}
    ref_now = now or datetime.now(timezone.utc)
    recent: dict[str, int] = {}
    for audit_file in sessions_root.glob("*/audit.jsonl"):
        try:
            for line in audit_file.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                if rec.get("action_type") != ActionType.OPTIMIZE_VOLUME.value:
                    continue
                if rec.get("status") != "SUCCESS":
                    continue
                pid = str(rec.get("proposal_id", ""))
                # Matches disk_trim_C or disk_defrag_C
                parts = pid.rsplit("_", 1)
                if len(parts) != 2 or len(parts[1]) != 1:
                    continue
                drive = parts[1].upper()
                ts_raw = str(rec.get("finished_at") or rec.get("started_at") or "")
                if not ts_raw:
                    continue
                dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                days = max(0, (ref_now - dt).days)
                if drive not in recent or days < recent[drive]:
                    recent[drive] = days
        except Exception:
            continue
    return recent


class DeterministicAnalyzer:
    """Evaluates a SystemSnapshot offline and outputs findings, safe proposals, and aggressive advisories."""

    def analyze(
        self,
        snapshot: SystemSnapshot,
        session_id: str | None = None,
        *,
        sessions_root: Path | None = None,
    ) -> AnalysisResult:
        sid = session_id or datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        findings: list[Finding] = []
        raw_proposals: list[ActionProposal] = []
        advisories: list[ActionProposal] = []
        score = 100

        recent_vol_opts = load_recent_volume_optimizations(sessions_root)

        score -= self._analyze_memory(snapshot, findings, raw_proposals)
        score -= self._analyze_disk(
            snapshot, findings, raw_proposals, recent_volume_opts=recent_vol_opts
        )
        score -= self._analyze_drivers(snapshot, findings, raw_proposals)
        score -= self._analyze_processes_services(snapshot, findings, raw_proposals)
        score -= self._analyze_apps(snapshot, findings, raw_proposals)
        self._build_aggressive_advisories(snapshot, advisories)

        # Pass EVERY executable proposal through the hardcoded SafetyPolicy firewall!
        safe_proposals, blocked = SafetyPolicy.filter_proposals(raw_proposals)

        # Ensure every advisory is strictly tagged advisory_only=True
        validated_advisories: list[ActionProposal] = []
        for adv in advisories:
            adv.advisory_only = True
            adv.risk_level = RiskLevel.ADVISORY
            adv.action_type = ActionType.ADVISORY_ONLY
            validated_advisories.append(adv)

        return AnalysisResult(
            session_id=sid,
            health_score=max(0, min(100, score)),
            snapshot=snapshot,
            findings=findings,
            proposals=safe_proposals,
            advisory_tweaks=validated_advisories,
            blocked_proposals=blocked,
        )

    # ------------------------------------------------------------------
    # 1. MEMORY
    # ------------------------------------------------------------------
    def _analyze_memory(
        self,
        snapshot: SystemSnapshot,
        findings: list[Finding],
        proposals: list[ActionProposal],
    ) -> int:
        penalty = 0
        mem = snapshot.memory

        if mem.used_percent >= 85:
            penalty += 18
            findings.append(
                Finding(
                    id="mem_critical_pressure",
                    category=Category.MEMORY,
                    severity=Severity.CRITICAL,
                    title=f"High RAM pressure ({mem.used_percent:.1f}% used)",
                    summary=(
                        f"Only {mem.available_gb:.1f} GB of {mem.total_gb:.1f} GB RAM is free. "
                        "Windows is likely paging active apps to disk, causing stutters and slow tab switching."
                    ),
                    evidence={"used_percent": mem.used_percent, "available_gb": mem.available_gb},
                )
            )
        elif mem.used_percent >= 72:
            penalty += 8
            findings.append(
                Finding(
                    id="mem_elevated_pressure",
                    category=Category.MEMORY,
                    severity=Severity.WARNING,
                    title=f"Elevated RAM usage ({mem.used_percent:.1f}% used)",
                    summary=(
                        f"{mem.available_gb:.1f} GB of {mem.total_gb:.1f} GB RAM is currently available. "
                        "Trimming background apps and startup entries can restore responsiveness."
                    ),
                    evidence={"used_percent": mem.used_percent, "available_gb": mem.available_gb},
                )
            )

        # High RAM non-protected background processes (>600 MB)
        for idx, proc in enumerate(mem.top_processes):
            low = proc.name.lower()
            if low in PROTECTED_PROCESSES:
                continue
            if proc.working_set_mb >= 600:
                proposals.append(
                    ActionProposal(
                        id=f"mem_stop_{idx}_{low}",
                        category=Category.MEMORY,
                        action_type=ActionType.STOP_PROCESS,
                        title=f"Close heavy background app: {proc.name} ({proc.working_set_mb:.0f} MB)",
                        description=(
                            f"Gracefully closes {proc.instance_count} running process(es) of '{proc.name}' "
                            f"currently occupying ~{proc.working_set_mb:.0f} MB of RAM."
                        ),
                        rationale=(
                            f"'{proc.name}' is one of the largest active memory consumers on this desktop. "
                            "Save any open work in this app before approving."
                        ),
                        risk_level=RiskLevel.MEDIUM,
                        estimated_ram_mb=round(proc.working_set_mb, 1),
                        impact_summary=f"~{proc.working_set_mb:.0f} MB RAM reclaimed",
                        requires_admin=False,
                        parameters={"process_name": proc.name},
                        command_preview=f"stop_process.ps1 -ProcessName '{proc.name}'",
                        rollback_preview=f"Relaunch '{proc.name}' from the Start Menu anytime.",
                    )
                )

        # Reviewable Startup entries
        flagged_startups = 0
        for idx, item in enumerate(mem.startup_items):
            haystack = f"{item.name} {item.command}".lower()
            matched_reason = None
            for kw, reason in REVIEWABLE_STARTUP_KEYWORDS:
                if kw in haystack:
                    matched_reason = reason
                    break
            if matched_reason and item.scope in {"HKCU", "HKLM"}:
                flagged_startups += 1
                needs_admin = item.scope == "HKLM"
                proposals.append(
                    ActionProposal(
                        id=f"mem_startup_{idx}",
                        category=Category.MEMORY,
                        action_type=ActionType.DISABLE_STARTUP,
                        title=f"Disable auto-startup: {item.name}",
                        description=f"Removes '{item.name}' from Windows login auto-start ({item.scope} Run key). The app stays installed and can still be opened anytime.",
                        rationale=matched_reason,
                        risk_level=RiskLevel.LOW,
                        estimated_ram_mb=150.0,
                        impact_summary="Faster boot & ~100–250 MB less boot RAM",
                        requires_admin=needs_admin,
                        parameters={
                            "name": item.name,
                            "registry_path": item.registry_path,
                            "scope": item.scope,
                        },
                        command_preview=f"manage_startup.ps1 -Name '{item.name}' -RegistryPath '{item.registry_path}'",
                        rollback_preview=f"Set-ItemProperty -Path '{item.registry_path}' -Name '{item.name}' -Value '<original>'",
                    )
                )

        if flagged_startups >= 3:
            penalty += 7
            findings.append(
                Finding(
                    id="mem_startup_bloat",
                    category=Category.MEMORY,
                    severity=Severity.WARNING,
                    title=f"{flagged_startups} non-essential apps auto-start at sign-in",
                    summary="Auto-starting apps slow down Windows sign-in and consume RAM immediately even when you are not using them.",
                    evidence={"flagged_startup_count": flagged_startups, "total_startup_count": len(mem.startup_items)},
                )
            )

        return penalty

    # ------------------------------------------------------------------
    # 2. DISK
    # ------------------------------------------------------------------
    def _analyze_disk(
        self,
        snapshot: SystemSnapshot,
        findings: list[Finding],
        proposals: list[ActionProposal],
        *,
        recent_volume_opts: dict[str, int] | None = None,
    ) -> int:
        penalty = 0
        disk = snapshot.disk
        recent_map = recent_volume_opts or {}

        for vol in disk.volumes:
            if vol.health_status and vol.health_status.lower() != "healthy":
                penalty += 20
                findings.append(
                    Finding(
                        id=f"disk_health_{vol.drive_letter}",
                        category=Category.DISK,
                        severity=Severity.CRITICAL,
                        title=f"Drive {vol.drive_letter}: reports health status '{vol.health_status}'",
                        summary="Back up important files immediately and run hardware diagnostics from your drive manufacturer.",
                        evidence={"drive": vol.drive_letter, "health_status": vol.health_status, "wear_percent": vol.wear_percent},
                    )
                )
            if vol.free_percent < 12:
                penalty += 15
                findings.append(
                    Finding(
                        id=f"disk_low_space_{vol.drive_letter}",
                        category=Category.DISK,
                        severity=Severity.CRITICAL,
                        title=f"Drive {vol.drive_letter}: critically low on space ({vol.free_gb:.1f} GB / {vol.free_percent:.1f}% free)",
                        summary="SSDs and Windows Update degrade sharply below 10–15% free space. Cleaning temporary caches and stale downloads is strongly recommended.",
                        evidence={"drive": vol.drive_letter, "free_gb": vol.free_gb, "free_percent": vol.free_percent},
                    )
                )
            elif vol.free_percent < 20:
                penalty += 6
                findings.append(
                    Finding(
                        id=f"disk_tight_space_{vol.drive_letter}",
                        category=Category.DISK,
                        severity=Severity.WARNING,
                        title=f"Drive {vol.drive_letter}: running low on space ({vol.free_gb:.1f} GB / {vol.free_percent:.1f}% free)",
                        summary="Keeping at least 15–20% free space preserves SSD write speed and wear-leveling.",
                        evidence={"drive": vol.drive_letter, "free_gb": vol.free_gb, "free_percent": vol.free_percent},
                    )
                )

            # Volume optimization (TRIM for SSD/NVMe, Defrag for HDD)
            # Skip if already optimized within the last 7 days (Windows Event Log or prior session history)
            days_candidates = [
                d for d in (vol.last_optimized_days, recent_map.get(vol.drive_letter.upper()))
                if d is not None
            ]
            days_since_opt = min(days_candidates) if days_candidates else None
            if days_since_opt is not None and days_since_opt < 7:
                continue

            media = vol.media_type.upper()
            if media in {"SSD", "NVME"}:
                proposals.append(
                    ActionProposal(
                        id=f"disk_trim_{vol.drive_letter}",
                        category=Category.DISK,
                        action_type=ActionType.OPTIMIZE_VOLUME,
                        title=f"Run SSD TRIM optimization on drive {vol.drive_letter}:",
                        description=f"Sends TRIM hints to your {vol.media_type} drive so unused blocks stay fast for future writes.",
                        rationale="Safe maintenance operation (recommended roughly weekly) that improves SSD write consistency without touching user files.",
                        risk_level=RiskLevel.LOW,
                        impact_summary="Improves SSD write performance & longevity",
                        requires_admin=True,
                        parameters={"drive_letter": vol.drive_letter, "operation": "ReTrim"},
                        command_preview=f"defrag.exe {vol.drive_letter}: /L",
                        rollback_preview="Non-destructive SSD maintenance; no rollback required.",
                    )
                )
            elif media == "HDD":
                proposals.append(
                    ActionProposal(
                        id=f"disk_defrag_{vol.drive_letter}",
                        category=Category.DISK,
                        action_type=ActionType.OPTIMIZE_VOLUME,
                        title=f"Defragment spinning hard drive {vol.drive_letter}:",
                        description="Consolidates fragmented files on your mechanical HDD to speed up read/write access.",
                        rationale="Mechanical hard drives benefit significantly from periodic defragmentation.",
                        risk_level=RiskLevel.LOW,
                        impact_summary="Faster file access on HDD",
                        requires_admin=True,
                        parameters={"drive_letter": vol.drive_letter, "operation": "Defrag"},
                        command_preview=f"defrag.exe {vol.drive_letter}: /O",
                        rollback_preview="Non-destructive filesystem maintenance; no rollback required.",
                    )
                )

        # Reclaimable disk cache buckets (>= 20 MB)
        total_reclaimable_mb = 0.0
        medium_risk_buckets = {"recycle_bin", "gradle_maven_cache", "nuget_cache"}
        for bucket in disk.reclaimable_buckets:
            if bucket.size_mb < 20.0:
                continue
            total_reclaimable_mb += bucket.size_mb
            risk = RiskLevel.MEDIUM if bucket.target_id in medium_risk_buckets else RiskLevel.LOW
            is_python_target = bucket.target_id not in {
                "windows_update_cache",
                "delivery_optimization",
                "recycle_bin",
                "winsxs_safe",
            }
            cmd_preview = (
                f"python:clean_disk_target('{bucket.target_id}') # {bucket.path}"
                if is_python_target
                else f"native:clean_disk_target('{bucket.target_id}')"
            )
            proposals.append(
                ActionProposal(
                    id=f"disk_clean_{bucket.target_id}",
                    category=Category.DISK,
                    action_type=ActionType.CLEAN_DISK_TARGET,
                    title=f"Clean {bucket.label} ({bucket.size_mb:.0f} MB)",
                    description=bucket.description or f"Clears safe temporary/cache files in {bucket.label}.",
                    rationale=(
                        f"Reclaims ~{bucket.size_mb:.0f} MB across {bucket.file_count} cached/temp files. "
                        "In-use files are automatically skipped."
                    ),
                    risk_level=risk,
                    estimated_disk_mb=round(bucket.size_mb, 1),
                    impact_summary=f"~{bucket.size_mb / 1024:.2f} GB freed" if bucket.size_mb >= 1024 else f"~{bucket.size_mb:.0f} MB freed",
                    requires_admin=bucket.requires_admin,
                    parameters={"target_id": bucket.target_id, "bucket_group": bucket.bucket_group},
                    command_preview=cmd_preview,
                    rollback_preview="Non-destructive cache cleanup; applications regenerate caches automatically.",
                )
            )

        if total_reclaimable_mb >= 1024:
            penalty += 7
            findings.append(
                Finding(
                    id="disk_reclaimable_caches",
                    category=Category.DISK,
                    severity=Severity.WARNING,
                    title=f"{total_reclaimable_mb / 1024:.2f} GB of temporary & cache files can be safely cleaned",
                    summary="Accumulated temp files, Windows Update payloads, GPU shaders, browser caches, and app caches are taking up significant disk space.",
                    evidence={"total_reclaimable_mb": round(total_reclaimable_mb, 1)},
                )
            )

        # Safe WinSxS cleanup (WITHOUT /ResetBase)
        if disk.winsxs_cleanup_recommended or (disk.winsxs_reclaimable_mb and disk.winsxs_reclaimable_mb >= 500):
            est = disk.winsxs_reclaimable_mb or 500.0
            proposals.append(
                ActionProposal(
                    id="disk_clean_winsxs_safe",
                    category=Category.DISK,
                    action_type=ActionType.CLEAN_DISK_TARGET,
                    title=f"Run Safe Windows Component Store Cleanup (WinSxS, ~{est:.0f} MB)",
                    description="Runs official DISM /StartComponentCleanup without /ResetBase to remove superseded system files while keeping updates uninstallable.",
                    rationale="Reclaims old Windows Update backup components safely without locking your system out of uninstalling recent patches.",
                    risk_level=RiskLevel.MEDIUM,
                    estimated_disk_mb=round(est, 1),
                    impact_summary=f"~{est:.0f} MB system disk freed",
                    requires_admin=True,
                    parameters={"target_id": "winsxs_safe"},
                    command_preview="dism.exe /Online /Cleanup-Image /StartComponentCleanup",
                    rollback_preview="Superseded Windows components are cleaned; installed updates remain uninstallable.",
                )
            )

        # Windows Storage Sense (auto-maintains temp & Recycle Bin hygiene)
        if disk.storage_sense_enabled is False:
            proposals.append(
                ActionProposal(
                    id="disk_enable_storage_sense",
                    category=Category.DISK,
                    action_type=ActionType.ENABLE_STORAGE_SENSE,
                    title="Enable Windows Storage Sense (Automatic Temp Cleanup)",
                    description="Turns on Microsoft's built-in Storage Sense to automatically clean old temporary files and 30+ day Recycle Bin items in the background.",
                    rationale="Prevents temporary files and caches from piling back up after this cleanup.",
                    risk_level=RiskLevel.LOW,
                    impact_summary="Keeps disk space clean automatically",
                    requires_admin=False,
                    parameters={"recycle_days": 30},
                    command_preview="winreg:HKCU\\...\\StorageSense\\StoragePolicy (01=1, 04=1, 08=1, 256=30)",
                    rollback_preview="Settings -> System -> Storage -> Storage Sense -> Off",
                )
            )

        # Windows CompactOS NTFS compression (official MS feature, offered when primary drive is tight)
        primary_vol = disk.volumes[0] if disk.volumes else None
        if (
            disk.compact_os_enabled is False
            and primary_vol is not None
            and (primary_vol.free_percent < 30 or primary_vol.free_gb < 100)
        ):
            proposals.append(
                ActionProposal(
                    id="disk_enable_compact_os",
                    category=Category.DISK,
                    action_type=ActionType.ENABLE_COMPACT_OS,
                    title="Enable Windows CompactOS System Compression (~1.5–3.5 GB saved)",
                    description="Uses Microsoft's built-in CompactOS NTFS compression on core Windows system binaries without affecting user files.",
                    rationale="Official Windows space-saving feature ideal for SSDs with tight free space; transparent to apps and fully reversible.",
                    risk_level=RiskLevel.MEDIUM,
                    estimated_disk_mb=2048.0,
                    impact_summary="~1.5–3.5 GB saved on C: · Reversible",
                    requires_admin=True,
                    parameters={"mode": "always"},
                    command_preview="compact.exe /CompactOS:always",
                    rollback_preview="compact.exe /CompactOS:never",
                )
            )

        # Stale Installers (>30 days, >=25 MB in Downloads / Desktop) -> Reversible Recycle Bin
        if disk.stale_installers:
            stale_total_mb = sum(s.size_mb for s in disk.stale_installers)
            findings.append(
                Finding(
                    id="disk_stale_installers",
                    category=Category.DISK,
                    severity=Severity.INFO if stale_total_mb < 1024 else Severity.WARNING,
                    title=f"{len(disk.stale_installers)} stale installer(s)/archive(s) (>30 days old, {stale_total_mb / 1024:.2f} GB)",
                    summary="Old .exe, .msi, .iso, and archive files sitting in Downloads/Desktop can be safely moved to the Recycle Bin from the Disk Saver tab.",
                    evidence={"count": len(disk.stale_installers), "total_mb": round(stale_total_mb, 1)},
                )
            )
            for idx, inst in enumerate(disk.stale_installers[:10]):
                proposals.append(
                    ActionProposal(
                        id=f"disk_recycle_installer_{idx}",
                        category=Category.DISK,
                        action_type=ActionType.RECYCLE_FILES,
                        title=f"Recycle stale file: {inst.name} ({inst.size_mb:.0f} MB, {inst.age_days}d old)",
                        description=f"Moves '{inst.path}' to the Windows Recycle Bin (NOT permanently deleted—can be restored anytime).",
                        rationale=f"Old {inst.extension} installer/archive untouched for {inst.age_days} days.",
                        risk_level=RiskLevel.MEDIUM,
                        estimated_disk_mb=round(inst.size_mb, 1),
                        impact_summary=f"~{inst.size_mb:.0f} MB reclaimed (via Recycle Bin)",
                        requires_admin=False,
                        parameters={"paths": [inst.path], "kind": "stale_installer"},
                        command_preview=f"Win32 SHFileOperationW(RecycleBin) -> '{inst.path}'",
                        rollback_preview="Open Windows Recycle Bin -> right-click file -> Restore.",
                    )
                )

        # Exact SHA-256 Duplicate File Groups -> Reversible Recycle Bin (keeps original!)
        if disk.duplicate_groups:
            dup_total_mb = sum(g.reclaimable_mb for g in disk.duplicate_groups)
            findings.append(
                Finding(
                    id="disk_exact_duplicates",
                    category=Category.DISK,
                    severity=Severity.INFO if dup_total_mb < 500 else Severity.WARNING,
                    title=f"{len(disk.duplicate_groups)} exact duplicate file group(s) found ({dup_total_mb / 1024:.2f} GB reclaimable)",
                    summary="SHA-256 byte-for-byte identical copies were detected in your user folders. Review each group in Disk Saver to move redundant copies safely to the Recycle Bin.",
                    evidence={"groups": len(disk.duplicate_groups), "reclaimable_mb": round(dup_total_mb, 1)},
                )
            )
            for idx, grp in enumerate(disk.duplicate_groups[:10]):
                dup_count = len(grp.duplicate_paths)
                sample_dup = grp.duplicate_paths[0] if grp.duplicate_paths else ""
                proposals.append(
                    ActionProposal(
                        id=f"disk_recycle_dup_{idx}",
                        category=Category.DISK,
                        action_type=ActionType.RECYCLE_FILES,
                        title=f"Recycle {dup_count} exact duplicate(s) ({grp.reclaimable_mb:.0f} MB · SHA256:{grp.sha256[:8]})",
                        description=(
                            f"KEEPS original: {grp.keep_path}. "
                            f"Moves {dup_count} byte-identical copy(ies) (e.g. {sample_dup}) to the Windows Recycle Bin."
                        ),
                        rationale="Verified 100% identical via full SHA-256 hash; original file stays untouched and copies go to Recycle Bin.",
                        risk_level=RiskLevel.MEDIUM,
                        estimated_disk_mb=round(grp.reclaimable_mb, 1),
                        impact_summary=f"~{grp.reclaimable_mb:.0f} MB saved (keeps original)",
                        requires_admin=False,
                        parameters={
                            "paths": list(grp.duplicate_paths),
                            "keep_path": grp.keep_path,
                            "kind": "duplicate_files",
                        },
                        command_preview=f"Win32 SHFileOperationW(RecycleBin) -> {dup_count} duplicate file(s)",
                        rollback_preview="Open Windows Recycle Bin -> select recycled copy -> Restore.",
                    )
                )

        # C:\Windows.old leftover detection (read-only informational finding)
        if disk.windows_old_size_gb >= 1.0:
            penalty += 5
            findings.append(
                Finding(
                    id="disk_windows_old",
                    category=Category.DISK,
                    severity=Severity.WARNING,
                    title=f"Previous Windows installation (C:\\Windows.old) is using {disk.windows_old_size_gb:.1f} GB",
                    summary=(
                        "Left over from a recent Windows feature upgrade. If your PC has been running smoothly and you don't need to roll back "
                        "to the previous Windows version, reclaim it safely via Settings -> System -> Storage -> Temporary files -> Previous Windows installation(s)."
                    ),
                    evidence={"windows_old_size_gb": disk.windows_old_size_gb},
                )
            )

        # Shadow Copies / System Restore storage notice
        if disk.shadow_storage_gb is not None and disk.shadow_storage_gb >= 15.0:
            findings.append(
                Finding(
                    id="disk_shadow_storage",
                    category=Category.DISK,
                    severity=Severity.INFO,
                    title=f"Windows System Restore / Shadow Copies using {disk.shadow_storage_gb:.1f} GB",
                    summary=(
                        "System Protection snapshots are using significant space. You can adjust the max allocation slider safely under "
                        "Start -> 'Create a restore point' -> Configure -> Max Usage (typically 3–5% is plenty)."
                    ),
                    evidence={"shadow_storage_gb": disk.shadow_storage_gb},
                )
            )

        if disk.large_files:
            top_sum = sum(f.size_mb for f in disk.large_files[:10])
            findings.append(
                Finding(
                    id="disk_large_downloads",
                    category=Category.DISK,
                    severity=Severity.INFO,
                    title=f"{len(disk.large_files)} large files (>100 MB) found in Downloads (~{top_sum / 1024:.2f} GB in top 10)",
                    summary="Review old installers, ISOs, or archives in your Downloads folder manually to free extra disk space. The agent never deletes personal files automatically.",
                    evidence={"top_files": [f.model_dump() for f in disk.large_files[:5]]},
                )
            )

        return penalty

    # ------------------------------------------------------------------
    # 3. DRIVERS
    # ------------------------------------------------------------------
    def _analyze_drivers(
        self,
        snapshot: SystemSnapshot,
        findings: list[Finding],
        proposals: list[ActionProposal],
    ) -> int:
        penalty = 0
        drv = snapshot.drivers

        if drv.errored_devices:
            penalty += 15
            names = ", ".join(d.device_name for d in drv.errored_devices[:5])
            findings.append(
                Finding(
                    id="drv_errored_devices",
                    category=Category.DRIVERS,
                    severity=Severity.CRITICAL,
                    title=f"{len(drv.errored_devices)} hardware device(s) reporting Device Manager errors",
                    summary=f"Affected device(s): {names}. Installing pending Windows Update or official OEM drivers typically resolves hardware error codes.",
                    evidence={"devices": [d.model_dump() for d in drv.errored_devices]},
                )
            )

        if drv.pending_wu_drivers:
            penalty += min(12, 4 * len(drv.pending_wu_drivers))
            findings.append(
                Finding(
                    id="drv_wu_pending",
                    category=Category.DRIVERS,
                    severity=Severity.WARNING,
                    title=f"{len(drv.pending_wu_drivers)} official driver update(s) available via Windows Update",
                    summary="Microsoft Windows Update has verified hardware driver updates waiting for this PC. Current drivers will be backed up automatically before any approved update installs.",
                    evidence={"count": len(drv.pending_wu_drivers)},
                )
            )
            for idx, upd in enumerate(drv.pending_wu_drivers):
                proposals.append(
                    ActionProposal(
                        id=f"drv_wu_{idx}",
                        category=Category.DRIVERS,
                        action_type=ActionType.INSTALL_WU_DRIVER,
                        title=f"Install official driver update: {upd.title}",
                        description=(
                            f"Downloads and installs Microsoft-verified driver ({upd.driver_manufacturer or 'Official'} / "
                            f"{upd.driver_class or 'Hardware'}, dated {upd.driver_ver_date or 'latest'}) via Windows Update."
                        ),
                        rationale="Keeping drivers current via official Windows Update fixes stability bugs, security flaws, and hardware performance bottlenecks.",
                        risk_level=RiskLevel.MEDIUM,
                        impact_summary=f"Official WU driver ({upd.size_mb:.1f} MB)" + (" · Reboot may be needed" if upd.reboot_required else ""),
                        requires_admin=True,
                        requires_reboot=upd.reboot_required,
                        parameters={"update_id": upd.update_id, "title": upd.title},
                        command_preview=f"update_wu_drivers.ps1 -UpdateId '{upd.update_id}'",
                        rollback_preview="All third-party drivers are backed up with pnputil before installation; also reversible via Device Manager -> Roll Back Driver.",
                    )
                )

        if drv.outdated_drivers:
            penalty += 5
            portals = self._match_vendor_portals(drv.system_manufacturer, drv.gpu_names)
            portal_text = "; ".join(f"{name} ({url})" for name, url in portals) if portals else "your PC manufacturer's official support page"
            findings.append(
                Finding(
                    id="drv_aged_drivers",
                    category=Category.DRIVERS,
                    severity=Severity.INFO,
                    title=f"{len(drv.outdated_drivers)} hardware driver(s) are more than 2 years old",
                    summary=(
                        f"Older display, network, audio, or chipset drivers were detected. "
                        f"Check official vendor channels if not offered by Windows Update: {portal_text}."
                    ),
                    evidence={
                        "sample_drivers": [d.model_dump() for d in drv.outdated_drivers[:6]],
                        "official_portals": [{"name": n, "url": u} for n, u in portals],
                    },
                )
            )

        return penalty

    @staticmethod
    def _match_vendor_portals(manufacturer: str, gpu_names: list[str]) -> list[tuple[str, str]]:
        matched: list[tuple[str, str]] = []
        seen: set[str] = set()
        haystack = f"{manufacturer} {' '.join(gpu_names)}".lower()
        for key, portal in VENDOR_DRIVER_PORTALS.items():
            if key in haystack and portal[0] not in seen:
                seen.add(portal[0])
                matched.append(portal)
        return matched

    # ------------------------------------------------------------------
    # 4. PROCESSES, SERVICES & SCHEDULED TASKS
    # ------------------------------------------------------------------
    def _analyze_processes_services(
        self,
        snapshot: SystemSnapshot,
        findings: list[Finding],
        proposals: list[ActionProposal],
    ) -> int:
        penalty = 0
        ps = snapshot.processes

        if ps.uptime_hours >= 168:  # 7+ days without full reboot
            penalty += 5
            findings.append(
                Finding(
                    id="proc_long_uptime",
                    category=Category.PROCESSES,
                    severity=Severity.INFO,
                    title=f"PC has not had a full restart in {ps.uptime_hours / 24:.1f} days",
                    summary="Long uptime accumulates kernel/driver memory fragmentation and pending updates (Windows Fast Startup does not perform a full restart; use Start -> Restart).",
                    evidence={"uptime_hours": ps.uptime_hours},
                )
            )

        # Potential handle-leak suspects (>5000 handles on a non-system app)
        leak_suspects = [
            p for p in ps.high_handle_processes
            if p.handles >= 5000 and p.name.lower() not in PROTECTED_PROCESSES
        ]
        if leak_suspects:
            penalty += 5
            findings.append(
                Finding(
                    id="proc_handle_suspects",
                    category=Category.PROCESSES,
                    severity=Severity.WARNING,
                    title=f"{len(leak_suspects)} app(s) holding unusually high OS handle counts",
                    summary=(
                        "Processes with >5,000 handles ("
                        + ", ".join(f"{p.name}: {p.handles}" for p in leak_suspects[:4])
                        + ") can indicate a resource leak; restarting those apps often restores snappiness."
                    ),
                    evidence={"suspects": [p.model_dump() for p in leak_suspects[:5]]},
                )
            )

        # Automatic services matching safe-to-review knowledge base
        flagged_services = 0
        for svc in ps.services:
            low = svc.name.lower()
            if low in PROTECTED_SERVICES:
                continue
            if svc.start_mode.lower() in {"auto", "automatic"} and low in REVIEWABLE_SERVICES:
                flagged_services += 1
                friendly, reason = REVIEWABLE_SERVICES[low]
                proposals.append(
                    ActionProposal(
                        id=f"svc_manual_{low.replace(' ', '_')}",
                        category=Category.PROCESSES,
                        action_type=ActionType.SET_SERVICE_MANUAL,
                        title=f"Set service to Manual startup: {friendly} ({svc.name})",
                        description=f"Changes '{svc.display_name}' from Automatic to Manual so Windows only launches it on-demand.",
                        rationale=reason,
                        risk_level=RiskLevel.LOW,
                        estimated_ram_mb=35.0,
                        impact_summary="Reduces idle background services & boot work",
                        requires_admin=True,
                        parameters={
                            "service_name": svc.name,
                            "target_start_mode": "Manual",
                            "original_start_mode": svc.start_mode,
                        },
                        command_preview=f"manage_service.ps1 -ServiceName '{svc.name}'",
                        rollback_preview=f"Set-Service -Name '{svc.name}' -StartupType Automatic",
                    )
                )

        if flagged_services >= 2:
            penalty += 5
            findings.append(
                Finding(
                    id="proc_redundant_services",
                    category=Category.PROCESSES,
                    severity=Severity.INFO,
                    title=f"{flagged_services} optional background service(s) set to Automatic startup",
                    summary="Switching optional services to Manual (rather than Disabled) lets Windows start them automatically if an app ever needs them.",
                    evidence={"flagged_service_count": flagged_services},
                )
            )

        # Third-party updater scheduled tasks
        updater_keywords = ("update", "updater", "telemetry", "helper", "assistant", "crashhandler")
        task_idx = 0
        for task in ps.scheduled_tasks:
            if task.task_path.lower().startswith("\\microsoft\\windows\\"):
                continue
            combined = f"{task.task_name} {task.execute} {task.author}".lower()
            if any(k in combined for k in updater_keywords):
                proposals.append(
                    ActionProposal(
                        id=f"task_disable_{task_idx}",
                        category=Category.PROCESSES,
                        action_type=ActionType.DISABLE_SCHEDULED_TASK,
                        title=f"Disable background scheduled task: {task.task_name}",
                        description=f"Disables third-party background task '{task.task_path}{task.task_name}' (runs: {task.execute or 'background script'}).",
                        rationale="Third-party updater and telemetry tasks periodically wake the CPU and disk in the background.",
                        risk_level=RiskLevel.LOW,
                        impact_summary="Fewer background CPU/disk wakeups",
                        requires_admin=True,
                        parameters={
                            "task_name": task.task_name,
                            "task_path": task.task_path,
                        },
                        command_preview=f"manage_task.ps1 -TaskName '{task.task_name}' -TaskPath '{task.task_path}'",
                        rollback_preview=f"Enable-ScheduledTask -TaskName '{task.task_name}' -TaskPath '{task.task_path}'",
                    )
                )
                task_idx += 1
                if task_idx >= 8:
                    break

        return penalty

    # ------------------------------------------------------------------
    # 5. INSTALLED APPLICATIONS
    # ------------------------------------------------------------------
    def _analyze_apps(
        self,
        snapshot: SystemSnapshot,
        findings: list[Finding],
        proposals: list[ActionProposal],
    ) -> int:
        penalty = 0
        apps = snapshot.apps

        # Detect pre-installed bloatware Appx candidates
        bloat_count = 0
        for idx, pkg in enumerate(apps.appx_packages):
            low = pkg.name.lower()
            matched_desc = None
            for pattern, desc in BLOATWARE_APPX_PATTERNS.items():
                if pattern in low:
                    matched_desc = desc
                    break
            if matched_desc:
                bloat_count += 1
                proposals.append(
                    ActionProposal(
                        id=f"app_remove_appx_{idx}",
                        category=Category.APPS,
                        action_type=ActionType.UNINSTALL_APP,
                        title=f"Uninstall pre-installed app: {pkg.name}",
                        description=f"{matched_desc}. Cleanly removes the Microsoft Store package for your user profile.",
                        rationale="Removes unused pre-installed clutter and background tile/feed updates. Can be reinstalled anytime from the Microsoft Store.",
                        risk_level=RiskLevel.LOW,
                        estimated_disk_mb=120.0,
                        impact_summary="Removes unused app & background updates",
                        requires_admin=False,
                        parameters={
                            "operation": "uninstall",
                            "source": "Appx",
                            "identifier": pkg.identifier,
                            "app_name": pkg.name,
                        },
                        command_preview=f"manage_app.ps1 -Operation uninstall -Source Appx -Identifier '{pkg.identifier}'",
                        rollback_preview="Reinstall anytime from the Microsoft Store.",
                    )
                )

        if bloat_count > 0:
            penalty += min(6, bloat_count * 2)
            findings.append(
                Finding(
                    id="app_bloatware_candidates",
                    category=Category.APPS,
                    severity=Severity.INFO,
                    title=f"{bloat_count} common pre-installed / trial app(s) detected",
                    summary="Review the list and select only apps you do not use. None will be removed unless you explicitly approve them.",
                    evidence={"bloat_count": bloat_count},
                )
            )

        # Outdated software with official winget upgrades
        if apps.outdated_winget_apps:
            penalty += min(6, len(apps.outdated_winget_apps))
            findings.append(
                Finding(
                    id="app_outdated_winget",
                    category=Category.APPS,
                    severity=Severity.INFO,
                    title=f"{len(apps.outdated_winget_apps)} installed app(s) have official winget updates available",
                    summary="Keeping apps up to date patches security vulnerabilities and memory leaks.",
                    evidence={"count": len(apps.outdated_winget_apps)},
                )
            )
            for idx, upd in enumerate(apps.outdated_winget_apps[:10]):
                proposals.append(
                    ActionProposal(
                        id=f"app_upgrade_{idx}",
                        category=Category.APPS,
                        action_type=ActionType.UPGRADE_APP,
                        title=f"Upgrade app: {upd.name} ({upd.installed_version} -> {upd.available_version})",
                        description=f"Updates '{upd.name}' silently using the official Windows Package Manager (winget).",
                        rationale="Latest app releases include stability, security, and performance improvements.",
                        risk_level=RiskLevel.LOW,
                        impact_summary=f"Updates {upd.installed_version} -> {upd.available_version}",
                        requires_admin=False,
                        parameters={
                            "operation": "upgrade",
                            "source": "Winget",
                            "identifier": upd.winget_id,
                            "app_name": upd.name,
                        },
                        command_preview=f"manage_app.ps1 -Operation upgrade -Source Winget -Identifier '{upd.winget_id}'",
                        rollback_preview="Reinstall a prior version from the vendor if needed.",
                    )
                )

        return penalty

    # ------------------------------------------------------------------
    # 6. AGGRESSIVE TWEAKS (ADVISORY ONLY — NEVER AUTO-EXECUTED!)
    # ------------------------------------------------------------------
    def _build_aggressive_advisories(
        self, snapshot: SystemSnapshot, advisories: list[ActionProposal]
    ) -> None:
        disk = snapshot.disk
        sys_info = snapshot.system
        drv = snapshot.drivers

        # 1. Disable Windows Hibernation (tailored to actual hiberfil.sys size)
        hiber_gb = disk.hiberfil_size_gb or round(snapshot.memory.total_gb * 0.4, 1)
        advisories.append(
            ActionProposal(
                id="adv_disable_hibernation",
                category=Category.AGGRESSIVE,
                action_type=ActionType.ADVISORY_ONLY,
                title=f"Disable Windows Hibernation (Potential ~{hiber_gb:.1f} GB Disk Reclaimed)",
                description=(
                    "Removes C:\\hiberfil.sys by turning off Windows Hibernation. "
                    "Shown for educational & manual review only—win-opt-agent will NEVER execute this automatically."
                ),
                rationale="Hibernation reserves a large hidden file on C: (typically ~40% of total RAM).",
                risk_level=RiskLevel.ADVISORY,
                advisory_only=True,
                estimated_disk_mb=round(hiber_gb * 1024, 1),
                impact_summary=f"Advisory only · Would free ~{hiber_gb:.1f} GB on C:",
                benefits=[
                    f"Immediately reclaims roughly {hiber_gb:.1f} GB of space on your C: drive.",
                    "Eliminates periodic large hibernation writes to SSD flash cells.",
                    "Forces true clean kernel shutdowns instead of hybrid Fast Startup states, which can actually prevent stale driver glitches.",
                ],
                risks=[
                    "Disables Windows Hibernate mode completely (you can no longer save open RAM state to disk on zero power).",
                    "Disables Windows Fast Startup, which may add 3–8 seconds to cold boot time on slower drives.",
                    "On laptops, critical-battery auto-hibernate will no longer protect unsaved work if the battery drains completely."
                    + (" (Your PC was detected as a laptop—exercise extra caution!)" if sys_info.is_laptop else ""),
                ],
                when_to_consider="Desktop PCs with a fast NVMe SSD that rarely lose power and need extra C: drive space.",
                when_to_avoid="Laptops, or anyone who relies on Hibernate or Fast Startup.",
                manual_instructions=(
                    "Open PowerShell as Administrator and run:\n"
                    "  powercfg /h off\n"
                    "To undo later at any time:\n"
                    "  powercfg /h on"
                ),
            )
        )

        # 2. DISM /StartComponentCleanup /ResetBase
        winsxs_note = (
            f" (~{disk.winsxs_reclaimable_mb:.0f} MB+ detected)"
            if disk.winsxs_reclaimable_mb
            else ""
        )
        advisories.append(
            ActionProposal(
                id="adv_dism_resetbase",
                category=Category.AGGRESSIVE,
                action_type=ActionType.ADVISORY_ONLY,
                title=f"Permanent WinSxS Component Store Purge (DISM /ResetBase){winsxs_note}",
                description=(
                    "Permanently removes all superseded Windows Update backup files from C:\\Windows\\WinSxS. "
                    "Advisory only—never auto-executed because it is irreversible."
                ),
                rationale="Goes further than safe DISM cleanup by removing rollback packages for already-installed Windows Updates.",
                risk_level=RiskLevel.ADVISORY,
                advisory_only=True,
                impact_summary="Advisory only · Can reclaim 1–5 GB of system storage",
                benefits=[
                    "Reclaims maximum possible disk space from old Windows Update rollbacks inside WinSxS.",
                    "Keeps the Windows Component Store lean on smaller 128–256 GB SSDs.",
                ],
                risks=[
                    "IRREVERSIBLE: All currently installed Windows Updates become permanent and can NO LONGER be uninstalled.",
                    "If a recent Windows Update is causing crashes or driver bugs, you will lose the ability to roll back that patch.",
                    "Can take 10–30 minutes of heavy disk/CPU activity to complete.",
                ],
                when_to_consider="Only when your PC has been completely stable for 2+ weeks after recent Windows Updates AND you urgently need C: drive space.",
                when_to_avoid="Right after installing Patch Tuesday updates, or if you are troubleshooting recent system instability.",
                manual_instructions=(
                    "Open PowerShell as Administrator and run:\n"
                    "  dism /Online /Cleanup-Image /StartComponentCleanup /ResetBase\n"
                    "Note: This action cannot be undone."
                ),
            )
        )

        # 3. Telemetry & Diagnostics Reduction (DiagTrack)
        advisories.append(
            ActionProposal(
                id="adv_telemetry_diagtrack",
                category=Category.AGGRESSIVE,
                action_type=ActionType.ADVISORY_ONLY,
                title="Reduce Windows Connected User Experiences & Telemetry (DiagTrack)",
                description=(
                    "Disables the Windows Diagnostics Tracking service (DiagTrack) and sets diagnostic data to the minimum allowed level. "
                    "Advisory only—never auto-executed."
                ),
                rationale="Reduces periodic background telemetry uploads and diagnostic event processing.",
                risk_level=RiskLevel.ADVISORY,
                advisory_only=True,
                impact_summary="Advisory only · Slightly lower background network & disk I/O",
                benefits=[
                    "Reduces background diagnostic data collection and periodic telemetry uploads to Microsoft.",
                    "Eliminates minor periodic disk writes and CPU wakeups from telemetry runners.",
                ],
                risks=[
                    "Breaks Windows Insider Preview flighting and Feedback Hub diagnostics.",
                    "May disable some automated Microsoft Store / Windows Update compatibility telemetry signals.",
                    "Major Windows Feature Updates frequently reset DiagTrack back to Automatic.",
                ],
                when_to_consider="Privacy-conscious users on standard (non-Insider) Windows releases who prefer minimal background reporting.",
                when_to_avoid="Windows Insider machines, corporate/managed devices, or users relying on Feedback Hub troubleshooting.",
                manual_instructions=(
                    "Safer GUI method: Settings -> Privacy & security -> Diagnostics & feedback -> turn off 'Send optional diagnostic data'.\n"
                    "Advanced PowerShell (Administrator):\n"
                    "  Stop-Service DiagTrack; Set-Service DiagTrack -StartupType Disabled\n"
                    "To undo:\n"
                    "  Set-Service DiagTrack -StartupType Automatic; Start-Service DiagTrack"
                ),
            )
        )

        # 4. SysMain (Superfetch) Tuning
        advisories.append(
            ActionProposal(
                id="adv_disable_sysmain",
                category=Category.AGGRESSIVE,
                action_type=ActionType.ADVISORY_ONLY,
                title="Disable SysMain (Superfetch) Memory Pre-Caching",
                description=(
                    "Stops Windows from pre-loading frequently used apps into standby RAM in the background. "
                    "Advisory only—never auto-executed."
                ),
                rationale="On some SSD/NVMe machines or gaming rigs, aggressive SysMain pre-fetching can cause brief disk/RAM spikes.",
                risk_level=RiskLevel.ADVISORY,
                advisory_only=True,
                impact_summary="Advisory only · Reduces background pre-fetch disk & RAM churn",
                benefits=[
                    "Can resolve mysterious 100% disk spikes caused by Service Host: SysMain.",
                    "Reduces background standby RAM churn on gaming or workstation workloads that prefer clean memory.",
                ],
                risks=[
                    "Frequently used desktop apps may launch 0.5–2 seconds slower on cold starts because they are no longer pre-cached.",
                    "On modern healthy SSDs, Windows normally manages standby RAM efficiently and drops it instantly when apps need memory—so gains are often modest.",
                ],
                when_to_consider="If Task Manager shows 'Service Host: SysMain' causing sustained high disk or CPU usage.",
                when_to_avoid="If your PC uses a mechanical HDD (SysMain significantly speeds up HDD boot/app launch) or shows no SysMain overhead.",
                manual_instructions=(
                    "Open PowerShell as Administrator:\n"
                    "  Stop-Service SysMain; Set-Service SysMain -StartupType Disabled\n"
                    "To undo:\n"
                    "  Set-Service SysMain -StartupType Automatic; Start-Service SysMain"
                ),
            )
        )

        # 5. Power Plan & Visual Effects Performance Tuning
        advisories.append(
            ActionProposal(
                id="adv_power_and_visuals",
                category=Category.AGGRESSIVE,
                action_type=ActionType.ADVISORY_ONLY,
                title="High / Ultimate Performance Power Plan & Windows Visual Effects Reduction",
                description=(
                    "Switches Windows out of Balanced power scaling and disables window animations/transparency effects. "
                    "Advisory only—never auto-executed."
                ),
                rationale="Eliminates CPU frequency ramp-up latency and DWM desktop compositing animations.",
                risk_level=RiskLevel.ADVISORY,
                advisory_only=True,
                impact_summary="Advisory only · Snappier UI & lower CPU latency (higher power draw)",
                benefits=[
                    "Eliminates micro-stutters from CPU core parking in latency-sensitive tasks (audio production, gaming, compilation).",
                    "Turning off transparency and animations makes window switching feel instantly snappy, especially on integrated graphics.",
                ],
                risks=[
                    "Significantly increases idle electricity usage, fan noise, and CPU temperatures.",
                    "Can reduce laptop battery life by 25–45%."
                    + (" (Your PC is a laptop—only use High Performance while plugged into AC power!)" if sys_info.is_laptop else ""),
                    "Modern CPUs (Intel 12th–14th gen / AMD Ryzen) often boost higher under Balanced mode because idle cores stay cooler.",
                ],
                when_to_consider="Plugged-in desktops doing real-time audio/gaming, or older PCs with slow integrated GPUs.",
                when_to_avoid="Laptops running on battery, or quiet/cool home PCs that already perform well on Balanced.",
                manual_instructions=(
                    "Visual Effects (safe GUI): Press Win+R -> type 'SystemPropertiesPerformance' -> select 'Adjust for best performance' (optionally re-tick 'Smooth edges of screen fonts').\n"
                    "Power Plan: Control Panel -> Power Options -> choose 'High performance' (or keep 'Balanced' on laptops)."
                ),
            )
        )

        # 6. BIOS / UEFI & GPU Clean Driver Update
        portals = self._match_vendor_portals(drv.system_manufacturer, drv.gpu_names)
        portal_lines = "\n".join(f"  - {name}: {url}" for name, url in portals) or "  - Check your PC/motherboard manufacturer's official support website."
        advisories.append(
            ActionProposal(
                id="adv_bios_and_gpu_firmware",
                category=Category.AGGRESSIVE,
                action_type=ActionType.ADVISORY_ONLY,
                title=f"Manual BIOS/UEFI Firmware & Official GPU Suite Update ({drv.system_manufacturer or 'OEM'})",
                description=(
                    f"Current BIOS: {drv.bios_version or 'Unknown'} (dated {drv.bios_date or 'Unknown'}). "
                    "Firmware/BIOS flashes and full GPU suite upgrades must ALWAYS be performed manually via official vendor tools."
                ),
                rationale="BIOS and GPU driver suites often deliver critical security patches, RAM compatibility fixes, and gaming/video acceleration updates not distributed through standard Windows Update.",
                risk_level=RiskLevel.ADVISORY,
                advisory_only=True,
                impact_summary="Advisory only · Major stability/GPU gains · High flash risk if power fails",
                benefits=[
                    "Fixes CPU microcode vulnerabilities, sleep/wake bugs, USB disconnects, and memory stability issues.",
                    "Official NVIDIA/AMD/Intel GPU packages deliver newer graphics/video optimizations than generic Windows Update drivers.",
                ],
                risks=[
                    "A power loss or forced reboot during a BIOS/UEFI update can permanently brick the motherboard.",
                    "BIOS updates reset custom BIOS/XMP/BitLocker settings—make sure you have your BitLocker recovery key backed up in your Microsoft Account first!",
                    "Brand-new GPU drivers occasionally introduce regressions in specific games or multi-monitor setups.",
                ],
                when_to_consider="If your BIOS is >1–2 years old, you experience hardware/sleep crashes, or you want the latest GPU features—AND you have stable power (UPS or >50% laptop battery + AC adapter).",
                when_to_avoid="During thunderstorms/unstable power, or if you do not have your BitLocker recovery key backed up.",
                manual_instructions=(
                    "1. Verify your BitLocker recovery key is saved at https://account.microsoft.com/devices/recoverykey.\n"
                    "2. Plug into AC power (do not update BIOS on battery alone).\n"
                    "3. Use ONLY official vendor tools:\n"
                    f"{portal_lines}"
                ),
            )
        )
