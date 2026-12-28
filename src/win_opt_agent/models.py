"""Typed data models for win-opt-agent telemetry, analysis, HITL approval, and execution."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Category(str, Enum):
    MEMORY = "memory"
    DISK = "disk"
    DRIVERS = "drivers"
    PROCESSES = "processes"
    APPS = "apps"
    AGGRESSIVE = "aggressive"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    ADVISORY = "ADVISORY"


class Severity(str, Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    SKIPPED = "SKIPPED"
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"
    ADVISORY_ONLY = "ADVISORY_ONLY"


class ActionType(str, Enum):
    CLEAN_DISK_TARGET = "clean_disk_target"
    OPTIMIZE_VOLUME = "optimize_volume"
    RECYCLE_FILES = "recycle_files"
    ENABLE_STORAGE_SENSE = "enable_storage_sense"
    ENABLE_COMPACT_OS = "enable_compact_os"
    STOP_PROCESS = "stop_process"
    DISABLE_STARTUP = "disable_startup"
    SET_SERVICE_MANUAL = "set_service_manual"
    DISABLE_SCHEDULED_TASK = "disable_scheduled_task"
    INSTALL_WU_DRIVER = "install_wu_driver"
    UNINSTALL_APP = "uninstall_app"
    UPGRADE_APP = "upgrade_app"
    ADVISORY_ONLY = "advisory_only"


# ---------------------------------------------------------------------------
# Telemetry Models (Read-Only Probe Outputs)
# ---------------------------------------------------------------------------

class ProcessGroupMetric(BaseModel):
    name: str
    instance_count: int = 1
    working_set_mb: float = 0.0
    private_mb: float = 0.0
    cpu_seconds: float = 0.0
    handles: int = 0
    company: str = ""
    path: str = ""


class StartupItem(BaseModel):
    name: str
    command: str
    location: str
    registry_path: str = ""
    scope: str = "HKCU"  # HKCU | HKLM | Folder | Task
    publisher: str = ""


class MemoryTelemetry(BaseModel):
    total_gb: float = 0.0
    available_gb: float = 0.0
    used_percent: float = 0.0
    pagefile_allocated_mb: float = 0.0
    pagefile_used_mb: float = 0.0
    memory_compression_enabled: bool | None = None
    sysmain_running: bool | None = None
    ram_modules: list[dict[str, Any]] = Field(default_factory=list)
    top_processes: list[ProcessGroupMetric] = Field(default_factory=list)
    startup_items: list[StartupItem] = Field(default_factory=list)


class VolumeInfo(BaseModel):
    drive_letter: str
    label: str = ""
    file_system: str = "NTFS"
    size_gb: float = 0.0
    free_gb: float = 0.0
    free_percent: float = 0.0
    media_type: str = "Unknown"  # SSD | HDD | NVMe | Unknown
    health_status: str = "Healthy"
    wear_percent: int | None = None
    temperature_c: int | None = None
    last_optimized_days: int | None = None


class ReclaimableBucket(BaseModel):
    target_id: str
    label: str
    path: str = ""
    size_mb: float = 0.0
    file_count: int = 0
    requires_admin: bool = False
    description: str = ""
    bucket_group: str = "system"  # system | browser | apps | developer


class LargeFileEntry(BaseModel):
    path: str
    size_mb: float
    last_modified: str = ""


class FolderUsageEntry(BaseModel):
    path: str
    label: str
    size_mb: float = 0.0
    file_count: int = 0
    drive_letter: str = "C"
    category: str = "user"  # user | system | apps


class StaleInstallerEntry(BaseModel):
    path: str
    name: str
    size_mb: float
    age_days: int
    last_modified: str = ""
    extension: str = ""


class DuplicateFileGroup(BaseModel):
    sha256: str
    size_mb: float
    keep_path: str
    duplicate_paths: list[str] = Field(default_factory=list)
    reclaimable_mb: float = 0.0


class DiskTelemetry(BaseModel):
    volumes: list[VolumeInfo] = Field(default_factory=list)
    trim_enabled: bool | None = None
    compact_os_enabled: bool | None = None
    storage_sense_enabled: bool | None = None
    hiberfil_size_gb: float = 0.0
    windows_old_size_gb: float = 0.0
    shadow_storage_gb: float | None = None
    winsxs_reclaimable_mb: float | None = None
    winsxs_cleanup_recommended: bool = False
    reclaimable_buckets: list[ReclaimableBucket] = Field(default_factory=list)
    large_files: list[LargeFileEntry] = Field(default_factory=list)
    top_folders: list[FolderUsageEntry] = Field(default_factory=list)
    stale_installers: list[StaleInstallerEntry] = Field(default_factory=list)
    duplicate_groups: list[DuplicateFileGroup] = Field(default_factory=list)


class DriverEntry(BaseModel):
    device_name: str
    device_class: str = ""
    manufacturer: str = ""
    driver_version: str = ""
    driver_date: str = ""
    age_days: int | None = None
    is_signed: bool = True
    problem_code: int = 0
    status: str = "OK"
    inf_name: str = ""


class PendingDriverUpdate(BaseModel):
    update_id: str
    title: str
    driver_class: str = ""
    driver_manufacturer: str = ""
    driver_model: str = ""
    driver_ver_date: str = ""
    size_mb: float = 0.0
    reboot_required: bool = False


class DriverTelemetry(BaseModel):
    system_manufacturer: str = ""
    system_model: str = ""
    gpu_names: list[str] = Field(default_factory=list)
    bios_version: str = ""
    bios_date: str = ""
    errored_devices: list[DriverEntry] = Field(default_factory=list)
    outdated_drivers: list[DriverEntry] = Field(default_factory=list)
    total_signed_drivers: int = 0
    pending_wu_drivers: list[PendingDriverUpdate] = Field(default_factory=list)
    wu_query_error: str | None = None


class ServiceEntry(BaseModel):
    name: str
    display_name: str
    state: str = "Stopped"
    start_mode: str = "Manual"
    path_name: str = ""
    description: str = ""


class ScheduledTaskEntry(BaseModel):
    task_name: str
    task_path: str
    state: str = "Ready"
    author: str = ""
    execute: str = ""
    description: str = ""


class ProcessServiceTelemetry(BaseModel):
    total_process_count: int = 0
    uptime_hours: float = 0.0
    top_cpu_processes: list[ProcessGroupMetric] = Field(default_factory=list)
    high_handle_processes: list[ProcessGroupMetric] = Field(default_factory=list)
    services: list[ServiceEntry] = Field(default_factory=list)
    scheduled_tasks: list[ScheduledTaskEntry] = Field(default_factory=list)


class InstalledApp(BaseModel):
    name: str
    publisher: str = ""
    version: str = ""
    estimated_size_mb: float = 0.0
    install_date: str = ""
    source: str = "Win32"  # Win32 | Appx | Winget
    identifier: str = ""  # Winget ID, Appx PackageFullName, or Registry Key
    uninstall_string: str = ""


class OutdatedApp(BaseModel):
    name: str
    winget_id: str
    installed_version: str
    available_version: str


class AppTelemetry(BaseModel):
    win32_apps: list[InstalledApp] = Field(default_factory=list)
    appx_packages: list[InstalledApp] = Field(default_factory=list)
    outdated_winget_apps: list[OutdatedApp] = Field(default_factory=list)
    winget_available: bool = False


class SystemInfo(BaseModel):
    hostname: str = "UNKNOWN"
    os_name: str = "Windows"
    os_version: str = ""
    os_build: str = ""
    cpu_name: str = ""
    cpu_cores: int = 0
    is_admin: bool = False
    is_laptop: bool = False
    collected_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class SystemSnapshot(BaseModel):
    system: SystemInfo = Field(default_factory=SystemInfo)
    memory: MemoryTelemetry = Field(default_factory=MemoryTelemetry)
    disk: DiskTelemetry = Field(default_factory=DiskTelemetry)
    drivers: DriverTelemetry = Field(default_factory=DriverTelemetry)
    processes: ProcessServiceTelemetry = Field(default_factory=ProcessServiceTelemetry)
    apps: AppTelemetry = Field(default_factory=AppTelemetry)
    probe_warnings: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Diagnosis, Proposals, Aggressive Advisories & HITL Approval Models
# ---------------------------------------------------------------------------

class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    title: str
    summary: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class ActionProposal(BaseModel):
    id: str
    category: Category
    action_type: ActionType
    title: str
    description: str
    rationale: str
    risk_level: RiskLevel
    advisory_only: bool = False
    estimated_disk_mb: float = 0.0
    estimated_ram_mb: float = 0.0
    impact_summary: str = ""
    requires_admin: bool = False
    requires_reboot: bool = False
    parameters: dict[str, Any] = Field(default_factory=dict)
    command_preview: str = ""
    rollback_preview: str = ""
    # Rich advisory fields (used especially for aggressive tweaks that are NEVER auto-executed)
    benefits: list[str] = Field(default_factory=list)
    risks: list[str] = Field(default_factory=list)
    when_to_consider: str = ""
    when_to_avoid: str = ""
    manual_instructions: str = ""
    source: str = "deterministic"  # deterministic | gemini

    def payload_hash(self) -> str:
        """Deterministic SHA-256 fingerprint binding approval to exact action & parameters."""
        canonical = json.dumps(
            {
                "id": self.id,
                "action_type": self.action_type.value,
                "advisory_only": self.advisory_only,
                "parameters": self.parameters,
            },
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class GeminiInsights(BaseModel):
    enabled: bool = False
    used: bool = False
    model: str = ""
    executive_summary: str = ""
    key_bottlenecks: list[str] = Field(default_factory=list)
    priority_guidance: list[str] = Field(default_factory=list)
    error: str | None = None


class AnalysisResult(BaseModel):
    session_id: str
    health_score: int = Field(ge=0, le=100)
    snapshot: SystemSnapshot
    findings: list[Finding] = Field(default_factory=list)
    proposals: list[ActionProposal] = Field(default_factory=list)
    advisory_tweaks: list[ActionProposal] = Field(default_factory=list)
    blocked_proposals: list[dict[str, str]] = Field(default_factory=list)
    gemini_insights: GeminiInsights = Field(default_factory=GeminiInsights)


class ApprovalDecision(BaseModel):
    proposal_id: str
    status: ApprovalStatus
    payload_hash: str
    decided_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    reviewer_note: str = ""


class ApprovalManifest(BaseModel):
    session_id: str
    dry_run: bool = False
    confirmed_by_human: bool = False
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    decisions: list[ApprovalDecision] = Field(default_factory=list)

    def approved_map(self) -> dict[str, ApprovalDecision]:
        return {
            d.proposal_id: d
            for d in self.decisions
            if d.status == ApprovalStatus.APPROVED
        }


class ExecutionRecord(BaseModel):
    proposal_id: str
    title: str
    action_type: ActionType
    status: str  # SUCCESS | FAILED | DRY_RUN | SKIPPED | BLOCKED
    started_at: str
    finished_at: str
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    rollback_command: str = ""


class CheckpointResult(BaseModel):
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    restore_point_created: bool = False
    restore_point_message: str = ""
    startup_backup_path: str = ""
    services_backup_path: str = ""
    driver_backup_path: str = ""
    rollback_script_path: str = ""


class DeltaReport(BaseModel):
    session_id: str
    dry_run: bool
    checkpoint: CheckpointResult | None = None
    executions: list[ExecutionRecord] = Field(default_factory=list)
    before_available_ram_gb: float = 0.0
    after_available_ram_gb: float = 0.0
    before_free_disk_gb: float = 0.0
    after_free_disk_gb: float = 0.0
    before_startup_count: int = 0
    after_startup_count: int = 0
    succeeded_count: int = 0
    failed_count: int = 0
    skipped_count: int = 0
