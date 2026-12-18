"""Optional Gemini reasoning advisor with PII sanitization and graceful offline fallback.

Uses Python's built-in urllib.request against the official Gemini REST API so
Windows users require zero extra heavy SDK installs.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any

from win_opt_agent.models import AnalysisResult, GeminiInsights, SystemSnapshot


DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
GEMINI_ENDPOINT_TEMPLATE = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)

_USER_PATH_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\]+)")


def sanitize_text(text: str) -> str:
    """Redact Windows usernames from file paths before sending telemetry to cloud APIs."""
    return _USER_PATH_RE.sub(r"\1<USER>", text)


def build_sanitized_summary(analysis: AnalysisResult) -> dict[str, Any]:
    """Produce a compact, PII-stripped telemetry & findings summary for Gemini."""
    snap: SystemSnapshot = analysis.snapshot
    return {
        "health_score": analysis.health_score,
        "os": {
            "name": snap.system.os_name,
            "build": snap.system.os_build,
            "cpu_name": snap.system.cpu_name,
            "cpu_cores": snap.system.cpu_cores,
            "is_laptop": snap.system.is_laptop,
            "is_admin": snap.system.is_admin,
        },
        "memory": {
            "total_gb": snap.memory.total_gb,
            "available_gb": snap.memory.available_gb,
            "used_percent": snap.memory.used_percent,
            "pagefile_used_mb": snap.memory.pagefile_used_mb,
            "top_processes": [
                {
                    "name": p.name,
                    "instances": p.instance_count,
                    "ram_mb": p.working_set_mb,
                    "handles": p.handles,
                }
                for p in snap.memory.top_processes[:12]
            ],
            "startup_count": len(snap.memory.startup_items),
        },
        "disk": {
            "volumes": [
                {
                    "drive": v.drive_letter,
                    "size_gb": v.size_gb,
                    "free_gb": v.free_gb,
                    "free_percent": v.free_percent,
                    "media_type": v.media_type,
                    "health": v.health_status,
                    "wear_percent": v.wear_percent,
                }
                for v in snap.disk.volumes
            ],
            "trim_enabled": snap.disk.trim_enabled,
            "hiberfil_size_gb": snap.disk.hiberfil_size_gb,
            "winsxs_reclaimable_mb": snap.disk.winsxs_reclaimable_mb,
            "reclaimable_buckets": [
                {"id": b.target_id, "label": b.label, "size_mb": b.size_mb}
                for b in snap.disk.reclaimable_buckets
                if b.size_mb >= 20
            ],
        },
        "drivers": {
            "manufacturer": snap.drivers.system_manufacturer,
            "model": snap.drivers.system_model,
            "gpus": snap.drivers.gpu_names,
            "errored_devices": [
                {"name": d.device_name, "error_code": d.problem_code}
                for d in snap.drivers.errored_devices
            ],
            "pending_wu_drivers": [
                {"title": u.title, "class": u.driver_class, "date": u.driver_ver_date}
                for u in snap.drivers.pending_wu_drivers
            ],
            "aged_driver_count": len(snap.drivers.outdated_drivers),
        },
        "processes": {
            "total_count": snap.processes.total_process_count,
            "uptime_hours": snap.processes.uptime_hours,
        },
        "apps": {
            "win32_count": len(snap.apps.win32_apps),
            "appx_count": len(snap.apps.appx_packages),
            "outdated_winget_count": len(snap.apps.outdated_winget_apps),
        },
        "deterministic_findings": [
            {
                "id": f.id,
                "category": f.category.value,
                "severity": f.severity.value,
                "title": sanitize_text(f.title),
                "summary": sanitize_text(f.summary),
            }
            for f in analysis.findings
        ],
        "proposed_actions": [
            {
                "id": p.id,
                "category": p.category.value,
                "risk": p.risk_level.value,
                "title": sanitize_text(p.title),
                "impact": p.impact_summary,
            }
            for p in analysis.proposals
        ],
    }


SYSTEM_PROMPT = """You are a senior Windows 10/11 performance engineer advising a non-technical PC user in a Human-in-the-Loop desktop optimizer.
Given a sanitized JSON diagnostic report from the user's PC, return ONLY valid JSON with this exact schema:
{
  "executive_summary": "2-4 friendly, jargon-free sentences summarizing the PC's overall health and biggest wins.",
  "key_bottlenecks": ["Up to 4 concise bullet strings correlating cross-domain bottlenecks (e.g., low RAM + full SSD + startup apps)."],
  "priority_guidance": ["Ordered step-by-step advice (3-5 short items) telling the user which proposed actions to run first and what to double-check."],
  "enhanced_rationales": {
    "<proposal_id>": "Optional 1-2 sentence plain-English explanation of why this specific action helps THIS PC."
  }
}
Rules:
- Never instruct the user to disable Windows Defender, delete System32, or run unsafe registry hacks.
- Keep language crystal-clear, reassuring, and honest about trade-offs.
- Only include keys in enhanced_rationales that match proposal IDs from proposed_actions.
"""


class GeminiAdvisor:
    """Enriches deterministic AnalysisResult with Gemini AI insights when GEMINI_API_KEY is available."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: int = 30,
        transport: Any | None = None,
    ) -> None:
        self.api_key = (api_key if api_key is not None else os.environ.get("GEMINI_API_KEY", "")).strip()
        self.model = (model or os.environ.get("GEMINI_MODEL", "") or DEFAULT_GEMINI_MODEL).strip()
        self.timeout_seconds = timeout_seconds
        self._transport = transport  # Optional callable(url, headers, payload) -> dict for tests

    def enrich(self, analysis: AnalysisResult, *, enabled: bool = True) -> AnalysisResult:
        if not enabled:
            analysis.gemini_insights = GeminiInsights(
                enabled=False,
                used=False,
                model=self.model,
                executive_summary=self._offline_fallback_summary(analysis),
            )
            return analysis

        if not self.api_key:
            analysis.gemini_insights = GeminiInsights(
                enabled=True,
                used=False,
                model=self.model,
                executive_summary=self._offline_fallback_summary(analysis),
                error="GEMINI_API_KEY not configured — running in 100% offline deterministic rule mode.",
            )
            return analysis

        summary_payload = build_sanitized_summary(analysis)
        request_body = {
            "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": [
                {
                    "role": "user",
                    "parts": [
                        {
                            "text": (
                                "Analyze this sanitized Windows desktop telemetry and provide plain-English "
                                "optimization insights:\n"
                                + json.dumps(summary_payload, indent=2)
                            )
                        }
                    ],
                }
            ],
            "generationConfig": {
                "temperature": 0.2,
                "responseMimeType": "application/json",
            },
        }

        url = GEMINI_ENDPOINT_TEMPLATE.format(model=self.model)
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.api_key,
        }

        try:
            response_json = self._post_json(url, headers, request_body)
            parsed = self._extract_model_json(response_json)
            insights = GeminiInsights(
                enabled=True,
                used=True,
                model=self.model,
                executive_summary=str(parsed.get("executive_summary", "")).strip()
                or self._offline_fallback_summary(analysis),
                key_bottlenecks=[str(x) for x in parsed.get("key_bottlenecks", [])][:5],
                priority_guidance=[str(x) for x in parsed.get("priority_guidance", [])][:6],
            )
            analysis.gemini_insights = insights

            # Enrich proposal rationales safely (never modifies parameters or commands!)
            rationales = parsed.get("enhanced_rationales", {})
            if isinstance(rationales, dict):
                for prop in analysis.proposals:
                    extra = rationales.get(prop.id)
                    if isinstance(extra, str) and extra.strip():
                        prop.rationale = extra.strip()
                        prop.source = "deterministic+gemini"
            return analysis

        except Exception as exc:
            analysis.gemini_insights = GeminiInsights(
                enabled=True,
                used=False,
                model=self.model,
                executive_summary=self._offline_fallback_summary(analysis),
                error=f"Gemini advisor unavailable ({exc}); seamlessly fell back to offline deterministic analysis.",
            )
            return analysis

    def _post_json(self, url: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        if self._transport is not None:
            return self._transport(url, headers, payload)

        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc

    @staticmethod
    def _extract_model_json(response_json: dict[str, Any]) -> dict[str, Any]:
        candidates = response_json.get("candidates", [])
        if not candidates:
            raise ValueError("Gemini returned no candidates.")
        parts = candidates[0].get("content", {}).get("parts", [])
        text = "".join(str(p.get("text", "")) for p in parts).strip()
        if text.startswith("```"):
            text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.DOTALL).strip()
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("Gemini JSON output was not an object.")
        return parsed

    @staticmethod
    def _offline_fallback_summary(analysis: AnalysisResult) -> str:
        total_disk_gb = sum(p.estimated_disk_mb for p in analysis.proposals) / 1024.0
        total_ram_mb = sum(p.estimated_ram_mb for p in analysis.proposals)
        crit = sum(1 for f in analysis.findings if f.severity.value == "CRITICAL")
        return (
            f"Offline diagnostic complete (Health Score: {analysis.health_score}/100). "
            f"Found {len(analysis.findings)} finding(s) ({crit} critical) and prepared "
            f"{len(analysis.proposals)} safe reviewable action(s) with up to "
            f"{total_disk_gb:.2f} GB disk and ~{total_ram_mb:.0f} MB RAM potential savings, plus "
            f"{len(analysis.advisory_tweaks)} read-only aggressive tweak advisories."
        )
