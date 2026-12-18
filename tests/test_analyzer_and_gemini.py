"""Tests for offline DeterministicAnalyzer and GeminiAdvisor (including PII sanitization & fallback)."""

from __future__ import annotations

import json

from win_opt_agent.agent.analyzer import DeterministicAnalyzer
from win_opt_agent.agent.gemini_advisor import GeminiAdvisor, build_sanitized_summary
from win_opt_agent.collectors.telemetry import WindowsTelemetryCollector
from win_opt_agent.models import ActionType, Category, RiskLevel


def test_deterministic_analyzer_covers_all_domains_and_advisories(mock_runner):
    snap = WindowsTelemetryCollector(runner=mock_runner).collect_all()
    analysis = DeterministicAnalyzer().analyze(snap, session_id="test_sess")

    assert 0 <= analysis.health_score < 70  # Stressed PC should score low
    categories_found = {f.category for f in analysis.findings}
    assert {Category.MEMORY, Category.DISK, Category.DRIVERS, Category.PROCESSES, Category.APPS}.issubset(
        categories_found
    )

    # Executable proposals should include safe cleanups, startup disables, service->Manual, WU driver, Appx bloat, Winget upgrade
    action_types = {p.action_type for p in analysis.proposals}
    assert ActionType.CLEAN_DISK_TARGET in action_types
    assert ActionType.OPTIMIZE_VOLUME in action_types
    assert ActionType.DISABLE_STARTUP in action_types
    assert ActionType.SET_SERVICE_MANUAL in action_types
    assert ActionType.INSTALL_WU_DRIVER in action_types
    assert ActionType.UNINSTALL_APP in action_types
    assert ActionType.UPGRADE_APP in action_types

    # Protected items must NOT appear in proposals
    for p in analysis.proposals:
        assert p.parameters.get("process_name", "").lower() != "dwm"
        assert p.parameters.get("service_name", "").lower() != "windefend"
        assert "windowsstore" not in p.parameters.get("identifier", "").lower()
        assert p.advisory_only is False

    # Aggressive tweaks MUST be strictly advisory_only with rich benefits, risks, and manual instructions
    assert len(analysis.advisory_tweaks) >= 5
    for adv in analysis.advisory_tweaks:
        assert adv.advisory_only is True
        assert adv.risk_level == RiskLevel.ADVISORY
        assert adv.action_type == ActionType.ADVISORY_ONLY
        assert len(adv.benefits) >= 2
        assert len(adv.risks) >= 2
        assert adv.manual_instructions.strip() != ""


def test_pii_sanitization_redacts_username_and_hostname(mock_runner):
    snap = WindowsTelemetryCollector(runner=mock_runner).collect_all()
    analysis = DeterministicAnalyzer().analyze(snap, session_id="test_pii")
    summary = build_sanitized_summary(analysis)
    serialized = json.dumps(summary)

    assert "ALICE-DESKTOP" not in serialized
    assert "C:\\Users\\Alice" not in serialized


def test_gemini_advisor_enriches_and_falls_back_gracefully(mock_runner):
    snap = WindowsTelemetryCollector(runner=mock_runner).collect_all()
    analysis = DeterministicAnalyzer().analyze(snap, session_id="test_gem")
    first_prop_id = analysis.proposals[0].id

    # 1. Mocked successful Gemini response
    def fake_transport(url, headers, payload):
        assert headers["x-goog-api-key"] == "fake-test-key"
        return {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {
                                "text": json.dumps(
                                    {
                                        "executive_summary": "Your PC is low on RAM and C: drive headroom.",
                                        "key_bottlenecks": ["86.9% RAM pressure with 28 Chrome processes"],
                                        "priority_guidance": ["Clean temp files first, then disable startup apps."],
                                        "enhanced_rationales": {
                                            first_prop_id: "Gemini tailored rationale for this desktop."
                                        },
                                    }
                                )
                            }
                        ]
                    }
                }
            ]
        }

    advisor = GeminiAdvisor(api_key="fake-test-key", transport=fake_transport)
    enriched = advisor.enrich(analysis, enabled=True)
    assert enriched.gemini_insights.used is True
    assert "low on RAM" in enriched.gemini_insights.executive_summary
    assert enriched.proposals[0].rationale == "Gemini tailored rationale for this desktop."
    assert enriched.proposals[0].source == "deterministic+gemini"

    # 2. Missing API key gracefully falls back to offline summary
    offline_analysis = DeterministicAnalyzer().analyze(snap, session_id="test_off")
    offline_advisor = GeminiAdvisor(api_key="")
    res_offline = offline_advisor.enrich(offline_analysis, enabled=True)
    assert res_offline.gemini_insights.used is False
    assert "Offline diagnostic complete" in res_offline.gemini_insights.executive_summary

    # 3. Network failure gracefully falls back
    def failing_transport(url, headers, payload):
        raise RuntimeError("HTTP 429: Rate limit exceeded")

    err_analysis = DeterministicAnalyzer().analyze(snap, session_id="test_err")
    err_advisor = GeminiAdvisor(api_key="fake-key", transport=failing_transport)
    res_err = err_advisor.enrich(err_analysis, enabled=True)
    assert res_err.gemini_insights.used is False
    assert "429" in (res_err.gemini_insights.error or "")
