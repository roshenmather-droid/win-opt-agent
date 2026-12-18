"""End-to-end tests for HITL web server dialog, CLI gate, checkpointing, executor, and tampering defenses."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path

from win_opt_agent.agent.analyzer import DeterministicAnalyzer
from win_opt_agent.collectors.telemetry import WindowsTelemetryCollector
from win_opt_agent.executor.runner import ControlledExecutor
from win_opt_agent.hitl.gate import CliApprovalGate
from win_opt_agent.models import (
    ActionType,
    ApprovalDecision,
    ApprovalManifest,
    ApprovalStatus,
    RiskLevel,
)
from win_opt_agent.ui.report_builder import render_report_html
from win_opt_agent.ui.web_server import LocalReviewServer


def _http_request(url: str, *, method: str = "GET", headers: dict | None = None, body: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def test_local_web_review_server_enforces_hitl_and_executes_approved(mock_runner, tmp_path: Path):
    collector = WindowsTelemetryCollector(runner=mock_runner)
    snap = collector.collect_all()
    analysis = DeterministicAnalyzer().analyze(snap, session_id="web_test")
    executor = ControlledExecutor(runner=mock_runner, collector=collector)

    server = LocalReviewServer(
        analysis,
        lambda manifest, cb: executor.execute(analysis, manifest, tmp_path, progress_cb=cb),
        dry_run=False,
    )
    base_url = server.start(open_browser=False)
    try:
        # 1. GET / serves interactive HTML with verification dialog & advisory section
        code, html = _http_request(base_url)
        assert code == 200
        assert "Verify Selected Actions Before Execution" in html
        assert "Aggressive Tweaks" in html

        # 2. Missing CSRF token is rejected (403)
        code, _ = _http_request(
            f"{base_url}api/execute",
            method="POST",
            headers={"Content-Type": "application/json"},
            body={"approved_ids": [analysis.proposals[0].id], "confirmed_by_human": True},
        )
        assert code == 403

        auth_headers = {
            "Content-Type": "application/json",
            "X-Session-Token": server.session_token,
        }

        # 3. Missing explicit human confirmation checkbox is rejected (400)
        code, _ = _http_request(
            f"{base_url}api/execute",
            method="POST",
            headers=auth_headers,
            body={"approved_ids": [analysis.proposals[0].id], "confirmed_by_human": False},
        )
        assert code == 400

        # 4. Attempting to execute an aggressive advisory tweak is strictly forbidden (403)
        adv_id = analysis.advisory_tweaks[0].id
        code, body = _http_request(
            f"{base_url}api/execute",
            method="POST",
            headers=auth_headers,
            body={"approved_ids": [adv_id], "confirmed_by_human": True},
        )
        assert code == 403
        assert "advisory" in body.lower()

        # 5. Approve 1 disk cleanup + 1 driver update + 1 service tweak
        disk_prop = next(p for p in analysis.proposals if p.action_type == ActionType.CLEAN_DISK_TARGET)
        drv_prop = next(p for p in analysis.proposals if p.action_type == ActionType.INSTALL_WU_DRIVER)
        svc_prop = next(p for p in analysis.proposals if p.action_type == ActionType.SET_SERVICE_MANUAL)

        code, _ = _http_request(
            f"{base_url}api/execute",
            method="POST",
            headers=auth_headers,
            body={
                "approved_ids": [disk_prop.id, drv_prop.id, svc_prop.id],
                "confirmed_by_human": True,
            },
        )
        assert code == 202

        # Poll /api/state until completed
        final_state = {}
        for _ in range(40):
            st_code, st_body = _http_request(f"{base_url}api/state", headers=auth_headers)
            assert st_code == 200
            final_state = json.loads(st_body)
            if final_state["phase"] == "completed":
                break
            time.sleep(0.05)

        assert final_state["phase"] == "completed"
        delta = final_state["delta_report"]
        assert delta["succeeded_count"] == 3
        assert delta["failed_count"] == 0
        assert delta["checkpoint"]["restore_point_created"] is True
        assert delta["checkpoint"]["driver_backup_path"] != ""  # Driver backup triggered automatically!
        assert delta["after_free_disk_gb"] > delta["before_free_disk_gb"]

        # Verify session artifacts persisted
        assert (tmp_path / "approved_plan.json").exists()
        assert (tmp_path / "audit.jsonl").exists()
        assert (tmp_path / "delta_report.json").exists()
        rollback_text = (tmp_path / "rollback.ps1").read_text(encoding="utf-8")
        assert "Set-Service -Name" in rollback_text

    finally:
        server.stop()


def test_executor_blocks_tampered_proposal_hash_and_dry_run_makes_zero_mutations(mock_runner, tmp_path: Path):
    collector = WindowsTelemetryCollector(runner=mock_runner)
    snap = collector.collect_all()
    analysis = DeterministicAnalyzer().analyze(snap, session_id="tamper_test")
    executor = ControlledExecutor(runner=mock_runner, collector=collector)

    prop = analysis.proposals[0]

    # 1. Dry-run executes ZERO action scripts
    mock_runner.calls.clear()
    dry_manifest = ApprovalManifest(
        session_id=analysis.session_id,
        dry_run=True,
        confirmed_by_human=True,
        decisions=[
            ApprovalDecision(
                proposal_id=prop.id,
                status=ApprovalStatus.APPROVED,
                payload_hash=prop.payload_hash(),
            )
        ],
    )
    dry_delta = executor.execute(analysis, dry_manifest, tmp_path / "dry")
    assert dry_delta.succeeded_count == 1
    assert dry_delta.executions[0].status == "DRY_RUN"
    assert mock_runner.calls == []  # ZERO PowerShell calls!

    # 2. Tampering with payload_hash causes BLOCKED
    bad_manifest = ApprovalManifest(
        session_id=analysis.session_id,
        dry_run=False,
        confirmed_by_human=True,
        decisions=[
            ApprovalDecision(
                proposal_id=prop.id,
                status=ApprovalStatus.APPROVED,
                payload_hash="0000_tampered_hash",
            )
        ],
    )
    bad_delta = executor.execute(analysis, bad_manifest, tmp_path / "tamper")
    assert bad_delta.failed_count == 1
    assert bad_delta.executions[0].status == "BLOCKED"


def test_cli_gate_blocks_bulk_approval_on_medium_risk(mock_runner):
    collector = WindowsTelemetryCollector(runner=mock_runner)
    snap = collector.collect_all()
    analysis = DeterministicAnalyzer().analyze(snap, session_id="cli_test")

    # Keep 2 proposals: first MEDIUM risk, second LOW risk
    med = next(p for p in analysis.proposals if p.risk_level == RiskLevel.MEDIUM)
    low = next(p for p in analysis.proposals if p.risk_level == RiskLevel.LOW)
    analysis.proposals = [med, low]

    # User attempts 'l' (bulk low) on MEDIUM item -> rejected, then 's' skip, then 'a' approve LOW, then 'y' confirm
    answers = iter(["l", "s", "a", "y"])
    gate = CliApprovalGate(input_fn=lambda _: next(answers))
    manifest = gate.review(analysis, dry_run=True)

    assert manifest.confirmed_by_human is True
    approved = manifest.approved_map()
    assert med.id not in approved
    assert low.id in approved


def test_static_report_html_renders_cleanly(mock_runner):
    snap = WindowsTelemetryCollector(runner=mock_runner).collect_all()
    analysis = DeterministicAnalyzer().analyze(snap, session_id="html_test")
    html = render_report_html(analysis, interactive=False)
    assert "<!DOCTYPE html>" in html
    assert "win-opt-agent" in html
    assert "ADVISORY ONLY" in html
