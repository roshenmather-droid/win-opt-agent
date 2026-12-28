"""Localhost HTTP review server powering the interactive HITL action verification dialog."""

from __future__ import annotations

import json
import secrets
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from win_opt_agent.models import (
    AnalysisResult,
    ApprovalDecision,
    ApprovalManifest,
    ApprovalStatus,
    DeltaReport,
)
from win_opt_agent.safety import SafetyPolicy
from win_opt_agent.ui.report_builder import render_report_html


ExecuteCallback = Callable[
    [ApprovalManifest, Callable[[str], None]],
    DeltaReport,
]


class LocalReviewServer:
    """Binds strictly to 127.0.0.1 with a per-session token for human-in-the-loop review."""

    def __init__(
        self,
        analysis: AnalysisResult,
        execute_callback: ExecuteCallback,
        *,
        dry_run: bool = False,
        default_tab: str = "actions",
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.analysis = analysis
        self.execute_callback = execute_callback
        self.dry_run = dry_run
        self.default_tab = default_tab
        self.host = host
        self.port = port
        self.session_token = secrets.token_urlsafe(24)
        self._lock = threading.Lock()
        self._done_event = threading.Event()
        self._state: dict[str, Any] = {
            "phase": "idle",  # idle | running | completed | closed | error
            "progress_log": [],
            "delta_report": None,
            "error": None,
        }
        self._manifest: ApprovalManifest | None = None
        self._delta_report: DeltaReport | None = None
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        assert self._server is not None
        actual_port = self._server.server_address[1]
        return f"http://{self.host}:{actual_port}/"

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # Keep terminal clean

            def _send_json(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def _check_token(self) -> bool:
                provided = self.headers.get("X-Session-Token", "")
                return secrets.compare_digest(provided, parent.session_token)

            def do_GET(self) -> None:
                if self.path == "/" or self.path.startswith("/?"):
                    html = render_report_html(
                        parent.analysis,
                        interactive=True,
                        dry_run=parent.dry_run,
                        session_token=parent.session_token,
                        delta_report=parent._delta_report,
                        default_tab=parent.default_tab,
                    ).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(html)
                    return

                if self.path == "/api/state":
                    if not self._check_token():
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid session token."})
                        return
                    with parent._lock:
                        self._send_json(HTTPStatus.OK, dict(parent._state))
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

            def do_POST(self) -> None:
                if not self._check_token():
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid session token."})
                    return

                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(min(length, 1_048_576))
                try:
                    data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except json.JSONDecodeError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body."})
                    return

                if self.path == "/api/close":
                    with parent._lock:
                        parent._state["phase"] = "closed"
                    self._send_json(HTTPStatus.OK, {"ok": True})
                    parent._done_event.set()
                    return

                if self.path == "/api/execute":
                    if not data.get("confirmed_by_human"):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "Explicit human verification checkbox is required."},
                        )
                        return

                    approved_ids = data.get("approved_ids", [])
                    if not isinstance(approved_ids, list) or not approved_ids:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "At least one approved action ID must be provided."},
                        )
                        return

                    # Build strictly verified ApprovalManifest (blocks advisory/unknown/unsafe IDs)
                    proposal_map = {p.id: p for p in parent.analysis.proposals}
                    advisory_ids = {a.id for a in parent.analysis.advisory_tweaks}

                    approved_set = set(str(x) for x in approved_ids)
                    for aid in approved_set:
                        if aid in advisory_ids:
                            self._send_json(
                                HTTPStatus.FORBIDDEN,
                                {"error": f"Action '{aid}' is an aggressive advisory tweak and cannot be auto-executed."},
                            )
                            return
                        if aid not in proposal_map:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"error": f"Unknown proposal ID '{aid}'."},
                            )
                            return
                        verdict = SafetyPolicy.validate_proposal(proposal_map[aid], for_execution=True)
                        if not verdict.allowed:
                            self._send_json(
                                HTTPStatus.FORBIDDEN,
                                {"error": f"Blocked by safety policy: {verdict.reason}"},
                            )
                            return

                    decisions: list[ApprovalDecision] = []
                    for p in parent.analysis.proposals:
                        status = (
                            ApprovalStatus.APPROVED
                            if p.id in approved_set
                            else ApprovalStatus.SKIPPED
                        )
                        decisions.append(
                            ApprovalDecision(
                                proposal_id=p.id,
                                status=status,
                                payload_hash=p.payload_hash(),
                            )
                        )

                    manifest = ApprovalManifest(
                        session_id=parent.analysis.session_id,
                        dry_run=parent.dry_run,
                        confirmed_by_human=True,
                        decisions=decisions,
                    )

                    with parent._lock:
                        if parent._state["phase"] == "running":
                            self._send_json(HTTPStatus.CONFLICT, {"error": "Execution is already running."})
                            return
                        parent._manifest = manifest
                        parent._state["phase"] = "running"
                        parent._state["progress_log"] = ["Human verification confirmed. Starting execution..."]

                    def worker() -> None:
                        def on_progress(msg: str) -> None:
                            with parent._lock:
                                parent._state["progress_log"].append(msg)

                        try:
                            delta = parent.execute_callback(manifest, on_progress)
                            with parent._lock:
                                parent._delta_report = delta
                                parent._state["delta_report"] = delta.model_dump(mode="json")
                                parent._state["phase"] = "completed"
                        except Exception as exc:
                            with parent._lock:
                                parent._state["error"] = str(exc)
                                parent._state["phase"] = "error"

                    threading.Thread(target=worker, daemon=True).start()
                    self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "approved_count": len(approved_set)})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

        return Handler

    def start(self, *, open_browser: bool = True) -> str:
        self._server = ThreadingHTTPServer((self.host, self.port), self._build_handler())
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        if open_browser:
            webbrowser.open(self.url)
        return self.url

    def wait_until_closed(self) -> tuple[ApprovalManifest | None, DeltaReport | None]:
        try:
            while not self._done_event.is_set():
                self._done_event.wait(timeout=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
        return self._manifest, self._delta_report

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
