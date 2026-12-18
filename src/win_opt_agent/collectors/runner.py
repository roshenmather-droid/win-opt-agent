"""Safe PowerShell script invocation wrapper with JSON decoding and testability."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol


SCRIPTS_ROOT = Path(__file__).resolve().parent.parent / "powershell"


@dataclass(frozen=True)
class CommandOutput:
    exit_code: int
    stdout: str
    stderr: str

    def parse_json(self) -> Any:
        text = self.stdout.lstrip("\ufeff").strip()
        if not text:
            return {}
        # PowerShell occasionally prints non-JSON progress lines before JSON; find first { or [
        start_obj = text.find("{")
        start_arr = text.find("[")
        starts = [i for i in (start_obj, start_arr) if i != -1]
        if starts:
            text = text[min(starts):]
        return json.loads(text)


class PowerShellRunner(Protocol):
    """Protocol allowing clean injection of mocked PowerShell runners in tests."""

    def run_script(
        self,
        relative_script_path: str,
        params: dict[str, Any] | None = None,
        timeout_seconds: int = 120,
    ) -> CommandOutput: ...


class SubprocessPowerShellRunner:
    """Executes bundled .ps1 scripts via powershell.exe or pwsh without Invoke-Expression."""

    def __init__(self, executable: str | None = None, scripts_root: Path | None = None) -> None:
        self.executable = executable or self._detect_powershell()
        self.scripts_root = scripts_root or SCRIPTS_ROOT

    @staticmethod
    def _detect_powershell() -> str:
        for candidate in ("pwsh", "powershell.exe", "powershell"):
            found = shutil.which(candidate)
            if found:
                return found
        return "powershell.exe"

    def build_args(
        self, relative_script_path: str, params: dict[str, Any] | None = None
    ) -> list[str]:
        script_path = (self.scripts_root / relative_script_path).resolve()
        if not script_path.exists():
            raise FileNotFoundError(f"PowerShell script not found: {script_path}")

        args = [
            self.executable,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script_path),
        ]
        if params:
            for key, value in params.items():
                if isinstance(value, bool):
                    if value:
                        args.append(f"-{key}")
                elif value is not None:
                    args.extend([f"-{key}", str(value)])
        return args

    def run_script(
        self,
        relative_script_path: str,
        params: dict[str, Any] | None = None,
        timeout_seconds: int = 120,
    ) -> CommandOutput:
        try:
            cmd = self.build_args(relative_script_path, params)
        except FileNotFoundError as exc:
            return CommandOutput(
                exit_code=2,
                stdout="",
                stderr=(
                    f"{exc} — This file may have been quarantined by Windows Security/antivirus "
                    "or skipped during ZIP extraction."
                ),
            )
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
            )
            return CommandOutput(
                exit_code=completed.returncode,
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        except FileNotFoundError as exc:
            return CommandOutput(
                exit_code=127,
                stdout="",
                stderr=f"PowerShell executable not found ({self.executable}): {exc}",
            )
        except subprocess.TimeoutExpired:
            return CommandOutput(
                exit_code=124,
                stdout="",
                stderr=f"PowerShell script timed out after {timeout_seconds}s: {relative_script_path}",
            )
