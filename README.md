# `win-opt-agent` — Human-in-the-Loop Windows 10/11 Optimization Agent

A local, auditable diagnostic and performance optimization agent for **Windows 10 & Windows 11**. It analyzes **Memory**, **Disk**, **Drivers**, **Processes/Services/Scheduled Tasks**, and **Installed Applications** using a hybrid **Offline Deterministic Rule Engine + Optional Gemini AI Advisor**, then presents a simple browser report with an **interactive verification dialog** before executing any change.

> **New to Python or PowerShell?** Start with the step-by-step **[Windows Idiot's Guide (`WINDOWS_GUIDE.md`)](WINDOWS_GUIDE.md)**.

---

## Key Features & Safety Guarantees

- **Strict Human-in-the-Loop (HITL) Architecture**:
  - Read-only discovery probes (`powershell/probes/*.ps1`) are structurally isolated from mutating scripts (`powershell/actions/*.ps1`).
  - Nothing executes until you select specific actions, open the **Verify & Start Execution** dialog, tick the explicit human confirmation checkbox, and confirm.
  - Every approved action is bound by a **SHA-256 payload hash** inside `approved_plan.json` to prevent post-approval tampering.
- **Hardcoded Safety Firewall (`safety.py`)**:
  - Permanently blocks terminating critical Windows processes (`lsass`, `csrss`, `explorer`, `MsMpEng`, etc.), disabling core OS/security services (`WinDefend`, `RpcSs`, `Dhcp`, `wuauserv`, etc.), touching `System32`/personal document folders, or shell-injection metacharacters.
  - Automated service tweaks only switch approved optional services to **`Manual`** (never `Disabled`).
- **Aggressive Tweaks = Read-Only Advisory Only**:
  - High-impact tweaks (`powercfg /h off`, `DISM /ResetBase`, `DiagTrack` telemetry, `SysMain`, High Performance power plans, BIOS/UEFI firmware) are presented in a dedicated **Advisory Only** tab with rich **Benefits**, **Risks**, **When to Consider / Avoid**, and **Manual Instructions**.
  - The safety firewall and executor **structurally refuse** to auto-execute any aggressive advisory tweak.
- **Hybrid Reasoning Engine (Offline Rules + Gemini)**:
  - Works **100% offline** out of the box via deterministic rules.
  - When `GEMINI_API_KEY` is configured in `.env`, sends a **PII-sanitized** summary (redacting hostnames and Windows usernames) to Gemini (`gemini-2.5-flash` by default) for plain-English executive insights, cross-domain bottleneck correlation, and prioritized guidance—with seamless offline fallback if unreachable.
- **Automatic Safety Net & 1-Click Rollback**:
  - Before the first approved change runs, `win-opt-agent` creates a **Windows System Restore Point**, exports Startup Registry keys & Service states (plus `pnputil /export-driver` backups when updating drivers), logs every action to `audit.jsonl`, and writes a ready-to-run `rollback.ps1`.
- **Official Driver Channels Only**:
  - Queries and installs pending driver updates strictly through Microsoft's built-in **Windows Update Agent** (`Microsoft.Update.Session`) and points you to official OEM/GPU vendor portals (Dell, Lenovo, HP, NVIDIA, AMD, Intel)—never third-party driver boosters.

---

## Quick Start on Windows 10/11

1. Download or clone this repository:
   ```powershell
   git clone https://github.com/roshenmather-droid/win-opt-agent.git
   cd win-opt-agent
   ```
2. *(Optional)* Copy `.env.example` to `.env` and add your `GEMINI_API_KEY` from [Google AI Studio](https://aistudio.google.com/apikey).
3. Launch:
   - **Standard User (Safe Audit & User Cleanups)**: Double-click **`Start-Optimizer.bat`** or run `.\run.ps1`
   - **Administrator Mode (Full Safety Checkpoint, Drivers, Services, System Temp)**: Double-click **`Start-Optimizer-Admin.bat`** or run `.\run.ps1 -Admin`
   - **Read-Only Audit Only**: `.\run.ps1 -Mode audit`
   - **Dry-Run Simulation (Zero Changes)**: `.\run.ps1 -Mode optimize -DryRun`
   - **Terminal CLI UI instead of Browser**: `.\run.ps1 -UI cli`
   - **Rollback a Previous Session**: `.\run.ps1 -Mode rollback -SessionDir ".\sessions\<timestamp>" -Admin`

---

## Project Architecture

```text
win-opt-agent/
├── Start-Optimizer.bat          # Double-click launcher (Standard User)
├── Start-Optimizer-Admin.bat    # Double-click launcher (Administrator UAC)
├── run.ps1                      # PowerShell bootstrapper (.venv + .env + CLI)
├── WINDOWS_GUIDE.md             # Zero-jargon step-by-step Windows Idiot's Guide
├── src/win_opt_agent/
│   ├── cli.py                   # CLI: audit | optimize | rollback
│   ├── models.py                # Pydantic telemetry, proposal & manifest schemas
│   ├── safety.py                # Immutable SafetyPolicy firewall
│   ├── collectors/              # Read-only PowerShell probe runners & parsers
│   ├── agent/
│   │   ├── analyzer.py          # Offline deterministic rule engine + aggressive advisories
│   │   ├── gemini_advisor.py    # PII-sanitized Gemini REST advisor + offline fallback
│   │   └── orchestrator.py      # End-to-end Observe -> Analyze -> HITL -> Execute flow
│   ├── ui/
│   │   ├── report_builder.py    # Self-contained HTML report + interactive verification modal
│   │   └── web_server.py        # 127.0.0.1 CSRF-protected local review server
│   ├── hitl/gate.py             # Interactive Rich CLI approval gate (--ui cli)
│   ├── executor/
│   │   ├── checkpoint.py        # System Restore Point, registry/service/driver backup, rollback.ps1
│   │   └── runner.py            # Controlled executor with SHA-256 verification & delta report
│   └── powershell/
│       ├── probes/              # 6 read-only PowerShell 5.1+ JSON telemetry probes
│       └── actions/             # 10 parameterized, auditable PowerShell 5.1+ action scripts
└── tests/                       # Comprehensive pytest suite (collectors, analyzer, Gemini, safety, HITL, PS 5.1)
```

---

## Development & Running Tests

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```
