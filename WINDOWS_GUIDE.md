# The Complete "Idiot's Guide" to Running `win-opt-agent` on Windows 10 & 11

> **Relax — nothing changes on your computer without your explicit approval.**
> When you run this tool, it first **reads** your PC's health and opens a clean report in your web browser. Even if you click around, **zero files are deleted and zero settings are changed** until you tick checkboxes, open the **Verify & Start Execution** dialog, tick the human confirmation box, and click **Confirm & Start Execution**.
> And before the first change runs, it automatically creates a **Windows System Restore Point**, backs up your settings (and drivers), and builds a **1-click Undo script (`rollback.ps1`)**.

---

## Step 1: Download the Tool onto Your Windows PC

Pick **Option A** (easiest — no developer tools needed) or **Option B** (if you already use Git).

### Option A — Download ZIP (Easiest!)
1. Open your web browser and go to:
   **https://github.com/roshenmather-droid/win-opt-agent**
2. Click the green **`<> Code`** button near the top right.
3. Click **`Download ZIP`**.
4. Open your **Downloads** folder, right-click **`win-opt-agent-main.zip`**, and click **Extract All...**
5. Extract it somewhere easy to find, like `C:\Tools\win-opt-agent` (or right inside your Downloads folder).
6. Open the extracted folder — you should see files like `Start-Optimizer.bat`, `Start-Optimizer-Admin.bat`, and `run.ps1`.

### Option B — Clone with Git
Open **PowerShell** (press the **Windows key**, type `PowerShell`, press **Enter**) and run:
```powershell
git clone https://github.com/roshenmather-droid/win-opt-agent.git
cd win-opt-agent
```

---

## Step 2: Make Sure Python 3.10+ Is Installed (One-Time Setup)

You only need **Python** (free, official, takes 1 minute).

1. Press the **Windows key**, type `PowerShell`, and press **Enter**.
2. Type `python --version` and press **Enter**.
   - If you see `Python 3.10.x`, `3.11.x`, `3.12.x`, or `3.13.x` → **You're already done! Skip to Step 3.**
3. If Python is NOT installed, run this single command in PowerShell:
   ```powershell
   winget install Python.Python.3.12
   ```
   *(Or download the Windows installer from https://www.python.org/downloads/windows/ — **IMPORTANT:** on the very first installer screen, tick the box at the bottom that says **"Add python.exe to PATH"** before clicking Install!)*
4. **Close PowerShell and open a fresh one** so Windows picks up Python.

---

## Step 3: Optional — Add Your Free Gemini API Key (For AI Insights)

`win-opt-agent` has **two brains working together**:
- **Offline Deterministic Rules** (always active, 100% private, works with no internet or API key).
- **Gemini AI Advisor** (optional — reads a privacy-sanitized summary with your username & PC name stripped out, explains *why* your PC is slow in plain English, and tells you what order to fix things in).

**Want Gemini insights?**
1. Go to **https://aistudio.google.com/apikey** and sign in with your Google account.
2. Click **Create API key** and copy the key (starts with `AIza...`).
3. Inside your `win-opt-agent` folder, make a copy of **`.env.example`** and rename the copy to **`.env`** *(make sure Windows didn't secretly name it `.env.txt`!)*.
4. Open `.env` in **Notepad** and paste your key:
   ```env
   GEMINI_API_KEY=AIzaSyYourActualKeyHere
   GEMINI_MODEL=gemini-2.5-flash
   ```
5. Save and close Notepad.

*(Prefer to stay 100% offline? Skip Step 3 completely — the tool works great without a `.env` file!)*

---

## Step 4: Run Your First Safe Audit (Zero Changes Made!)

Before changing anything, just scan your PC and inspect the report:

1. Open your `win-opt-agent` folder in File Explorer.
2. **Double-click `Start-Optimizer.bat`**.
   - The first time you run it, it takes ~15 seconds to create an isolated `.venv` folder and install two tiny Python libraries (`pydantic` and `rich`).
   - It then runs 6 **read-only** PowerShell probes (Memory, Disk, Drivers, Processes/Services, Installed Apps).
3. Your web browser will automatically open a clean **Windows Desktop Diagnostic Report** showing:
   - **Health Score (0–100)** and live Memory / Disk / Driver / Savings cards.
   - **Gemini + Rule Engine Executive Summary** explaining your biggest bottlenecks.
   - **Tab 1 — Recommended Actions**: Safe, categorized optimizations with **LOW / MEDIUM / HIGH** risk badges and an expandable **"Inspect Exact PowerShell Command & Rollback Plan"** drawer on every single card.
   - **Tab 2 — Diagnostic Findings**: Plain-English list of issues found (including large files sitting in your Downloads folder).
   - **Tab 3 — Aggressive Tweaks (Advisory Only)**: Deep power-user tweaks (like disabling Hibernation, `DISM /ResetBase`, SysMain, Telemetry, BIOS updates) with rich **Benefits vs. Risks** comparisons and manual commands. **The agent will NEVER execute these automatically.**
4. If you just wanted to look around, click **"Exit Without Changes"** at the bottom right and close the tab. Zero changes were made!

---

## Step 5: Practice Safely with Dry-Run Mode (Optional)

Want to test clicking through the verification dialog before touching your real PC?
Open PowerShell inside your `win-opt-agent` folder and run:
```powershell
.\run.ps1 -Mode optimize -DryRun
```
You can tick actions, open the verification dialog, and click **Start Dry-Run Simulation** — it prints what *would* run without modifying a single file or registry key.

---

## Step 6: Run Real Optimizations (With Administrator Safety Net)

When you're ready to actually clean temp caches, optimize SSD TRIM, update official Windows Update drivers, or disable startup clutter:

1. In your `win-opt-agent` folder, **double-click `Start-Optimizer-Admin.bat`**
   *(or in PowerShell, run `.\run.ps1 -Admin`)*.
2. Windows will pop up a **User Account Control (UAC)** dialog asking *"Do you want to allow this app to make changes to your device?"* — click **Yes**.
   *(Administrator mode is needed so Windows lets the tool create a System Restore Point, clean `C:\Windows\Temp`, run SSD TRIM, change services to Manual, and install official Windows Update drivers.)*
3. Wait ~15–45 seconds while the read-only probes scan your PC (checking Windows Update for drivers takes the longest).
4. In the browser report that opens:
   - Click **"Select Safe Low-Risk"** for an easy conservative starting point, **OR** tick individual checkboxes for the exact items you want.
   - Expand **"Inspect Exact PowerShell Command & Rollback Plan"** on any item you're curious about.
   - Click the blue **"Verify & Start Execution →"** button in the bottom bar.
5. In the **Verification Dialog** popup:
   - Double-check your list of selected actions.
   - Tick the **"Human Verification"** confirmation checkbox.
   - Click **"Confirm & Start Execution"**.
6. Watch the live progress! The tool will:
   1. Create a **Windows System Restore Point** (`win-opt-agent <timestamp>`).
   2. Back up your Startup Registry keys, Service settings, and (if you approved any driver updates) **export your current third-party drivers**.
   3. Run **only** the actions you approved.
   4. Show a **Before vs. After** summary (RAM freed, Disk space freed) and save a permanent copy of the report in `sessions\<timestamp>\report.html`.
7. If you installed a driver update that requests a restart, do a proper **Start → Power → Restart** once finished!

---

## Step 7: How to Undo / Roll Back Changes (If Anything Ever Feels Off)

Every time you execute actions, `win-opt-agent` creates a timestamped folder inside `win-opt-agent\sessions\YYYYMMDD_HHMMSS\` containing:
- `rollback.ps1` — exact undo commands for every startup item, service, scheduled task, or winget app changed.
- `backups\` — raw backups of your Startup Registry keys, Service states, and exported third-party drivers.
- `audit.jsonl` — complete log of every command run and its output.

### Method 1 — 1-Click Session Rollback
Open PowerShell as Administrator inside the `win-opt-agent` folder and run (replace the folder name with your session):
```powershell
.\run.ps1 -Mode rollback -SessionDir ".\sessions\20261218_120000" -Admin
```
It will **show you every rollback command first** and ask `Execute this rollback script now? [y/N]` before running.

### Method 2 — Windows System Restore (Full PC Time Machine)
1. Press **Windows Key + R**, type `rstrui.exe`, and press **Enter**.
2. Click **Next**, select the restore point named **`win-opt-agent <timestamp>`**, and follow the prompts.

### Method 3 — Roll Back a Single Driver
1. Right-click the **Start** button → **Device Manager**.
2. Double-click the device → **Driver** tab → click **Roll Back Driver**.

---

## Using Bitdefender? Build & Approve One Signed `win-opt-agent.exe`

If you use **Bitdefender** (or another strict antivirus with behavioral monitoring):

1. **Move the folder out of `Downloads`** to a clean path like **`C:\Tools\win-opt-agent`** (Bitdefender applies extra suspicion to anything run out of `Downloads`).
2. **Build your single locally Authenticode-signed executable:**
   - Double-click **`Build-Signed-Exe.bat`** (click **Yes** on the Administrator prompt).
   - It compiles **`C:\Tools\win-opt-agent\dist\win-opt-agent.exe`**, creates a local Windows Code Signing certificate for your PC, installs it into Trusted Root & Trusted Publishers, and signs the `.exe`.
   - *(If you have a `.env` file with your Gemini API key, it automatically copies `.env` into `dist\` too!)*
3. **Approve that ONE `.exe` in Bitdefender (two places):**
   - **Antivirus Exception**: Open **Bitdefender** → **Protection** → **Antivirus** → **Settings** → **Manage Exceptions** → **+ Add an Exception** → select `C:\Tools\win-opt-agent\dist\win-opt-agent.exe` → toggle **Antivirus** ON → **Save**.
   - **Advanced Threat Defense (ATD) Exception**: Open **Bitdefender** → **Protection** → **Advanced Threat Defense** → **Settings** → **Manage Exceptions** → **+ Add an Exception** → select `C:\Tools\win-opt-agent\dist\win-opt-agent.exe` → toggle **Advanced Threat Defense** ON → **Save**.
4. **Launch it:** Right-click **`C:\Tools\win-opt-agent\dist\win-opt-agent.exe`** → **Run as administrator**. Your browser opens the interactive review report automatically—and because `win-opt-agent` now uses native Python/Win32 APIs (`psutil`, `winreg`, `ctypes`, `sc.exe`, `defrag.exe`, `dism.exe`) instead of spawning `powershell.exe -ExecutionPolicy Bypass -File`, Bitdefender stays quiet!

---

## Troubleshooting FAQ

- **"Windows protected your PC" (SmartScreen popup when double-clicking `.bat`)**:
  Because you downloaded the script from GitHub rather than the Microsoft Store, Windows may show a blue SmartScreen warning. Click **More info** → **Run anyway** (or open PowerShell directly and run `.\run.ps1`).
- **"running scripts is disabled on this system" in PowerShell**:
  Run it with bypass for just this one session:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\run.ps1
  ```
- **"Python was not found" even after installing Python**:
  Close PowerShell completely and open a brand-new window. If it still fails, re-run the Python installer, click **Modify**, and ensure **"Add Python to environment variables"** is checked.
- **"Could not create System Restore Point (24h cooldown)"**:
  Windows limits apps to creating 1 automatic restore point every 24 hours by default, or System Protection may be turned off on drive C:. You can turn it on via: Start Menu → search **"Create a restore point"** → select `C:` → **Configure** → **Turn on system protection**.
- **Want to use the Terminal instead of the Browser UI?**
  Run: `.\run.ps1 -UI cli` (or `.\run.ps1 -UI cli -Admin`).
- **Want to run 100% offline even with a `.env` file present?**
  Run: `.\run.ps1 -NoGemini`.
- **Bitdefender or Windows Security flagged a file**:
  Move the repo out of `Downloads` to `C:\Tools\win-opt-agent`, run `Build-Signed-Exe.bat`, and add `C:\Tools\win-opt-agent\dist\win-opt-agent.exe` to both **Antivirus** and **Advanced Threat Defense** exceptions (see section above).


