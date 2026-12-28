@echo off
title win-opt-agent - Deep Disk Space Saver & Optimizer (Administrator)
echo Launching win-opt-agent in dedicated Disk Saver & Optimizer mode...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" -Mode disk -Admin %*
