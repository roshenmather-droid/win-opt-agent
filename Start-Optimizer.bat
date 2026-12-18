@echo off
title win-opt-agent - Windows Desktop Optimizer
echo Starting win-opt-agent...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" %*
echo.
pause
