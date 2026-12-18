@echo off
title win-opt-agent - Windows Desktop Optimizer (Administrator)
echo Launching win-opt-agent with Administrator privileges...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" -Admin %*
