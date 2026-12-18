@echo off
title win-opt-agent - Build Locally Signed Executable (.exe)
echo Requesting Administrator elevation to build and locally sign dist\win-opt-agent.exe...
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%~dp0build_exe.ps1\"'"
