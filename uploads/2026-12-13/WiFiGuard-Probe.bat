@echo off
chcp 65001 >nul
title WiFiGuard Probe
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0WiFiGuard-Probe.ps1" %*
echo.
echo   Done. Report files are in this same folder.
echo.
pause
