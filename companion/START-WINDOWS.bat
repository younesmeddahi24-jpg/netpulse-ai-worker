@echo off
title NetPulse AI Local Power Companion (by Zytron)
echo ======================================================
echo  NetPulse AI — 1-Klik Installer & Companion Launcher
echo ======================================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
echo.
echo Companion gestopt. Druk op een toets om te sluiten...
pause >nul
