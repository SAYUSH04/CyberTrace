@echo off
rem CyberTrace active response (Day 27). Wazuh runs this on the laptop when a reviewer approves an action
rem in CyberTrace. Installing this file IS the opt-in: laptops without it cannot be changed.
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0cybertrace-ar.ps1"
