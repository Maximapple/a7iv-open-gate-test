@echo off
set "VERSION=2.3"
title A7 IV ARRI LogC4 + AWG4 - kit %VERSION%
rem Sony A7 IV (firmware 6.02): ARRI LogC4 + AWG4 (logc4_a7iv_v1 + awg4_a7iv_v1).
rem OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A7 IV ARRI LogC4 + AWG4, kit %VERSION% ====
echo A7 IV open gate test kit %VERSION% (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --arri-look-only %*
echo.
echo (A7 IV ARRI LogC4 + AWG4, kit %VERSION%, finished)
pause
