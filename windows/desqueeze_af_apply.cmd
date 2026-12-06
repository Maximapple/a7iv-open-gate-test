@echo off
set "VERSION=2.1"
title A7 IV de-squeeze AF/Tracking frames - kit %VERSION%
rem Sony A7 IV (firmware 6.02): desqueeze_af_a7iv_v1 AF/Tracking focus-frame rect gate.
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --desqueeze-af-only %*
echo.
pause
