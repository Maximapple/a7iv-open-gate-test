@echo off
set "VERSION=2.1"
title A7 IV put back True Shutter Angle 3.0 - kit %VERSION%
rem Sony A7 IV (firmware 6.02): put back shutterangle3_a7iv_v1 (True Shutter Angle 3.0).
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --shutter-angle-putback %*
echo.
pause
