@echo off
set "VERSION=2.3"
title A7 IV Aspect Markers Put Back - kit %VERSION%
rem Sony A7 IV (firmware 6.02): put Aspect Markers and Backup_write clamp back to stock (RAM-only).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A7 IV Aspect Markers Put Back (RAM-only), kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --aspect-markers-putback %*
echo.
pause
