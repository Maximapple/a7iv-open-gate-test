@echo off
set "VERSION=2.3"
title A7 IV Put back 5.7K Open Gate Volatile - kit %VERSION%
rem Sony A7 IV (firmware 6.02): Put back 5.7K Open Gate Volatile.
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --real57-vol-putback %*
echo.
pause
