@echo off
set "VERSION=2.3"
title A7 IV Native 17^3 User 3D-LUT - kit %VERSION%
rem Sony A7 IV (firmware 6.02): Native 17^3 User 3D-LUT (PPLUT1-4, Display LUT, User1-16 .cube).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
rem 100% volatile RAM-only: redirects LUT cache to tmpfs /tmp_wbshd/l and clamps Backup writes.
cd /d "%~dp0"
echo ==== A7 IV Native 17^3 User 3D-LUT (RAM-only), kit %VERSION% ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --user-3dlut-only %*
echo.
pause
