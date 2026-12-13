@echo off
set "VERSION=2.3"
title A7 IV Suppress Popups Apply - kit %VERSION%
rem Sony A7 IV (firmware 6.02): Erlla Method 13 popup suppression (hs10bit_a7iv_v1 + ntscpal_a7iv_v1, level 37).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
rem 100%% volatile RAM-only appFw.so patches. hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot).
cd /d "%~dp0"
echo ==== A7 IV Suppress Popups Apply, kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
echo hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot).
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --suppress-popups-only %*
echo.
pause
