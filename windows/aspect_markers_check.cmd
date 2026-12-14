@echo off
set "VERSION=2.3"
title A7 IV Aspect Markers Check (read-only) - kit %VERSION%
rem Sony A7 IV (firmware 6.02): read-only check for Backup_write clamp (aspect_bkclamp_a7iv_v1) and 16-ratio Aspect Markers (aspect16_a7iv_v1).
rem Variable Shutter (HIGH_RES_SS) is already 100%% enabled in stock A7 IV 6.02 firmware.
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A7 IV Aspect Markers Check (read-only, zero writes), kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --aspect-markers-check %*
echo.
pause
