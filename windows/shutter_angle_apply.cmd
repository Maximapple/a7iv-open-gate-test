@echo off
set "VERSION=2.1"
title A7 IV True Shutter Angle 3.0 - kit %VERSION%
rem Sony A7 IV (firmware 6.02): True Shutter Angle 3.0 (shutterangle3_a7iv_v1).
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
rem Writes TEMPORARY hooks/cave into appFw.so in camera RAM (zero flash/NVRAM writes).
rem Put back with shutter_angle_putback.cmd or a 10-second cold boot (battery out).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --shutter-angle-only %*
echo.
pause
