@echo off
set "VERSION=2.3"
title A7 IV 5.7K playback put back - kit %VERSION%
rem Sony A7 IV (firmware 6.02): put back PL30 then PL20 (5.7K in-camera playback).
rem Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37.
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
rem Take the battery out for 10 seconds afterwards to restore ogfile57r300m1_v4 to stock.
cd /d "%~dp0"
echo ==== A7 IV 5.7K playback put back (PL30 -> PL20), kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --play57-putback %*
echo.
pause
