@echo off
set "VERSION=2.3"
title A7 IV FF 4K 60p & 5.8K 50p - kit %VERSION%
rem Sony A7 IV (firmware 6.02): apply FF 4K 60p/50p, 3.5K OG & 5.8K PAL 50p (RAM-only, 4 atomic steps).
rem OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A7 IV FF 4K 60p/50p, 3.5K OG ^& 5.8K PAL 50p, kit %VERSION% ====
echo A7 IV open gate test kit %VERSION% (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --ff4k60-58k50-only %*
echo.
echo (A7 IV FF 4K 60p/50p ^& 5.8K 50p, kit %VERSION%, finished)
pause
