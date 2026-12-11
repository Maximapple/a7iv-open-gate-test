@echo off
set "VERSION=2.3"
title A7 IV NR Custom Key Menu - kit %VERSION%
rem Sony A7 IV (firmware 6.02): NR Custom Key menu v2 async + 2560p PB classifiers (nrmenu_a7iv_v1, level 37).
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
rem Writes TEMPORARY bytes into main-processor memory. A cold boot (battery out for 10 seconds) returns it to stock.
cd /d "%~dp0"
echo ==== A7 IV NR Custom Key Menu, kit %VERSION%: nrmenu_a7iv_v1 c17d0c66e64c ====
echo A7 IV open gate test kit %VERSION% (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --nr-menu-only %*
echo.
echo (A7 IV NR Custom Key Menu, kit %VERSION%, finished)
pause
