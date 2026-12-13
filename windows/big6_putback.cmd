@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
set "VERSION=2.3"
title A7 IV put back Big 6 - kit %VERSION%
rem Sony A7 IV (firmware 6.02): put back the Big 6 step (big6_v1): HOME leaves the movie custom-key lists.
rem Set the key back to another function first.
rem Writes TEMPORARY bytes into the camera's main-processor memory (one step). A cold boot (battery out for 10 seconds) returns it to stock.
cd /d "%~dp0"
echo ==== A7 IV put back Big 6, kit %VERSION%: open_gate_apply.py 5f0726714584, big6_v1 7d08857346d2 ====
echo A7 IV open gate test kit %VERSION% (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --big6-putback %*
echo.
echo (A7 IV put back Big 6, kit %VERSION%, finished)
pause
