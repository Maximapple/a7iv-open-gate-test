@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
set "VERSION=2.3"
title A7 IV Cam ID + Reel# (RAM-only) - kit %VERSION%
rem Sony A7 IV (firmware 6.02): apply camid_bkclamp_a7iv_v1 (level 37) then camid_a7iv_v1 (level 19) in RAM only.
rem Put back with camid_putback.cmd or a 10-second cold boot (battery out).
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
cd /d "%~dp0"
echo ==== A7 IV Cam ID + Reel# (RAM-only), kit %VERSION% ====
echo A7 IV open gate test kit %VERSION% (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --camid-only %*
echo.
echo (A7 IV Cam ID + Reel#, kit %VERSION%, finished)
pause
