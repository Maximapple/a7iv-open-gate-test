@echo off
set "VERSION=2.3"
title A7 IV Check NR Custom Key Menu - kit %VERSION%
rem Sony A7 IV (firmware 6.02): read-only check for NR Custom Key menu (nrmenu_a7iv_v1, level 36).
cd /d "%~dp0"
echo ==== A7 IV Check NR Custom Key Menu, kit %VERSION%: nrmenu_a7iv_v1 450590a4d053 ====
echo A7 IV open gate test kit %VERSION% (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --nr-menu-check %*
echo.
echo (A7 IV Check NR Custom Key Menu, kit %VERSION%, finished)
pause
