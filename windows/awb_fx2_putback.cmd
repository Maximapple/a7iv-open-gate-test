@echo off
set "VERSION=2.3"
title A7 IV Put Back FX2 AWB Priority Tuning - kit %VERSION%
rem Sony A7 IV (firmware 6.02): put back FX2 AWB Priority tuning (awb_fx2_a7iv_v1).
rem Restores 3 cpapp-b.bin DMA words in reverse order.
cd /d "%~dp0"
echo ==== A7 IV Put Back FX2 AWB Priority Tuning, kit %VERSION%: awb_fx2_a7iv_v1 01c0f0e5e5e0 ====
echo A7 IV open gate test kit %VERSION% (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --awb-putback %*
echo.
echo (A7 IV Put Back FX2 AWB Priority Tuning, kit %VERSION%, finished)
pause
