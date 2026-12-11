@echo off
set "VERSION=2.3"
title A7 IV Non-Sony Lens AF Bypass - kit %VERSION%
rem Sony A7 IV (firmware 6.02): Erlla Method 05 non-Sony lens AF capability bypass (lens_af_bypass_a7iv_v1).
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
rem Writes TEMPORARY bytes into coprocessor RAM via DMA (1 word at 0x997618 in cpapp-b.bin).
rem Put back with lens_af_bypass_putback.cmd or a 10-second cold boot (battery out).
cd /d "%~dp0"
echo ==== A7 IV Non-Sony Lens AF Bypass, kit %VERSION%: lens_af_bypass_a7iv_v1 cfdaaa7f1cdf ====
echo A7 IV open gate test kit %VERSION% (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --lens-af-bypass-only %*
echo.
echo (A7 IV Non-Sony Lens AF Bypass, kit %VERSION%, finished)
pause
