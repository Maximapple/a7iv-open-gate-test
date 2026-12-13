@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
set "VERSION=2.3"
title A7 IV open gate beyond 5.7K PAL - kit %VERSION%
rem Open gate BEYOND 5.7K for the Sony A7 IV (firmware 6.02), camera set to PAL (XAVC S 4K 25p): 5760x4224 (default here; add --size 6144x3968, --size 6144x4096, --size 6528x4224 or --size 6528x4288 for the others; the last one is the largest that ran on an FX2). 300 Mbps, file headers at the real size. Ran on a PAL FX2, NOT YET RUN ON AN A7 IV.
rem Writes TEMPORARY settings into the camera's memory. A cold boot (battery out for 10 seconds) returns it to stock.
rem Asks whether the camera is set to NTSC (24p) or PAL (25p, XAVC S 4K only), whether to switch noise reduction off (OFF/ALL), and whether to include the dead/hot-pixel fix (FIX).
rem Extra options are passed on, e.g.  --ntsc  --pal  --nr-off  --nr-on  --nrv-off  --nrs-off  --lim28-off  --ddx-fix  --no-ddx-fix  --dsq-menu  --big6  --si  --si-hevc  --hevc25  --size  --replug  --dry-run  --selftest  --no-cycle  --no-lcd32  --old-lcd  --no-meta  --rate100
rem Cold boot with the battery out before running, and set Proxy Recording to Off.
cd /d "%~dp0"
echo ==== A7 IV open gate beyond 5.7K PAL, kit %VERSION%: open_gate_apply.py 5f0726714584, De-Squeeze menu (--dsq-menu) dsqmenu_v7 9039edd9c097, Big 6 (--big6) big6_v1 9a9fb4da235b ====
echo A7 IV open gate test kit %VERSION% (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply.py" --size 5760x4224 %*
echo.
echo (A7 IV open gate beyond 5.7K PAL, kit %VERSION%, finished)
pause
