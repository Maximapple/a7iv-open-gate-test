# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""Apply an open-gate state to a Sony A7 IV (firmware 6.02) for this power-on: 4K (3840x2560) or, with --real57,
5.7K (5760x3840), or with --size 6912x2880 (6.9K, 2.4:1: the whole 3:2 sensor squeezed vertically) or, on PAL, one of
five sizes beyond 5.7K up to 6528x4288, each with the rear screen at 3:2 and the C3 de-squeeze preview cycle (3:2 -> 2:1 -> 2.25:1 -> 2.4:1).
The MP4 headers say the file's real size, so editors open it at 3:2 without a remux (Sony's XML still says
3840x2160 16:9). 5.7K is coded without B pictures (no duplicate frames); the camera does not play 5.7K files back.

Temporary: memory only. A cold boot (battery out for 10 seconds) returns the camera to stock.
Run it through open_gate_4k.cmd or open_gate_5.7k.cmd, or on macOS through macos/open_gate_4k.command or
macos/open_gate_5.7k.command; 6.9K and the sizes beyond 5.7K through open_gate_6.9k.cmd, open_gate_beyond_5.7k_pal.cmd, the desktop
window or the app.
It asks whether the camera is set to NTSC (24p) or PAL (25p, XAVC S 4K only); step 2 differs between the two.
It also asks whether to switch the camera's movie noise reduction off (temporal and spatial: two more steps).
All the steps go to the camera in ONE USB connection (one_session.py): no unplugging between steps.

    --ntsc / --pal   answer that question on the command line
    --nr-off / --nr-on   temporal + spatial noise reduction off, or kept, without the question
    --nrv-off / --nrs-off   temporal 3DNR off alone / spatial CamNrs off alone
    --lim28-off      high-ISO post-spatial limiter LIM28 off (combines with --nr-off or --nrs-off via nrslim28off_v1)
    --nr-off-only    apply only the noise reduction switch(es) (standalone; defaults to temporal + spatial)
    --nr-putback     put back the noise reduction switch(es) (level 17; defaults to temporal + spatial)
    --dsq-menu   one more step: Sony's De-Squeeze Display menu item in movie and stills (MENU > Display Option),
                 with 3:2, 2:1, 2.25:1, 2.39:1, 2.55:1 and 1.33V / 1.5V / 1.6V / 1.7V for a lens turned 90
                 degrees, on a custom key; one setting for both modes
    --ddx-fix    open-gate dead/hot-pixel fix (Issue #18, two atomic steps: cave then commit; redirects open-gate DDX
                 lookup to Sony's full-sensor 0x8000 BASE list). OFFLINE-EMULATED ONLY — not yet run on an A7 IV
    --no-ddx-fix     skip the open-gate dead/hot-pixel fix without asking
    --ddx-fix-only     apply only the open-gate dead/hot-pixel fix (standalone or on top of an open-gate state)
    --ddx-fix-putback  put back the open-gate dead/hot-pixel fix (restores commit word first, then zeroes cave)
    --big6       one more step: Sony's HOME function on the movie custom keys, which opens the Big 6 Home Screen
                 (frame rate, shutter, ISO, white balance, iris, look); ran on an A7 IV: works
    --big6-only      apply only the Big 6 step (standalone or on top of an open-gate state)
    --big6-putback   put back the Big 6 step (HOME leaves the movie custom-key lists)
    --ibis-roll-lock          append 4-axis Anamorphic IBIS Roll Lock (ibisroll_a7iv_v1, level 16; OFFLINE-EMULATED ONLY)
    --ibis-roll-lock-only     apply only ibisroll_a7iv_v1 (level 16; standalone or on top of open-gate state)
    --ibis-roll-lock-putback  put back ibisroll_a7iv_v1 (level 17; restores 5 cpapp-b.bin DMA words in reverse order)
    --shutter-angle           append True Shutter Angle 3.0 (shutterangle3_a7iv_v1, level 37; OFFLINE-EMULATED ONLY)
    --shutter-angle-only      apply only shutterangle3_a7iv_v1 (level 37; standalone or on top of open-gate state)
    --shutter-angle-putback   put back shutterangle3_a7iv_v1 (level 38; restores 15 appFw.so hooks & zeroes cave)
    --cineei                  append Cine EI / Base ISO (800/2500) / Exposure Index bundle (bkclamp3 + ceiiso + cineei2; OFFLINE-EMULATED ONLY)
    --cineei-only             apply only the 3-step Cine EI bundle (standalone or with --check / --putback)
    --cineei-putback          put back the 3-step Cine EI bundle in reverse order (cineei2 -> ceiiso -> bkclamp3)
    --ff4k60-58k50-only       apply Uncropped FF 4K 60p/50p + 3.5K 60p OG + 3.5K HD + 5.8K PAL 50p (4 atomic RAM-only steps; OFFLINE-EMULATED ONLY)
    --ff4k60-58k50-putback    put back the 4 ff4k60_58k50 steps in reverse order (appFw.so -> av-cam/libmpr -> cpapp-b commit -> cpapp-b cave)
    --size       6912x2880 (NTSC or PAL), or PAL only 5760x4224 / 6144x3968 / 6144x4096 / 6528x4224 / 6528x4288 (ran on a PAL FX2)
    --si         XAVC S-I 4K (All-Intra) as well (4K or 5.7K)          --si-hevc   XAVC S-I 4K recorded as HEVC, I pictures only
    --hevc25     PAL only: XAVC S 4K 25p 4:2:2 10-bit records HEVC (H.265) (two code words)
    --replug     the old way: each step in its own USB connection, with an unplug and replug in between
    --no-cycle   leave out the C3 cycle        --no-lcd32   leave out the rear screen 3:2 and the C3 cycle
    --old-lcd    the rear-screen steps as before 2026-11-21 (no focus frames on the rear screen)
    --rate100    5.7K: the menu's own bit rate (at most 100 Mbps) instead of 300 Mbps on the 100M record settings
                 (the encoder step of 2026-11-20: B pictures, headers 3840x2160)
    --no-meta    the encoder step without the header size (headers 3840x2160, as before 2026-11-24)
    --dry-run    show what would be sent       --selftest   each step's self-test on a simulated camera
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAP = HERE.parents[1]
RUNNER = HERE / "ct6_level1_run.py"
LISTER = MAP / "camera_tests" / "CT1_usb_first_contact" / "ct1_stage2_service.py"
PRIVATE = MAP.parent / "camera_private"
FIRMWARE = "6.02"
KIT_NAME = "A7 IV open gate test kit"
KIT_VERSION = "2.3"                              # shown by every launcher; the app's versionName goes with it
KIT_BUILD = "6c646ec3c117a5174a824716284af453"   # this kit's build id (also in ct1_common.py: every session manifest records it)
CREDIT = ["%s %s (build %s) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern" % (KIT_NAME, KIT_VERSION, KIT_BUILD),
          "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."]
# level, design, SHA-256 of the pinned library (the runner refuses any other), where the runner puts the outcome, what the step is
BASE = [
    (13, "dmmwb4688_v1", "938f9baf7d9d77a4163cc3568341614e1023dea1a4c4210bc85975ae437a6009", "level1314", "the raw write buffer made taller"),
    (5, "ogsq_v3", "527c12d151824a5431dafc46693033ea53add09b96dd59e39aa975139e454446", "level56", "the full-height picture, every sensor row"),
]
PIC_57N = (5, "og57n_v1", "2ad88f667330657007d7666a0d88c651d77a7d9f6487b39c88640e85aac1f7b4", "level56", "the full-height picture, 5760x3840 out of the first scaler, the firmware's own column geometry")
# 2026-11-20: the anamorphic-native 2.4:1 state for 1.6x lenses (file 6912x2880; F907). Two first-scaler variants for the same file.
PIC_AN7008 = (5, "ogan7008_v1", "1a38d659b36173dfdbc8f064de324dfde68f0b21d13bdc62919f0e023be974a8", "level56", "the full-height picture, 7008x2920 out of the first scaler: every sensor column one to one, rows reduced 1.6 times")
OUT_AN69 = (16, "ogan69cp_v1", "54f3225321135c6553fa273929502673237357fea9bf4c2c6c52103c61739eb8", "level1617",
            "four scaler units, a buffer for the output picture (30.8 MB units) and its id in the size table, the output size 6912x2880")
ENC_AN69 = (19, "ogfile69_v1", "a3a6e068c53bc49adecfb48e55894c5310effdfa8fe0948123c03350165b32e0", "level1920",
            "the encoder side for 6912x2880: both cores, memory, XAVC HS 4K and XAVC S 4K")
# 2026-12-01 (the owner: "add the 6.9K 2.4x vertical from the a7iv i was privately testing to all 3": the whole 3:2 sensor area squeezed vertically into
# 6912x2880, 2.4:1; modding/OG69K_PORT.md): the encoder step brought up to the 5.7K state's (300 Mbps on the 100M+ settings, I and P pictures only, the HEVC
# first picture shown, MP4 headers saying 6912x2880; ogfile69r300m1_v4 = ogfile69_v1 + what ogfile57r300m1_v4 gained), and the PAL sensor step (mode 0x880).
# The proven state (F908, 2026-11-20, NTSC, XAVC HS 4K 24p) used ogfile69_v1, which --no-meta puts back.
ENC_AN69_V4 = (19, "ogfile69r300m1_v4", "ce9336515168f7d2f2c3f00e422bef09a26bc784251ba24f0da514159c635811", "level1920",
               "the encoder side for 6912x2880 at 300 Mbps on the 100M settings, I and P pictures only, the MP4 headers saying 6912x2880")
PAL_AN7008 = (5, "ogan7008_880_v1", "c05b6b42a762b0ce1ef13a3923fd792384fda04b74f8fa276029465110fade5f", "level56",
              "the full-height picture, 7008x2920 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p)")
# 2026-12-01 (the owner: "add in the HEVC S-I change to the public a7iv repo" and "port the additional ... framerates from the FX2 repo ... both in H265/HEVC options"):
# the codec options of the public states. --si / --si-hevc: one level 19 step right after the state's encoder step (XAVC S-I 4K, AVC all-intra: ENC_SI_2560 / ENC_SI_57;
# XAVC S-I 4K recorded as HEVC, I pictures only: ENC_SIH_2560_P1 / ENC_SIH_57_P1, the fallback design that recorded at 5.7K, F1017). --hevc25: PAL only, the two
# appFw.so words that make XAVC S 4K 25p 4:2:2 10-bit record HEVC (the FX2 kit's pull request 19, which ran on a PAL FX2; hevc25_v1 = both words in one step).
# modding/OGSI_PORT.md, OGHEVC25_PORT.md. NOT RUN on an A7 IV, except the 5.7K S-I steps (F1014, F1017).
ENC_SIH_2560_P1 = (19, "ogfilesih2560p1_v1", "ee296a456f87cb84170f00796c4e92057fb938572a04e00ef6bcdfc82bab0912", "level1920",
                   "XAVC S-I 4K recorded as HEVC with I pictures only at 3840x2560 (XAVC HS's I/P channel with a GOP of one picture, Sony's 300 Mbps figures)")
HEVC25 = (19, "hevc25_v1", "ac4b24cad1872c91be03a892a831109f82a15a4f87813bde73867897050c6132", "level1920",
          "two instructions of the camera application's code: XAVC S 4K 25p 4:2:2 10-bit records HEVC (H.265) instead of AVC (record path and status path)")
OUT_2560 = (16, "outsz2560_v1", "af755e0b5dc17586565947f49cc4be839d1cdef6dfd2db739b9123db53ab59d7", "level1617", "the output size 3840x2560")
ENC_HS_S = (19, "ogfile2560_hs_s_v1", "7a354f584b36bc38309f8257cd04784c6d245d3de2ae8e4a96a7b3ca0a21a7a2", "level1920", "the encoder side for XAVC HS 4K and XAVC S 4K")
OUT_57 = (16, "og57cp_v3", "eb14cbfff320dd8b23e5fd70326a115fc23350029e7dbe187b9979301dd6d599", "level1617",
          "four scaler units, a buffer for the output picture (30.8 MB units) and its id in the size table, the output size 5760x3840")
LCD_32 = (16, "lcdfill_v2", "1393e38434ac21b2f1050cde5534fb06feed459bd9c837e0d5d69a0a0bd2f22c", "level1617",
          "the rear screen at 3:2 with the focus frames: the squeezed live view stretched over the whole 3:2 panel (F791), and the frame "
          "tables set to that rectangle (v2; works on the camera, F968)")
CYCLE = (19, "lcdcycle_v6", "64a67f1f7d541e9946e1084a382884d11b11f17031cc29a746e18e0d1b58fe10", "level1920",
         "the C3 key steps the rear-screen preview 3:2 -> 2:1 -> 2.4:1 in movie mode and keeps the focus frames (appFw code; v6 = v5, which "
         "works on the camera, F858, plus the frame tables; works on the camera in 3:2, F968)")
# The steps as they were before 2026-11-21 (no focus frames on the rear screen, F966): --old-lcd puts them back in place of the two above.
LCD_32_V1 = (16, "lcdfill_v1", "1141376a1dd43614a6b9950fd89b7449d292adceaecc254a4561a1f18c4cb57d", "level1617",
             "the rear screen at 3:2: the squeezed live view stretched over the whole 3:2 panel (F791; no focus frames, F966)")
CYCLE_V5 = (19, "lcdcycle_v5", "590a450de873e70bce6b5a7414183aa46892e71e2afa5ac6b54055380c5d728c", "level1920",
            "the C3 key steps the rear-screen preview 3:2 -> 2:1 -> 2.4:1 in movie mode (appFw code; v5, works on the camera, F858; no focus frames, F966)")
# 2026-11-24 (the owner: "port the in between 1.5x/2.25:1 ratio for C3"): v6 with a fourth state 2.25:1 for 1.5x anamorphic lenses between 2:1
# and 2.4:1 (build/build_lcdcycle_v7.py, F988). Same cave and hook as v6, so it needs a cold boot first if v6 is in place. Used by the meta tests.
CYCLE_V7 = (19, "lcdcycle_v7", "306b255606bd39454785e40e9244ab004db6646d362f524eb6c45008fbe748ae", "level1920",
            "the C3 key steps the rear-screen preview 3:2 -> 2:1 -> 2.25:1 -> 2.4:1 in movie mode and keeps the focus frames (appFw code; v7 = v6, "
            "which works on the camera, F969, plus the 2.25:1 state for 1.5x lenses)")
CYCLES = (CYCLE, CYCLE_V5, CYCLE_V7)
# 2026-11-29 (the owner: "add the new menu desqueeze options"): Sony's De-Squeeze Display menu item as the rear-screen preview setting, in
# movie mode: 3:2, 2:1, 2.25:1, 2.39:1, 2.55:1 and, for a lens turned 90 degrees, 1.33V / 1.5V / 1.6V / 1.7V; on a movie custom key. Since the
# same day dsqmenu_v6 (the owner: "add 1.7x (2.55:1) for horizontal and vertical desqueeze"; v5 + the 1.7x pair; v4, seven of these choices,
# works on the camera, F1225). Since the same day dsqmenu_v7 (the owner: "allow it to work stills mode as well"): the nine choices in movie
# AND on stills, one setting for both previews, on a movie or stills custom key. Main-processor memory (im.elf) through /proc/self/mem; it
# drives the preview lines lcdfill_v2 and lcdcycle_v7 set up, so it goes last and needs both. --dsq-menu.
# 2026-12-05: Sony's HOME custom-key function on the A7 IV's movie custom keys, so a movie key opens Sony's Big 6 Home Screen (the FX2's;
# complete in this firmware). Three bytes of the custom-key table in main-processor memory; independent of every other step. --big6.
# Built and emulated; ran on an A7 IV and works (2026-12-06, the owner: confirmed in full).
BIG6 = (37, "big6_v1", "9a9fb4da235bb91a25652af56f7606af22dc623dc12a78559e5bce7a1f3038cd", "level3638",
        "Sony's HOME function on the movie custom keys: a key set to HOME opens the Big 6 Home Screen (big6_v1)")
BIG6_PB = (38, "big6_v1", "7d08857346d214de656b9bb4389ddf09bb158e43121bcb46dac41648ef4491c8", "level3638",
           "put back Sony's custom-key table: HOME leaves the movie custom-key lists (big6_v1)")
BIG6_NOTES = ["MENU > Setup > Custom Key (movie): set a key other than C3 to HOME (the C3 de-squeeze cycle keeps C3).",
              "In movie, that key opens Sony's Big 6 Home Screen: frame rate, shutter, ISO, white balance, iris and the picture look.",
              "The same key, or the dial on stills, leaves it. Sony shows a caution where it is not allowed (stills, Direct Rec).",
              "Three bytes of the camera's custom-key table in main-processor memory; independent of every other step.",
              "Ran on an A7 IV: works."]
DSQ_MENU = (37, "dsqmenu_v7", "9039edd9c097095c0af505e417f7e3340f523f112f761e35d767a0c94d7f7367", "level3638",
            "the De-Squeeze Display menu item: 3:2, 2:1, 2.25:1, 2.39:1, 2.55:1, 1.33V, 1.5V, 1.6V, 1.7V in movie and on stills, and a custom "
            "key (dsqmenu_v7)")
ENC_57 = (19, "ogfile57_v1", "aa1f318fafe1a71a5286b076c2f4fc274f68f196aeaf9bf8518b4841dd2c5f8a", "level1920",
          "the encoder side for 5760x3840: both cores, memory, XAVC HS 4K and XAVC S 4K")
# 2026-11-21, a test the owner asked for: ENC_57 with the 100M record settings at 300 Mbps (build/build_og57.py --rate300; the rate figures and
# the level of Sony's own dormant 5760x3240 profiles). Works on the camera and the blocking seen at 100 Mbps is gone (F971): step 4 of the
# 5.7K state since 2026-11-21. ENC_57 is what --rate100 puts back.
ENC_57_300 = (19, "ogfile57r300_v1", "56f4af121f1b944fb50e94924035af3212b4e041ee3393e39d20d90a08693c75", "level1920",
              "the encoder side for 5760x3840 with the 100M record settings at 300 Mbps: both cores, memory, XAVC HS 4K and XAVC S 4K")
# 2026-11-24, after F981 (the owner: "Fix the frame offset, then Extend M=1 to XAVC S"): M = 1 in all 29 descriptors and the recorder's edit
# list starting at 0 (build/build_og57.py --rate300 --m1all). Since 2026-11-24 (F986) v3: v2's site 0x118004 did not reach a normal recording's
# edit list (C0556 still started one frame in); v3 changes 0x11f4e0 in 0x11f030 instead, for HEVC only (AVC's one frame is right, C0557).
ENC_57_300_M1ALL = (19, "ogfile57r300m1_v3", "65e77094e90af45556ed9ae3c743b538f716ffc325a7b2629b41bdc5f606b36c", "level1920",
                    "the encoder side for 5760x3840 at 300 Mbps on the 100M settings, every record setting of XAVC HS 4K and XAVC S 4K "
                    "with I and P pictures only (M = 1), and an HEVC recording's MP4 edit list starting at 0 (one libmpr.so instruction)")
# 2026-11-24 (the owner: "add the correct metadata tags inside the sony stream so we dont have to remux with ffmpeg"; F987, modding/MP4_META.md):
# the MP4 headers (tkhd, the stsd entry, Sony's PROF box) state the stream's own size. Sony's XML stays 3840x2160 16:9.
ENC_HS_S_V2 = (19, "ogfile2560_hs_s_v2", "cbd83147596c92ba5c5f715fc336d09839576a94673af2644b4021fa2f60964d", "level1920",
               "the encoder side for XAVC HS 4K and XAVC S 4K, and the MP4 headers saying 3840x2560 (v1 plus two libmpr.so heights)")
ENC_57_300_M1_V4 = (19, "ogfile57r300m1_v4", "cbd9c4e942676ca29f62acd966ba73750919d416c0641dbe7447c471480296ad", "level1920",
                    "the encoder side for 5760x3840 at 300 Mbps on the 100M settings, I and P pictures only in every record setting, an HEVC "
                    "recording's edit list starting at 0, and the MP4 headers saying 5760x3840 (v3 plus nine libmpr.so sites)")
# 2026-11-25 (the owner: "can we make a new test script that applies the same open gate to XAVC S-I 4K mode?"; build/build_ogfile_si.py): one more
# level 19 step after the state's step 4, for XAVC S-I 4K (AVC intra 4:2:2 10-bit, both encoder cores) at 23.98p/25p. Data only; it shares no byte
# with step 4 (build/emu_ogfilesi_on_state.py). Not run on a camera when written.
ENC_SI_2560 = (19, "ogfilesi2560_v1", "d8bba034c1ecb5e476f839ee0fe362423eefadbf032d4e82187553d11fa6fe49", "level1920",
               "the encoder side for XAVC S-I 4K at 3840x2560: the encoder request (libmpr.so comb row 9), the four S-I 4K 24p/25p descriptors "
               "and their profiles")
ENC_SI_57 = (19, "ogfilesi57_v1", "62fa8f86f367255dde5f9924b15b7204dc30233072538d7a43673e047e04b5d9", "level1920",
             "the encoder side for XAVC S-I 4K at 5760x3840: the encoder request (libmpr.so comb row 9), the four S-I 4K 24p/25p descriptors "
             "and their profiles, Level 6")
# 2026-11-25 (the owner, after ENC_SI_57 worked at 24p, F1014: "build a variant of the 5.7K S-I script, and attempt to make it use HEVC in S-I mode
# (so I frames only)"; build/build_ogfile_sih.py): the same place in the 5.7K state, INSTEAD of ENC_SI_57. XAVC S-I 4K is asked as HEVC, coded as
# I pictures only, in an hvc1 MP4. ENC_SIH_57 is an HEVC intra channel (PredMode 0, as HEIF stills; S-I's 240M/250M per-picture budget);
# ENC_SIH_57_P1 (--hevc-gop1) is the fallback: the I/P channel XAVC HS uses at 5.7K, with a GOP of one picture. Not run when written.
ENC_SIH_57 = (19, "ogfilesih57_v1", "d7427d2c895a52fa2b16e7d48aecb8fa3f0de67b192f8274e0b175a11387be98", "level1920",
              "XAVC S-I 4K recorded as HEVC 4:2:2 10-bit, I pictures only, at 5760x3840: an HEVC intra channel (PredMode 0, M 0, N 1, S-I's own "
              "bits per picture) in an hvc1 MP4")
ENC_SIH_57_P1 = (19, "ogfilesih57p1_v1", "0c605aea3853809c23c0c8da53756d4c31711b77262d96db376a210392f6d095", "level1920",
                 "XAVC S-I 4K recorded as HEVC 4:2:2 10-bit, I pictures only, at 5760x3840: the I/P channel of XAVC HS with a GOP of one picture "
                 "(PredMode 1, M 1, N 1, Sony's 300 Mbps figures) in an hvc1 MP4")
# 2026-11-25, after ENC_SIH_57_P1 worked (F1017) with a 10-picture rate-control cycle (every 10th picture ~3x the bits, ~13 QP finer): two
# bisection variants on the same channel, about 300 Mb/s as bits per picture. --hevc-gop1-intrarc: the intra rate-control set-up of AVC S-I and
# HEIF (M 0, rates 0, per-picture budget); --hevc-gop1-bits: ENC_SIH_57_P1 plus the per-picture budget. Not run when written.
ENC_SIH_57_P2 = (19, "ogfilesih57p2_v1", "5c62681a84ed6884e36a5acc9b175de91b1782c9a64246674bcd6af1cd46ef7f", "level1920",
                 "XAVC S-I 4K as HEVC, I pictures only, 5760x3840: the I/P channel with the intra rate-control set-up (M 0, N 1, rate fields 0, "
                 "about 300 Mb/s as bits per picture)")
ENC_SIH_57_P3 = (19, "ogfilesih57p3_v1", "4266fef9a657418aee507751f307d0daf3878a3dce9b41b044455efe1ff98ab8", "level1920",
                 "XAVC S-I 4K as HEVC, I pictures only, 5760x3840: the --hevc-gop1 step plus a per-picture budget of about 300 Mb/s")
# 2026-11-21: step 2 for a camera set to PAL: the same design moved to drive mode 0x880, which PAL uses for full-frame 4K 25p, with the
# stored record of that mode in the PAL family's bytes (build/build_mode880.py). Keyed by the NTSC design's name. A state whose step 2
# is not here has no PAL build. Both applied and worked on the camera on 2026-11-21 (F965).
PAL_SQ = (5, "ogsq880_v1", "f7db0d936713a2a41acdfc7746828ea7d0a201b32fc58a166529bbf519620636", "level56",
          "the full-height picture, every sensor row, in drive mode 0x880 (camera set to PAL, 25p)")
PAL_57N = (5, "og57n880_v1", "e2908a73cecab247d5d37be5d757beeb9a1c30fcf60f55aa0a481b93af527760", "level56",
           "the full-height picture, 5760x3840 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p)")
PAL = {"ogsq_v3": PAL_SQ, "og57n_v1": PAL_57N, "ogan7008_v1": PAL_AN7008}
# 2026-11-26 (the owner: "open gate in S35 mode for 50p and 60p ... a 3840x2560 option and a ~4672x3114 ... option"; build/build_og_s35.py,
# modding/OGS35_TEST.md): Super 35 4K at 59.94p (NTSC) and 50p (PAL) runs drive mode 0x821. Step 1 is the sensor side: the sensor's own window
# 4672x3120 from row 774 in a new register-matrix column (0x821 only), the mode's tables and picture records, and its stored record. The library
# carries the NTSC and the PAL record (MULTI_REC) and writes the one the camera holds, so the same step serves both. No raw-buffer step: the
# 3,136-row stage fits the stock raw write buffer (3,958 rows). The encoder steps set up 59.94p and 50p only. None of this has run on a camera.
PIC_S35SQ = (5, "og35sq_v1", "d9ad9728f4b388acc53c7fb2af568a4602b90fbba68a1fc0d0dc5832f963863a", "level56",
             "the Super 35 window made 3:2 (4672x3120 from sensor row 774, drive mode 0x821, a new sensor-register column), squeezed into the stock "
             "4336x2438 first-scaler picture")
PIC_S35N = (5, "og35n_v1", "d79527c8f4f028cf2324414b71d9afcba1e86d77eb318c636d4e230c55172c86", "level56",
            "the Super 35 window made 3:2 (4672x3120 from sensor row 774, drive mode 0x821, a new sensor-register column), 4672x3120 out of the "
            "first scaler, one to one")
UNITS2 = (16, "units2_v1", "8b773f08b551f8b8d95422a524ecf11802d614ab2ae771618bfe68100b87e152", "level1617",
          "the unit-count setting to 0: two scaler units for 4K (the owner's camera comes up with four since 2026-11-19, F800)")
# Test 0 of request 77 (the owner: "Build band test"; build/build_og_s35_band.py): the same sensor side, but the first crop takes the STOCK band
# back out of the taller window, so everything after it is stock. One step, on a stock camera: the picture must look exactly like stock S35 4K.
PIC_S35BAND = (5, "og35band_v1", "55401f055f384769e1459722e147267b669a769e86eb1de490f045b8b31c363f", "level56",
               "the Super 35 sensor window made 3:2 (4672x3120 from sensor row 774, drive mode 0x821, a new sensor-register column), the first crop "
               "taking the stock 4672x2628 band back out of it: everything after it stock")
PAL.update({"og35sq_v1": PIC_S35SQ, "og35n_v1": PIC_S35N, "og35band_v1": PIC_S35BAND})     # one library for NTSC and PAL (the stored record's two variants)
S35_TESTS = ("s35-2560", "s35-native", "s35-band")
# 2026-11-27, request 78 (the owner: "temporal noise reduction can be disabled and spatial can be turned down or even to 0, make a plan to
# implement this in a test script with the open gate modules we have so far (4k, 5.7k 300mbps)"). build/build_nr_words.py, modding/NR_TEST.md.
# NRV_OFF is the firmware's own override for the temporal stage; NRS_GATE is an experiment on the spatial stage (--spatial). Both go last, so a
# refusal leaves the open gate state before them complete. Not run on a camera.
NRV_OFF = (16, "nrvoff_v1", "767a7baffb48446f6cf6e950a3e4376719207fd57f4606d69ab76246869e3385", "level1617",
           "temporal noise reduction off in movie: the firmware's own override byte for the temporal stage's functions, 0 to 1")
# 2026-11-27 (the owner: "trace and find out where spatial noise reduction happens and how to control it"; F1053): the spatial stage's own
# developer switch. Replaces NRS_GATE behind --spatial; NRS_GATE stays pinned but no flag uses it. Not run on a camera.
NRS_OFF = (16, "nrsoff_v1", "5ff2dc8e4988f00c9bf52b0d89416535705616c4506d6201a25ff9c4a608e199", "level1617",
           "spatial noise reduction off: the firmware's own developer switch CamNrOnOff (byte 0x1a39189), 0 to 1")
NRV_OFF_PB = (17, "nrvoff_v1", "306a1bd783b51aab75571a422e09cc54b0a724d3123925ffae2adc237252818a", "level1617",
              "put back temporal noise reduction override (byte 0x143ca55, 1 to 0)")
NRS_OFF_PB = (17, "nrsoff_v1", "16d02878efff93f5a3f81dc36d521f9241e7b92a59318dc617326c5a455d641b", "level1617",
              "put back spatial noise reduction developer switch CamNrOnOff (byte 0x1a39189, 1 to 0)")
LIM28_OFF = (16, "lim28off_v1", "7f8bed7a0f648d491da9ab801935a8e8e92a89d2ffc13491db11d50cd676e8e6", "level1617",
             "high-ISO noise/edge limiter off: S_LIM28_ONOFF (byte 0x1a3918b), 0 to 1 (offline-emulated)")
LIM28_OFF_PB = (17, "lim28off_v1", "38cd04019fc8a4ccc1fc5d84e103486d2419d42dea626a83ad861a376b118fee", "level1617",
                "put back high-ISO limiter switch S_LIM28_ONOFF (byte 0x1a3918b, 1 to 0)")
NRSLIM28_OFF = (16, "nrslim28off_v1", "81d91dd220167ba05efa203b35369c2350208a16318dd464d78a7f566de217cc", "level1617",
                "spatial NR + high-ISO limiter off: CamNrOnOff (0x1a39189) + S_LIM28_ONOFF (0x1a3918b) -> 1 (LIM28 offline-emulated)")
NRSLIM28_OFF_PB = (17, "nrslim28off_v1", "2effbfa3f7b0991906f47f1e4153b04b18ee8c6b2040248c987c81656f8046bb", "level1617",
                   "put back spatial NR + high-ISO limiter (CamNrOnOff 0x1a39189 and S_LIM28_ONOFF 0x1a3918b, 1 to 0)")
# Open-gate dead/hot-pixel fix (Issue #18, contrib/a7iv/ddxbase): atomic 2-step RAM-only redirect in cpapp-b.bin.
# Step 1 writes 39 Thumb-2 cave words into dead-zero .text tail 0xb10f40..0xb10fdc; step 2 commits 1 single 4-byte word at 0x7d9ea4.
# Putback restores 0x7d9ea4 FIRST, then zeroes the cave. OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL A7 IV HARDWARE
# (same root cause & mechanism hardware-proven on ZV-E1 2.02, ArcaneLantern/zve1-open-gate-test#34).
DDX_CAVE = (16, "ddxbase_a7iv_cave_v1", "1b5f515cf435ff90351c68b5032a13c20549d474ac4eff514395af5dd45e6e45", "level1617",
            "open-gate dead/hot-pixel fix step 1 (cave: 39 Thumb-2 words at 0xb10f40..0xb10fdc, unreachable until commit)")
DDX_COMMIT = (16, "ddxbase_a7iv_commit_v1", "f8c422ca08a8d556ba5a3ae4b46a78e52cb57dfede71636afa18927e468cbb62", "level1617",
              "open-gate dead/hot-pixel fix step 2 (1 atomic commit word at 0x7d9ea4 -> BASE 0x8000 DDX lookup)")
DDX_COMMIT_PB = (17, "ddxbase_a7iv_commit_v1", "34154d50984f757ecec0520598fd7b54c9920b178e663a91fca141637133cd89", "level1617",
                 "put back open-gate dead/hot-pixel fix step 1 (restore commit word at 0x7d9ea4 first)")
DDX_CAVE_PB = (17, "ddxbase_a7iv_cave_v1", "0995b6c83dbebcb3ff4a6b3ec2a8213738b89d1a4e8e5c80b21b667c777dca75", "level1617",
               "put back open-gate dead/hot-pixel fix step 2 (zero 39 cave words at 0xb10f40..0xb10fdc)")
DDX_NOTES = [
    "Open-gate dead/hot-pixel fix (ddxbase_a7iv_v1, Issue #18): redirects open-gate 0x08c0/0x28c0 (NTSC) and 0x0880/0x2880 (PAL)",
    "defect-pixel lookups (rect_h > 3958) to Sony's full-sensor 0x8000 BASE defect list; stock 16:9, S35, and still modes pass through untouched.",
    "OFFLINE-EMULATED ONLY (21/21 Unicorn checks pass) — NOT YET RUN ON PHYSICAL A7 IV HARDWARE (same mechanism hardware-proven on ZV-E1 2.02).",
]
# 4-Axis Anamorphic IBIS Roll Lock (contrib/a7iv/ibisroll): 5 DMA words in cpapp-b.bin (Pitch/Yaw/X/Y preserved).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
AWBPRIO97 = (16, "awbprio97_a7iv_v1", "31512e0f900df09a55db5748e3c61e407c98778bbeec3661013d1f8a6a8b44ab", "level1617",
             "apply awbprio97_a7iv_v1 (FX2-style AWB priority erlla-97: -1/0/97, volatile CP RX only; OFFLINE-EMULATED ONLY)")
AWBPRIO97_PB = (17, "awbprio97_a7iv_v1", "37df77007932093981d213e3fe6929e2fa42185601d346eef55a4bc2c297e8c0", "level1617",
                "put back awbprio97_a7iv_v1 (restore stock AWB priority LDRB.W sites)")
AWBPRIO88 = (16, "awbprio88_a7iv_v1", "837a79378cfdd17947ffd2338bf52251d90ba852e7ab0fc65de17c443a0f24b3", "level1617",
             "apply awbprio88_a7iv_v1 (FX2-style AWB priority fx2-stock-88: -1/0/88, exact FX2 1.01 BK4 factory; OFFLINE-EMULATED ONLY)")
AWBPRIO88_PB = (17, "awbprio88_a7iv_v1", "01dfe9e78216525e0e061df332cb42d890aa6f84750177078845c8367a17601f", "level1617",
                "put back awbprio88_a7iv_v1 (restore stock AWB priority LDRB.W sites)")
LENSCOMPAT = (16, "lensaf_a7iv_v1", "d9723a8d8caf3f37129ddceef85e91d2d76551e781f791b0bcb9e66c1c883078", "level1617",
              "apply lensaf_a7iv_v1 (third-party lens AF filter bypass, 4B volatile CP RAM; OFFLINE-EMULATED ONLY; no guarantee of faster AF/fps)")
LENSCOMPAT_PB = (17, "lensaf_a7iv_v1", "3488080e03359a7f245630ec87259457f65139917d92d2931b4a36dea657b2dd", "level1617",
                 "put back lensaf_a7iv_v1 (restore stock cp_Mount_IsModelIdFiltered)")
LUTCK = (16, "lutck_a7iv_v1", "4df3b80eb905814ae5e7d51d1541026ffc3cca49daebee1393d494ceb097fec9", "level1617",
         "apply lutck_a7iv_v1 (Display LUT Switch 0x59c + Select LUT 0x1f5; Still=0; mutually exclusive with lut3d_a7iv_v1; OFFLINE-EMULATED ONLY)")
LUTCK_PB = (17, "lutck_a7iv_v1", "8da0864a9730252212971fcb6769e9a24865a16491206044b8d638da4a5730b4", "level1617",
            "put back lutck_a7iv_v1 (restore stock Custom Key LUT flags; OFFLINE-EMULATED ONLY)")
LUTCK_NOTES = [
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware. 8 flag bytes in appFw.so PT_LOAD[0] RX (zero code slots, Still=0).",
    "Mutually exclusive with lut3d_a7iv_v1 (same 4 rx_runs: 0x3f44fa4, 0x3f44fa9, 0x3f9e6d0, 0x3f9e6d5). Exact old-value guards refuse double-apply.",
]
HISTLVL = (16, "histlvl_a7iv_v1", "061a9793a1a5535cb25b13f602b46783405ed823b2a6a489fff855c8dab59f97", "level1617",
           "apply histlvl_a7iv_v1 (electronic level on EVF/LCD Histogram DISP; 2 .rodata bytes; OFFLINE-EMULATED ONLY)")
HISTLVL_PB = (17, "histlvl_a7iv_v1", "e8893a2c27486464c9f7697c8c2afbc67973b43934d9486102b82c045456f7a2", "level1617",
              "put back histlvl_a7iv_v1 (restore stock Histogram DISP visibility; OFFLINE-EMULATED ONLY)")
HISTLVL_NOTES = [
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware. 2 raw .rodata bytes in appFw.so (0 caves, 0 hooks, 0 flash writes).",
    "Cold boot (battery out 10 s) or --histogram-level-overlay-putback restores stock.",
]
OG_RT300 = (16, "og_rt300_a7iv_v1", "8729cccd9d1af97db102469ab6dfff58d9bb89c5cfa7c6ecbd83932a5f2b8ce7", "level1617",
            "apply og_rt300_a7iv_v1 (a7iv#40 fix: MovieRemain::CalcRecordableTime 300 Mbps for 11 Open Gate profiles; OFFLINE-EMULATED ONLY)")
OG_RT300_PB = (17, "og_rt300_a7iv_v1", "f1c886f05ab65bb9460df060d2284e64fbb75a6b53a1bcd1ef9bf88c955c44da", "level1617",
               "put back og_rt300_a7iv_v1 (restore stock MovieRemain::CalcRecordableTime call in libmpr.so; OFFLINE-EMULATED ONLY)")
OG_RT300_NOTES = [
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware. Scoped libmpr.so patch (100 B cave @ 0x2e9e44..0x2e9ea8 + 1 bl hook @ 0x12c2b8, DT_NEEDED=[]).",
    "Fixes remaining-time display on 300 Mbps Open Gate profiles only (issue #40); never pair with --rate100.",
    "Mutually exclusive with og35k_mpr_av_a7iv_v1 (3.5K design shares 0x2e9e50..0x2e9fb4). Exact guards refuse double-apply.",
]
LCDDCAL = (16, "lcddcal_a7iv_v1", "7a02fd5b2d610cc4a767bee42456f054bbc255df20476abdc44e5d45e8d4320f", "level1617",
           "apply lcddcal_a7iv_v1 (LCD-only r4==0 warm-d65 VPH P1 cal; 132 B stub @ 0xb10e60..0xb10ee4, 3 BL hooks; OFFLINE-EMULATED ONLY)")
LCDDCAL_PB = (17, "lcddcal_a7iv_v1", "fbf4df28ef37ce1bf2a5aa2951f89ce7d3bcbec21960995f9ce6ae4f1bdc56bf", "level1617",
              "put back lcddcal_a7iv_v1 (restore stock VPH hooks & cave; OFFLINE-EMULATED ONLY)")
LCDDCAL_NOTES = [
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware. 132 B compact Thumb-2 stub @ 0xb10e60..0xb10ee4, 3 BL hooks, LCD r4==0 only, EVF stock.",
    "Mutually exclusive with hdmi32_pro (osd=true). Zero overlap with ddxbase (0xb10f30). Zero dcal.bin/flash writes.",
]
HFR_CP = (16, "hfr_cp_a7iv_v1", "86f625882170090e10a6f92596b641b561fae91393c7901165c3dbb989e3c1e3", "level1617",
          "apply hfr_cp_a7iv_v1 (HFR fallback CP 210/212 B cave @ 0xb10e5c; conflicts w/ xml3x2, hdmi32, lcd-display-cal; OFFLINE-EMULATED ONLY)")
HFR_CP_PB = (17, "hfr_cp_a7iv_v1", "2735926e26cc1d4dc20b75d26f70e82df2cf38a6e5419847c07f5c2673269567", "level1617",
             "put back hfr_cp_a7iv_v1 (restore stock CP HFR hooks & cave; OFFLINE-EMULATED ONLY)")
HFR_MPR = (16, "hfr_mpr_a7iv_v1", "cb90cf1e280e6dbc1915da4266a06bc7b8feba035b15e7373989804b10dec3a6", "level1617",
           "apply hfr_mpr_a7iv_v1 (HFR fallback libmpr.so 400/400 B cave @ 0x6e240; DT_NEEDED=[]; OFFLINE-EMULATED ONLY)")
HFR_MPR_PB = (17, "hfr_mpr_a7iv_v1", "79e8ccb6b7d618f5d02e64f0fb90e2ce90b29ba6bf450c54e1018896f41ef513", "level1617",
              "put back hfr_mpr_a7iv_v1 (restore stock libmpr.so HFR hooks & cave; OFFLINE-EMULATED ONLY)")
HFR_NOTES = [
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware. Two RAM-only steps: hfr_cp_a7iv_v1 (CP cave @ 0xb10e5c, 210/212 B) + hfr_mpr_a7iv_v1 (libmpr.so cave @ 0x6e240, 400/400 B, DT_NEEDED=[]).",
    "Conflicts with maximapple.xml3x2, maximapple.hdmi32, and maximapple.lcd-display-cal. Putback runs MPR first, then CP.",
]
AWBPRIO_NOTES = [
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware. No guarantee of improved white balance in every scene.",
    "Volatile CP RX LDRB.W overrides (zero BK4/backup writes). FX2 1.01 stock is -1/0/88; -1/0/97 (default) is Erlla M10 custom tuning.",
]
LENSCOMPAT_NOTES = [
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware. No guarantee of faster AF, burst fps, or first-party parity.",
    "4-byte volatile CP RAM bypass of cp_Mount_IsModelIdFiltered (0x997618); zero flash/backup writes.",
]
IBIS_ROLL_LOCK = (16, "ibisroll_a7iv_v1", "09ad869b7951864827c4efc1a72d272836134c0e19bd95f7220834d23f9ab07e", "level1617",
                  "apply ibisroll_a7iv_v1 (4-Axis Anamorphic IBIS Roll Lock: 5 cpapp-b.bin DMA words; offline-emulated only)")
IBIS_ROLL_LOCK_PB = (17, "ibisroll_a7iv_v1", "d6e59310e887056958bb327164541fb1a6d2ad7b3423dcf9c9bac5741f10d93b", "level1617",
                     "put back ibisroll_a7iv_v1 (restore 5 cpapp-b.bin IBIS Roll Lock DMA words in reverse order)")
IBIS_ROLL_LOCK_NOTES = [
    "4-Axis Anamorphic IBIS Roll Lock (ibisroll_a7iv_v1): disables Roll IBIS filter & zeroes Roll getters in cpapp-b.bin (Pitch/Yaw/X/Y untouched).",
    "100% volatile RAM-only; a cold boot restores stock.",
    "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.",
]
# True Shutter Angle 3.0 (contrib/a7iv/shutterangle3): 15 hooks + RX cave in appFw.so (180deg..5.6deg, C1 toggle, dual OSD + FooterTouch).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
SHUTTERANGLE3 = (37, "shutterangle3_a7iv_v1", "e09fa75397ab6a68c557a65dd84a805fb5c75e8f2ec870fbeaec78e906e3cae0", "level3638",
                 "apply shutterangle3_a7iv_v1 (True Shutter Angle 3.0 in appFw.so: 179 entries; offline-emulated only)")
SHUTTERANGLE3_PB = (38, "shutterangle3_a7iv_v1", "4a357fac5f4d5cc2475404e57cfe7968530acdb25fcb5d2fe5ef016b3f5b0d26", "level3638",
                    "put back shutterangle3_a7iv_v1 (restore 15 appFw.so hooks and zero RX cave)")
SHUTTERANGLE3_NOTES = [
    "True Shutter Angle 3.0 (shutterangle3_a7iv_v1): Movie S/M, S&Q S/M, and Flexible Exposure Tv manual lock shutter angle (180deg default; C1 toggles Angle <-> Time).",
    "Auto-adjusts shutter speed on File Format, Movie FPS, and S&Q FPS changes; renders degree symbol on OSD & FooterTouch.",
]
# Cine EI bundle (contrib/a7iv/cineei): bkclamp3_a7iv_v1 + ceiiso_a7iv_v1 + cineei2_a7iv_v1 in appFw.so RAM (100% volatile RAM-only).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
BKCLAMP3_CHECK = (36, "bkclamp3_a7iv_v1", "58f1a048cc6cd54fef8b699901c8e3fdd933c35dda26fc871c9e119586635d93", "level3638",
                  "check bkclamp3 Backup_write clamp sites (12 guards + 16 sites in appFw.so, read-only)")
CEIISO_CHECK = (36, "ceiiso_a7iv_v1", "9108f317daadfddb28ddd1ebfeb16a1d966dac42dfea1a85be531bc39ab41084", "level3638",
                "check ceiiso column-19 ISO rule slot 0x05B28C70 in appFw.so (read-only)")
CINEEI_CHECK = (36, "cineei2_a7iv_v1", "fe8a32713e4a065c8f277048d89d26973796bf689fe96fc17e3c31a247cc0754", "level3638",
                "check Cine EI sites (RX cave/4 hooks/6 preds/62 UI bytes/76 ctrs/113 cells in appFw.so, read-only)")
BKCLAMP3_APPLY = (37, "bkclamp3_a7iv_v1", "6f3d87b43cca9c9aa26706aa26e0757a437661e1fc6cbe9b03439df47a7c4997", "level3638",
                  "apply bkclamp3 (Backup_write@PLT clamp 0x01716A40 -> cave 0x016EC020, slots 0x08F54000..0x08F54018)")
CEIISO_APPLY = (37, "ceiiso_a7iv_v1", "a00b2c07bc90d2dc2fb701a040b6200d0eab1f57312f500f5d929065a0de28f5", "level3638",
                "apply ceiiso (SL col-19 slot 0x05B28C70 := live DOC col-18 800/2500 slot 0x05B28C68)")
CINEEI_APPLY = (37, "cineei2_a7iv_v1", "b223a18499fbbc4a43e24dbd8471ebfc94bb3444758cc54bf00e492f0671fd24", "level3638",
                "apply Cine EI / Cine EI Quick / Base ISO (800/2500) / Exposure Index in appFw.so (cave 0x016EB3C0, undo 0x08F55000)")
CINEEI_PB = (38, "cineei2_a7iv_v1", "06fe3c999f88ec8459863003e55ef7c736a07122f9381b486670e5cbf8b3fdd9", "level3638",
             "put back Cine EI / Base ISO / Exposure Index (clamps RAM Log Shooting <= 1 & Base ISO -> 0 first)")
CEIISO_PB = (38, "ceiiso_a7iv_v1", "077657204b2d77390dd1542e5cf78d1bebb4d811a679a51e413937ca2fc185de", "level3638",
             "put back ceiiso SL col-19 ISO rule slot 0x05B28C70 -> 0")
BKCLAMP3_PB = (38, "bkclamp3_a7iv_v1", "ea969d330180bac4be67dc5554e68346660fd95b89d4dcdc82cc036c41f44d5e", "level3638",
               "put back bkclamp3 Backup_write@PLT clamp (restores stub word first, then RX cave)")
CINEEI_NOTES = [
    "Cine EI bundle (bkclamp3_a7iv_v1 + ceiiso_a7iv_v1 + cineei2_a7iv_v1): enables Cine EI, Cine EI Quick, Base ISO (800/2500), and Exposure Index.",
    "Forces sensor base ISO 800/2500 (col 18 DOC -> col 19 SL) in sequences and clamps Log Shooting (0x02CF1443/4 -> <=1) and Base ISO (0x02CF1449/A -> 0) Backup writes.",
    "100% volatile RAM-only; a cold boot restores stock.",
]
# Uncropped FF 4K 60p/50p (0x5002) + 3.5K 60p/50p OG + 3.5K HD (0xA6/A7/A8) + 5.8K PAL 50p (0x0882, 0xA9/AA).
# Four atomic 100% volatile RAM-only steps (zero flash, NAND, Backup.bin, or BKID 0x00030072 NVRAM writes).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
FF4K60_CAVE = (16, "ff4k60_58k50_a7iv_cave_v1", "530194512681d42715da521b7f3b95b50077bdd0f83f404c5a3c6f026bfaa362", "level1617",
               "cpapp-b.bin step 1 (write 15 dead UART shell RX caves + 16 B .bss.bound)")
FF4K60_COMMIT = (16, "ff4k60_58k50_a7iv_commit_v1", "a3990ce0ab254e3ce402db5a3eebc249b84500cd45af9cffc34db0c89126ef03", "level1617",
                 "cpapp-b.bin step 2 (commit 62 Thumb-2 hook/branch words; zero BKID 0x00030072 NVRAM writes)")
FF4K60_MP = (19, "og35k_mpr_av_a7iv_v1", "8d6d56d88601a22b93eca47d32815875c8c9a941c925b0ffe9c856684c64df41", "level1920",
             "main processor step 3 (17 av-cam.bin + 37 libmpr.so reloc/3456px words)")
FF4K60_UI = (37, "extfmt_a7iv_v1", "3a8a84103aa1c313b2e0b31ef450474a9bcd5cf0a4c553d3c302386e4640c5db", "level3638",
             "appFw.so step 4 (Extended Format UI in Menu > Shooting > Image Quality > File Format; RAM-only)")
FF4K60_UI_PB = (38, "extfmt_a7iv_v1", "6b0edd1107e5c4db54ebbbf845aee94a67c261d71758224e7212232d4e4a07ae", "level3638",
                "put back appFw.so Extended Format UI step 1 (restores appFw.so hooks)")
FF4K60_MP_PB = (20, "og35k_mpr_av_a7iv_v1", "48afaa67d5a82630918041085b88b2474b0681ef98147385a33e796971486152", "level1920",
                "put back av-cam.bin + libmpr.so step 2 (restores 54 words)")
FF4K60_COMMIT_PB = (17, "ff4k60_58k50_a7iv_commit_v1", "a2d95a9e682c2bd739f3d310c538ce1031f5c7bc669c65b0c4f7e01a541bbc30", "level1617",
                    "put back cpapp-b.bin commit step 3 (restores 62 hook words before cave wipe)")
FF4K60_CAVE_PB = (17, "ff4k60_58k50_a7iv_cave_v1", "9a8afd1dcd345cffc6b69aaddd9ca46256620a81d3af525a6d1eb631f1463f29", "level1617",
                  "put back cpapp-b.bin cave step 4 (zeroes 15 RX caves + 16 B .bss.bound)")
FF4K60_NOTES = [
    "Uncropped FF 4K 60p/50p (0x5002) + 3.5K 60p/50p OG + 3.5K HD (0xA6/A7/A8) + 5.8K PAL 50p (0x0882, 0xA9/AA).",
    "Volatile 4-step RAM-only kit: cpapp-b cave -> cpapp-b commit -> av-cam/libmpr -> appFw.so Extended Format UI.",
    "Zero flash/NAND/Backup.bin/sdboot writes and zero BKID 0x00030072 NVRAM writes; a cold boot returns the camera to stock.",
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware.",
]
NR_TESTS = ("nr-4k", "nr-5.7k")
# 2026-12-01 (the owner: "port the additional open gate modes and framerates from the FX2 repo ... add them all as options"): open gate BEYOND 5.7K on a
# camera set to PAL (XAVC S 4K 25p, drive mode 0x880): five sizes up to 6528x4288, the FX2 kit's pull request 18 (a contributor's; each size ran on a PAL FX2
# 1.01, 2026-11-28) ported to the A7 IV by build/build_og_beyond57k.py (modding/OGBEYOND57K_PORT.md). They take the place of the real 5.7K state's steps 2-4.
# NOT RUN on an A7 IV. 6144x4096 and up record 4:2:0 8-bit at 100M (4:2:2 does not fit above ~25 MP).
BEYOND_SIZES = ('5760x4224', '6144x3968', '6144x4096', '6528x4224', '6528x4288')
BEYOND = {
    '5760x4224': {
        "pic": (5, 'og5760x4224n880_v1', 'e4d933fea900e7f0e606eb2dddee1dbdbe13d90e0457cf12f84011553a00e51f', "level56",
                "the full-height picture, 5760x4224 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 1.100)"),
        "out": (16, 'og5760x4224cp_v1', '07da30c4a51a574890e1dd337df90466a6d5d7e1bcc8401a5cca723796171b26', "level1617",
                "four scaler units, an output buffer for the larger picture and the output size 5760x4224"),
        "enc": (19, 'ogfile5760x4224_v1', '6792f9588e57d5caf769a619402c6849d6d5ce96a60b77094895bc86da690c4b', "level1920",
                "the encoder side for 5760x4224 at 300 Mbps, I and P pictures only, and the MP4 headers saying 5760x4224")},
    '6144x3968': {
        "pic": (5, 'og6144x3968n880_v1', '1d05e419e9925f5599ab573af45504240025ddd38d8b05c22fb2607d155a2aae', "level56",
                "the full-height picture, 6144x3968 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 0.969)"),
        "out": (16, 'og6144x3968cp_v1', '09d6f463f768978bb22bec855aedc4ea6b3114e35c24af8a04f894a2643fa282', "level1617",
                "four scaler units, an output buffer for the larger picture and the output size 6144x3968"),
        "enc": (19, 'ogfile6144x3968_v1', '8a960593f90982c91d84111788d9ecc840c45310915a47b5773bb20bbd7c973d', "level1920",
                "the encoder side for 6144x3968 at 300 Mbps, I and P pictures only, and the MP4 headers saying 6144x3968")},
    '6144x4096': {
        "pic": (5, 'og6144x4096n880_v1', '582f4d37a70917f3923d844a3020d59b3970e106ee1856bbf3aceb41a5888611', "level56",
                "the full-height picture, 6144x4096 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 1.000)"),
        "out": (16, 'og6144x4096cp_v1', '7bc0e6cccee89e4e655b598d5c5285dd02f6d76b89cf6ebfb506d23d0b3d4318', "level1617",
                "four scaler units, an output buffer for the larger picture and the output size 6144x4096"),
        "enc": (19, 'ogfile6144x4096_v1', '1825d687bbd65f7d1944acbe3447d941a0e1574009798e8f2aa090a2923ddb4b', "level1920",
                "the encoder side for 6144x4096 at 300 Mbps, I and P pictures only, and the MP4 headers saying 6144x4096")},
    '6528x4224': {
        "pic": (5, 'og6528x4224n880_v1', '42334812835351d2a5f55fbe87b8f8468dd32e14a90006a13d9b82abeae0117d', "level56",
                "the full-height picture, 6528x4224 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 0.971)"),
        "out": (16, 'og6528x4224cp_v1', 'f3dd35c99fad8bce41af82ee5870e55912479b6224f9c0a259e51a45df04cbdb', "level1617",
                "four scaler units, an output buffer for the larger picture and the output size 6528x4224"),
        "enc": (19, 'ogfile6528x4224_v1', '8e0078b7ccb8e5543783bdf1a1fb78c7ece1b6dc85162c4f19fd7109dfcf7af1', "level1920",
                "the encoder side for 6528x4224 at 300 Mbps, I and P pictures only, and the MP4 headers saying 6528x4224")},
    '6528x4288': {
        "pic": (5, 'og6528x4288n880_v1', '515768c2f58bd26ad1cf442484b2d5aea5273d7f460620ba82a3e683a7f2664c', "level56",
                "the full-height picture, 6528x4288 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 0.985)"),
        "out": (16, 'og6528x4288cp_v1', '7a98a8c4ab2d62d1417bb3a8bff55ff10e8c723e17492198d6aacdcb552c3c24', "level1617",
                "four scaler units, an output buffer for the larger picture and the output size 6528x4288"),
        "enc": (19, 'ogfile6528x4288_v1', 'b782c7ac913fb99ddbe1776cba202b54d42c9ab3a8e25a5df8225382b5863dcb', "level1920",
                "the encoder side for 6528x4288 at 300 Mbps, I and P pictures only, and the MP4 headers saying 6528x4288")},
}
PIXEL_ASPECT = {'5760x4224': '1.100', '6144x3968': '0.969', '6144x4096': '1.000', '6528x4224': '0.971', '6528x4288': '0.985'}
REC_422 = {'5760x4224': True, '6144x3968': True, '6144x4096': True, '6528x4224': False, '6528x4288': False}
RATE = {"NTSC": "24p", "PAL": "25p"}
BOTH = "XAVC HS 4K or XAVC S 4K"
STATES = {
    "default": {"steps": BASE + [OUT_2560, ENC_HS_S_V2, LCD_32, CYCLE_V7], "formats": BOTH, "size": "3840x2560", "test": None,
                "title": "Open gate for the Sony A7 IV: a 3840x2560 recording of the whole 3:2 sensor area",
                "notes": ["The rear screen shows the whole picture at 3:2 while shooting (step 5); every 16:9 picture on the rear screen fills it too. The file is",
                          "3840x2560 and plays back in the camera at 3:2. Its MP4 headers say 3840x2560, so editors such as DaVinci Resolve",
                          "show it at 3:2 without a remux; Sony's own XML in the file still says 3840x2160 16:9. Set Proxy Recording to Off.",
                          "C3 steps the rear screen 3:2 -> 2:1 (1.33x) -> 2.25:1 (1.5x) -> 2.4:1 (1.6x) in movie mode."]},
    "real57": {"steps": BASE[:1] + [PIC_57N, OUT_57, ENC_57_300_M1_V4, LCD_32, CYCLE_V7], "formats": BOTH, "size": "5760x3840", "test": None,
               "title": "Open gate for the Sony A7 IV: a real 5760x3840 recording of the whole 3:2 sensor area",
               "notes": ["The file is 5760x3840 with real detail: the first scaler gives 5760x3840 and nothing is enlarged (F906). Its MP4",
                         "headers say 5760x3840, so editors such as DaVinci Resolve show it at 3:2 without a remux; Sony's own XML in the file",
                         "still says 3840x2160 16:9. The camera does not play these files back. Set Proxy Recording to Off.",
                         "Every record setting is coded with I and P pictures only (no B pictures): that removed the duplicate frames.",
                         "The record settings marked 100M record at about 300 Mbps (peaks to 340): at 100 Mbps this size showed blocking (F971).",
                         "The lower record settings keep their own bit rate. The menu and the remaining time still say 100M: the card fills",
                         "three times as fast as shown. Use a fast card (about 40 MB a second: CFexpress Type A, or SD V60 / V90).",
                         "C3 steps the rear screen 3:2 -> 2:1 (1.33x) -> 2.25:1 (1.5x) -> 2.4:1 (1.6x) in movie mode.",
                         "--rate100 gives the step 4 of 2026-11-20, with the menu's own bit rate (and B pictures).",
                         "Not yet tried in this state: long recordings (heat).",
                         "IF THE CAMERA RESTARTS OR FREEZES: do not cold boot; connect USB and say so (level 10 reads the crash report)."]},
}



# the beyond-5.7K states (PAL only: key "pal_size"; the sensor step is already the mode-0x880 design, so PAL maps it to itself)
for _size, _d in BEYOND.items():
    PAL[_d["pic"][1]] = _d["pic"]
    STATES["beyond-" + _size] = {
        "steps": BASE[:1] + [_d["pic"], _d["out"], _d["enc"], LCD_32, CYCLE_V7], "formats": "XAVC S 4K", "size": _size, "test": None, "pal_size": True,
        "title": "Open gate for the Sony A7 IV: a %s recording of the whole 3:2 sensor area, beyond 5.7K (PAL only)" % _size,
        "notes": ["Open gate beyond 5.7K on a camera set to PAL: XAVC S 4K 25p, a %s file (pixel aspect %s), 300 Mbps, I and P pictures only," % (_size, PIXEL_ASPECT[_size]),
                  "MP4 headers saying %s. Set Record Setting to %s." % (_size, "140M 4:2:2 10-bit (100M 4:2:0 8-bit also works)" if REC_422[_size]
                                                                      else "100M 4:2:0 8-bit (4:2:2 does not fit at this size)"),
                  "Use a fast card (V90 SD or CFexpress Type A). The camera does not play these files back. Set Proxy Recording to Off.",
                  "Do NOT change the file format or the frame rate while it is applied (on an FX2 a switch to XAVC HS 4K crashed the image processor).",
                  "These sizes ran on a PAL FX2 (2026-11-28); NOT YET RUN ON AN A7 IV. If it fails, say so and send the session folder.",
                  "C3 steps the rear screen 3:2 -> 2:1 (1.33x) -> 2.25:1 (1.5x) -> 2.4:1 (1.6x) in movie mode."]}
STATES["size-6912x2880"] = {
    "steps": BASE[:1] + [PIC_AN7008, OUT_AN69, ENC_AN69_V4, LCD_32, CYCLE_V7], "formats": BOTH, "size": "6912x2880", "test": None,
    "title": "Open gate for the Sony A7 IV: a 6912x2880 (2.4:1) recording of the whole 3:2 sensor area, squeezed vertically (6.9K)",
    "notes": ["The whole 3:2 sensor area (7008x4672) is stored 2.4:1: every sensor column, the rows reduced 1.6 times. With a 1.6x anamorphic lens the file",
              "has square pixels and needs no de-squeeze. With an ordinary lens the picture looks stretched sideways by 1.6: that is expected.",
              "6912 wide, not 7008, because the four scaler units take widths in multiples of 128. The MP4 headers say 6912x2880.",
              "The classic encoder step (the one that recorded on the camera, F908, 24p XAVC HS 4K, the menu's own bit rate, headers 3840x2160) is --no-meta.",
              "The record settings marked 100M record at about 300 Mbps (peaks to 340): use a fast card (V90 SD or CFexpress Type A). No in-camera playback.",
              "NOT YET RUN in this form: the 300 Mbps encoder step, XAVC S 4K, PAL (25p), and the rear-screen steps in this state (they were never run with it).",
              "IF THE CAMERA RESTARTS OR FREEZES: do not cold boot; connect USB and say so (level 10 reads the crash report)."]}
NR_SPATIAL_NOTES = ["Spatial step: the firmware's own developer switch for the spatial noise-reduction stage (CamNrOnOff) is set",
                    "to off. Expect finer, sharper-looking grain and more chroma noise. It has not run on a camera: it may do",
                    "nothing (if the camera resets the switch) or spoil the picture. It also reaches photographs taken meanwhile.",
                    "Compare with a clip made without --spatial, so the two effects can be told apart."]
COLD_BOOT = "Cold boot the camera (power off, battery out for 10 seconds). That returns it to stock."


def say(text=""):
    print(text, flush=True)


def for_family(steps, family):
    """The steps for a camera set to NTSC (as they are) or PAL (step 2 replaced by its PAL library)."""
    if family != "PAL":
        return steps
    out = []
    for step in steps:
        if step[0] == 5:
            if step[1] not in PAL:
                raise SystemExit("This state has no PAL build (its step 2 is %s). Set the camera's NTSC/PAL Selector to NTSC for it. Nothing was sent." % step[1])
            step = PAL[step[1]]
        out.append(step)
    return out


def ask_family():
    say("Is the camera set to NTSC or PAL? (Menu > Setup > Area/Date > NTSC/PAL Selector. NTSC offers 24p/30p/60p, PAL offers 25p/50p.)")
    answer = input("Type NTSC or PAL: ").strip().upper()
    if answer not in RATE:
        raise SystemExit("Neither NTSC nor PAL. Nothing was sent.")
    return answer


NR_OFF_NOTES = ["Noise reduction OFF: the camera's own switches for movie noise reduction are set (temporal and spatial). Expect",
                "more and finer grain, most visible from ISO 12800 (about 1.45x the noise in the shadows there), and no smoothing of",
                "fine detail. The switches also reach photographs taken while it is applied. A cold boot turns noise reduction back on."]


def nr_steps(nrv, nrs, lim, putback=False):
    """Build ordered NR steps. CamNrOnOff (0x1a39189) and S_LIM28_ONOFF (0x1a3918b) share 32-bit word 0x1a39188,
    so enabling both uses the combined nrslim28off_v1 library instead of stacking nrsoff_v1 + lim28off_v1."""
    steps = []
    if nrv:
        steps.append(NRV_OFF_PB if putback else NRV_OFF)
    if nrs and lim:
        steps.append(NRSLIM28_OFF_PB if putback else NRSLIM28_OFF)
    elif nrs:
        steps.append(NRS_OFF_PB if putback else NRS_OFF)
    elif lim:
        steps.append(LIM28_OFF_PB if putback else LIM28_OFF)
    return list(reversed(steps)) if putback else steps


def nr_notes(nrv, nrs, lim):
    """Human-readable summary lines describing the chosen NR switch combination."""
    parts = []
    if nrv:
        parts.append("temporal 3DNR (nrvoff_v1)")
    if nrs:
        parts.append("spatial CamNrs (nrsoff_v1)")
    if lim:
        parts.append("high-ISO limiter LIM28 (S_LIM28_ONOFF)")
    if not parts:
        return []
    lines = ["Noise reduction OFF: " + ", ".join(parts) + "."]
    if nrv or nrs:
        lines.append("Expect more and finer grain (most visible at high ISO) and no smoothing of fine detail; reaches stills too. A cold boot restores stock.")
    if lim:
        lines.append("High-ISO limiter LIM28 off (0x1a3918b): disables post-spatial high-gain noise/edge limiting (offline-emulated on 6.02; not yet run on physical A7 IV).")
    return lines


def ask_nr():
    say()
    say("Noise reduction: movie NR switches can be turned off (temporal 3DNR + spatial CamNrs, and optionally high-ISO limiter LIM28).")
    answer = input("Type OFF (temporal+spatial), ALL (+LIM28), or press Enter to keep stock: ").strip().upper()
    if answer in ("OFF", "Y", "YES"):
        return (True, True, False)
    if answer in ("ALL", "FULL"):
        return (True, True, True)
    if answer in ("", "N", "NO", "ON", "KEEP"):
        return (False, False, False)
    raise SystemExit("Neither OFF, ALL nor Enter. Nothing was sent.")


def ask_ddx():
    say()
    say("Open-gate dead/hot-pixel fix (ddxbase_a7iv_v1, Issue #18): 2 RAM-only steps redirecting open-gate defect")
    say("pixel lookup to full-sensor 0x8000 BASE. OFFLINE-EMULATED ONLY — not yet run on physical A7 IV hardware.")
    answer = input("Type FIX to include it, or press Enter to skip: ").strip().upper()
    if answer in ("FIX", "Y", "YES"):
        return True
    if answer in ("", "N", "NO", "SKIP", "OFF"):
        return False
    raise SystemExit("Neither FIX nor Enter. Nothing was sent.")


def library(level, design):
    return HERE / "helper" / ("libJit_level%d_%s.so" % (level, design))


def check_libraries(steps):
    """Every pinned library is on this PC and is the file whose hash is written above."""
    for level, design, sha, _, _ in steps:
        path = library(level, design)
        if not path.is_file():
            raise SystemExit("STOP: %s is missing. Nothing was sent." % path)
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if got != sha:
            raise SystemExit("STOP: %s is not the pinned file (SHA-256 %s). Nothing was sent." % (path.name, got))


def usb_state():
    """What Windows and libusb show now: 'drive' (Mass Storage, ready), 'service', or 'other'. Listing only; nothing is sent."""
    r = subprocess.run([sys.executable, "-I", "-B", str(LISTER), "--list"], capture_output=True, text=True, encoding="utf8", errors="replace", cwd=str(MAP))
    m = re.search(r"libusb sees: (\d+) Sony mass-storage device\(s\).*?, (\d+) Sony service device\(s\)", r.stdout)
    if not m and r.returncode != 0:
        # The lister itself failed (most often: this Python has no pyusb because the script was started directly instead of
        # through a launcher, which uses windows\.venv). Waiting would never end, so stop and say why.
        tail = [l for l in (r.stderr or r.stdout).strip().splitlines() if l.strip()][-3:]
        raise SystemExit("STOP: the USB check could not run with this Python (%s):\n  %s\n"
                         "Start it through a launcher (.cmd / .command, or the desktop window), or with the kit's own Python:\n"
                         "  windows\\.venv\\Scripts\\python.exe (run windows\\setup.cmd once if it is missing).\n"
                         "Nothing was sent." % (sys.executable, "\n  ".join(tail) or "no output"))
    if not m:
        return "other"
    return "drive" if int(m.group(1)) == 1 and int(m.group(2)) == 0 else "service" if int(m.group(2)) else "other"


def wait_for_drive(first, timeout=600):
    """Wait until the camera shows as a USB drive. Returns False if it does not within `timeout` seconds."""
    asked = False
    end = time.time() + timeout
    while True:
        if usb_state() == "drive":
            return True
        if not asked:
            say()
            if first:
                say("The camera is not showing as a USB drive (Mass Storage).")
                say("  Turn it on, dial on stills, and connect the USB cable. USB Connection Mode: Mass Storage.")
            else:
                say(">>> Unplug the USB cable from the camera and plug it in again.")
                say(">>> Do NOT power the camera off: that would undo the steps already done.")
            say("Waiting for the camera (Ctrl+C to stop) ...")
            asked = True
        if time.time() > end:
            return False
        time.sleep(2)


def last_result_sha():
    """The SHA-256 of the result the newest saved session fetched, if any. The runner deletes a result file left on the camera's RAM disk
    only when its content has this hash; when there is none on the camera this does nothing."""
    if not PRIVATE.is_dir():
        return None
    for folder in sorted((p for p in PRIVATE.iterdir() if p.is_dir() and p.name.startswith("CT6_")), reverse=True):
        try:
            man = json.loads((folder / "manifest.json").read_text(encoding="utf8"))
            sha = man["results"]["ct6"]["result"]["sha256"]
        except (OSError, KeyError, TypeError, ValueError):
            continue
        return sha
    return None


def outcome(folder, facts_key):
    """(ok, text, SHA-256 of the result or None) for a finished run, from the session's manifest."""
    try:
        man = json.loads((Path(folder) / "manifest.json").read_text(encoding="utf8"))
        ct6 = man["results"]["ct6"]
    except (OSError, KeyError, TypeError, ValueError) as e:
        return False, "the session's record could not be read (%s)" % e, None
    res = ct6.get("result") or {}
    f = res.get(facts_key) or {}
    sha = res.get("sha256")
    if man.get("status") != "completed":
        return False, "the run did not complete (%s)" % (man.get("error") or man.get("status")), sha
    if not ct6.get("result_found") or not res.get("complete"):
        return False, "the camera gave no complete result", sha
    if f.get("undo_incomplete"):
        return False, "A STEP FAILED AND ITS UNDO DID NOT COMPLETE", sha
    if f.get("done"):
        return True, "done", sha
    if f.get("nothing_to_do"):
        return True, "already in place, nothing to do", sha
    why = "; ".join((f.get("refused") or []) + (f.get("problems") or [])) or "see the lines above"
    return False, ("a step failed and was put back: " if f.get("undone") else "not done: ") + why, sha


def run_step(n, total, level, design, sha, facts_key, what, firmware, clear):
    say()
    say("=" * 78)
    say("Step %d of %d: level %d, %s: %s" % (n, total, level, design, what))
    say("=" * 78)
    cmd = [sys.executable, "-I", "-B", str(RUNNER), "--go", "--level", str(level), "--design", design, "--firmware-shown", firmware, "--library-sha256", sha]
    if clear:
        cmd += ["--clear-result", clear]
    folder = None
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf8", errors="replace", cwd=str(MAP))
    for line in p.stdout:
        line = line.rstrip("\n")
        say("  " + line)
        m = re.match(r"Session folder: (.+)$", line)
        if m:
            folder = m.group(1).strip()
    p.wait()
    if folder is None:
        return False, "the run ended before a session was saved (exit code %d)" % p.returncode, None
    ok, text, got = outcome(folder, facts_key)
    if p.returncode != 0 and ok:
        ok, text = False, "the run ended with exit code %d" % p.returncode
    return ok, text, got


def one_session_modules():
    """The runner, CT1 and the engine in this process (the phone app has them already, with its own USB patches)."""
    for p in (str(MAP / "camera_tests" / "CT1_usb_first_contact"), str(HERE), str(HERE / "helper")):
        if p not in sys.path:
            sys.path.insert(0, p)
    import ct1_common as c
    import ct6_level1_run as R
    import one_session as osn
    c.use_pmca()
    return c, R, osn


def one_session_apply(steps, shown, family, clear):
    """Every step in ONE USB session (one_session.py): one connection, no replug. Stops at the first step that is not done."""
    try:
        ready = wait_for_drive(first=True)
    except KeyboardInterrupt:
        ready = False
    if not ready:
        say()
        say("STOPPED: the camera did not show as a USB drive. Nothing was sent.")
        raise SystemExit(1)
    c, R, osn = one_session_modules()
    ad = osn.DesignAdapter(R, c, name="one_session_%dsteps" % len(steps))
    libs = osn.libraries(steps, ad)
    say()
    say("All %d steps in ONE USB connection (no replug). Each library is the pinned one; the session stops at the first step that is" % len(steps))
    say("not done. Before it, the whole plan runs on the simulated camera, and each library passes its own refusals and self-test.")
    res = osn.run_live(steps, libs, ad, shown, first_clear=clear, record={"which": "one_session", "family": family})
    rec = res.get("one_session") or {}
    for n, e in enumerate(rec.get("steps", []), 1):
        say("Step %d: %s." % (n, e.get("text")))
    if rec.get("done") == len(steps):
        return
    n = rec.get("stopped_at")
    say()
    say("STOPPED %s: %s." % ("at step %d" % n if n else "before the first step", res.get("one_session_stop") or "see the lines above"))
    done = rec.get("done", 0)
    if done:
        say("Steps 1 to %d are in the camera's memory, the rest are not. Do not record like this." % done)
        say(COLD_BOOT + " Then start again from the list at the top.")
    else:
        say("Nothing of this apply was completed.")
        if n == 1:
            say("Step 1 only works straight after a cold boot with the dial on stills, before movie mode has been used.")
        if n and n > 1:
            say("If the camera does not take a second library in one session, run this again after a cold boot with --replug.")
    raise SystemExit(1)


def offline(mode, steps, one=True):
    """--dry-run or --selftest of each step, on the runner's simulated camera. Nothing is sent to any device."""
    check_libraries(steps)
    say("The %d pinned libraries are present and have the pinned hashes." % len(steps))
    for n, (level, design, sha, _, what) in enumerate(steps, 1):
        say()
        say("--- step %d: level %d, %s (%s): %s" % (n, level, design, what, mode))
        r = subprocess.run([sys.executable, "-I", "-B", str(RUNNER), mode, "--level", str(level), "--design", design], capture_output=True, text=True,
                           encoding="utf8", errors="replace", cwd=str(MAP))
        lines = r.stdout.strip().splitlines()
        for line in lines[-6:] if mode == "--selftest" else lines[:3] + ["  ..."] + lines[-2:]:
            say("  " + line[:200])
        if r.returncode != 0:
            raise SystemExit("STOP: step %d's %s failed:\n%s" % (n, mode, r.stderr[-800:]))
    say()
    say("All %d steps passed their %s. Nothing was sent to any device." % (len(steps), mode.lstrip("-")))
    if one:
        c, R, osn = one_session_modules()
        ad = osn.DesignAdapter(R, c)
        libs = osn.libraries(steps, ad)
        good, bad = osn.selftest(steps, libs, ad)
        for line in good:
            say("PASS  one session: " + line)
        for line in bad:
            say("FAIL  one session: " + line)
        if bad:
            raise SystemExit("STOP: the one-session self-test failed. Nothing was sent to any device.")
        say("The %d steps in ONE session on the simulated camera: every check passed. Nothing was sent to any device." % len(steps))


def ddx_fix_standalone(putback, argv):
    """Standalone apply (--ddx-fix-only) or putback (--ddx-fix-putback) of ddxbase_a7iv_v1 (Issue #18).
    Ignores unrelated open-gate choices from the desktop window; respects --dry-run, --selftest, --replug."""
    dry = "--dry-run" in argv
    self_t = "--selftest" in argv
    replug = "--replug" in argv
    steps = [DDX_COMMIT_PB, DDX_CAVE_PB] if putback else [DDX_CAVE, DDX_COMMIT]
    if dry or self_t:
        return offline("--dry-run" if dry else "--selftest", steps, one=not replug)
    title = ("Put back the open-gate dead/hot-pixel fix (ddxbase_a7iv_v1) on the Sony A7 IV" if putback
             else "Open-gate dead/hot-pixel fix (ddxbase_a7iv_v1, Issue #18) for the Sony A7 IV")
    say(title)
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into the camera's coprocessor RAM, in 2 atomic steps (%s)." % (
        "one USB session per step, with a replug in between" if replug else "both in ONE USB session"))
    say("Nothing is written to flash. A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in DDX_NOTES:
        say("  - " + line)
    if putback:
        say("  - Putback order: restores the single commit word at 0x7d9ea4 FIRST, then zeroes the 39 cave words.")
    else:
        say("  - Works standalone or on top of an already-applied open-gate state (both NTSC 24p and PAL 25p).")
        say("  - Apply order: writes the 39 dead-code cave words FIRST (unreachable), then the single commit word at 0x7d9ea4.")
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            clear = got or clear
            if not ok:
                say()
                say("STOPPED at step %d: %s." % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
            say()
            say("Step %d: %s." % (n, text))
    say()
    say("=" * 78)
    say("DONE: open-gate dead/hot-pixel fix PUT BACK." if putback else "DONE: open-gate dead/hot-pixel fix APPLIED (RAM only).")
    say("=" * 78)
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


def big6_standalone(putback, argv):
    """Standalone apply (--big6-only) or put back (--big6-putback) of big6_v1. Ignores unrelated open-gate choices from the
    desktop window; respects --dry-run and --selftest. One step, so one USB session either way."""
    steps = [BIG6_PB] if putback else [BIG6]
    if "--dry-run" in argv or "--selftest" in argv:
        return offline("--dry-run" if "--dry-run" in argv else "--selftest", steps, one=True)
    say("Put back the Big 6 step (big6_v1) on the Sony A7 IV" if putback else "Big 6 Home Screen on a movie custom key (big6_v1) for the Sony A7 IV")
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into the camera's main-processor memory, in one step. Nothing is written to flash.")
    say("A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in ([] if putback else BIG6_NOTES):
        say("  - " + line)
    if putback:
        say("  - Before putting back, set the key back to another function: a key left on HOME does nothing afterwards.")
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    one_session_apply(steps, shown, "ALL", last_result_sha())
    say()
    say("=" * 78)
    say("DONE: Big 6 step PUT BACK." if putback else "DONE: Big 6 step APPLIED (RAM only).")
    say("=" * 78)
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


def nr_standalone(putback, argv):
    """Standalone NR apply (--nr-off-only) or level-17 putback (--nr-putback).
    Respects --nr-off, --nrv-off, --nrs-off, --lim28-off (default: temporal + spatial when none passed).
    Ignores unrelated open-gate choices from the desktop window; respects --dry-run, --selftest, --replug."""
    dry = "--dry-run" in argv
    self_t = "--selftest" in argv
    replug = "--replug" in argv
    nrv = ("--nr-off" in argv) or ("--nrv-off" in argv)
    nrs = ("--nr-off" in argv) or ("--nrs-off" in argv)
    lim = "--lim28-off" in argv
    if not (nrv or nrs or lim):
        nrv, nrs, lim = True, True, False
    steps = nr_steps(nrv, nrs, lim, putback=putback)
    if dry or self_t:
        return offline("--dry-run" if dry else "--selftest", steps, one=not replug)
    title = ("Put back movie noise reduction switches on the Sony A7 IV" if putback
             else "Switch off movie noise reduction on the Sony A7 IV")
    say(title)
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into the camera's coprocessor RAM, in %d step(s) (%s)." % (
        len(steps), "one USB session per step, with a replug in between" if replug else "all in ONE USB session"))
    say("Nothing is written to flash. A cold boot (battery out for 10 seconds) restores stock.")
    say()
    for line in nr_notes(nrv, nrs, lim):
        say("  - " + line)
    if putback:
        say("  - Putback uses level-17 helpers to restore stock 0x00 bytes on the selected switches.")
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            clear = got or clear
            if not ok:
                say()
                say("STOPPED at step %d: %s." % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
            say()
            say("Step %d: %s." % (n, text))
    say()
    say("=" * 78)
    say("DONE: noise reduction switches PUT BACK." if putback else "DONE: noise reduction switches APPLIED (RAM only).")
    say("=" * 78)
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


def _simple_cp_standalone(putback, argv, step_on, step_pb, label, notes):
    return _feature_standalone(
        putback, argv, apply_step=step_on, pb_step=step_pb,
        title_apply="Sony A7 IV (firmware %s) — %s (OFFLINE-EMULATED ONLY)" % (FIRMWARE, label),
        title_pb="Sony A7 IV (firmware %s) — put back %s" % (FIRMWARE, label),
        ram_desc="This writes TEMPORARY bytes into coprocessor RAM via DMA (zero flash/backup writes).",
        notes=notes,
        done_apply="DONE: %s APPLIED (RAM only)." % label,
        done_pb="DONE: %s PUT BACK." % label,
    )


def hfr_fallback_standalone(putback, argv):
    """Standalone apply (--hfr-fallback-only) or putback (--hfr-fallback-putback) of hfr_cp_a7iv_v1 + hfr_mpr_a7iv_v1."""
    dry = "--dry-run" in argv
    self_t = "--selftest" in argv
    replug = "--replug" in argv
    steps = [HFR_MPR_PB, HFR_CP_PB] if putback else [HFR_CP, HFR_MPR]
    if dry or self_t:
        return offline("--dry-run" if dry else "--selftest", steps, one=not replug)
    say(("Put back HFR fallback on the Sony A7 IV" if putback
         else "Sony A7 IV (firmware %s) — HFR fallback (OFFLINE-EMULATED ONLY)" % FIRMWARE))
    say("-" * 78)
    for line in HFR_NOTES:
        say("  - " + line)
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            if not wait_for_drive(first=(n == 1)):
                raise SystemExit("STOPPED before step %d." % n)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            clear = got or clear
            if not ok:
                raise SystemExit("STOPPED at step %d: %s." % (n, text))
    say("DONE: HFR fallback PUT BACK." if putback else "DONE: HFR fallback APPLIED (RAM only).")


def ibisroll_standalone(putback, argv):
    """Standalone apply (--ibis-roll-lock-only) or putback (--ibis-roll-lock-putback) of ibisroll_a7iv_v1."""
    return _feature_standalone(
        putback, argv,
        apply_step=IBIS_ROLL_LOCK,
        pb_step=IBIS_ROLL_LOCK_PB,
        title_apply="Sony A7 IV (firmware %s) — 4-Axis Anamorphic IBIS Roll Lock (offline-emulated)" % FIRMWARE,
        title_pb="Sony A7 IV (firmware %s) — put back IBIS Roll Lock" % FIRMWARE,
        ram_desc="This writes TEMPORARY bytes into coprocessor RAM via DMA (not firmware, not settings).",
        notes=IBIS_ROLL_LOCK_NOTES,
        done_apply="DONE: 4-Axis Anamorphic IBIS Roll Lock APPLIED (RAM only).",
        done_pb="DONE: IBIS Roll Lock PUT BACK.",
    )


def shutterangle3_standalone(putback, argv):
    """Standalone apply (--shutter-angle-only) or putback (--shutter-angle-putback) of shutterangle3_a7iv_v1."""
    return _feature_standalone(
        putback, argv,
        apply_step=SHUTTERANGLE3,
        pb_step=SHUTTERANGLE3_PB,
        title_apply="Sony A7 IV (firmware %s) — True Shutter Angle 3.0 (offline-emulated)" % FIRMWARE,
        title_pb="Sony A7 IV (firmware %s) — put back True Shutter Angle 3.0" % FIRMWARE,
        ram_desc="This writes TEMPORARY bytes into appFw.so in camera RAM (not firmware, not settings).",
        notes=SHUTTERANGLE3_NOTES,
        done_apply="DONE: True Shutter Angle 3.0 APPLIED (RAM only). In Movie S/M, S&Q S/M or Flex Tv manual, C1 toggles Angle <-> Time.",
        done_pb="DONE: True Shutter Angle 3.0 PUT BACK.",
    )


def _feature_standalone(putback, argv, *, apply_step, pb_step, title_apply, title_pb, ram_desc, notes, done_apply, done_pb):
    replug = "--replug" in argv
    steps = [pb_step if putback else apply_step]
    title = title_pb if putback else title_apply
    if "--selftest" in argv:
        return offline("--selftest", steps, one=not replug)
    if "--dry-run" in argv:
        return offline("--dry-run", steps, one=not replug)
    say(title)
    say("-" * 78)
    say()
    say(ram_desc)
    say("A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in notes:
        say("  - " + line)
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            if got:
                clear = got
            if not ok:
                say()
                say("STOPPED at step %d: %s" % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
    say()
    say("=" * 78)
    say(done_pb if putback else done_apply)
    say("=" * 78)
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


def cineei_standalone(putback, argv):
    """Standalone apply (--cineei-only), read-only check (--cineei-only --check), or putback (--cineei-putback) of bkclamp3 + ceiiso + cineei2."""
    check_only = "--check" in argv
    replug = "--replug" in argv
    if putback:
        steps = [CINEEI_PB, CEIISO_PB, BKCLAMP3_PB]
        title = "Sony A7 IV (firmware %s) — put back Cine EI / Base ISO / Exposure Index" % FIRMWARE
    elif check_only:
        steps = [BKCLAMP3_CHECK, CEIISO_CHECK, CINEEI_CHECK]
        title = "Sony A7 IV (firmware %s) — check Cine EI / Base ISO sites (read-only)" % FIRMWARE
    else:
        steps = [BKCLAMP3_APPLY, CEIISO_APPLY, CINEEI_APPLY]
        title = "Sony A7 IV (firmware %s) — Cine EI / Base ISO (800/2500) / Exposure Index (OFFLINE-EMULATED ONLY)" % FIRMWARE
    if "--selftest" in argv:
        return offline("--selftest", steps, one=not replug)
    if "--dry-run" in argv:
        return offline("--dry-run", steps, one=not replug)
    say(title)
    say("-" * 78)
    say()
    say("This %s appFw.so main-processor RAM in %d steps (%s)." % (
        "reads (writes nothing)" if check_only else "writes TEMPORARY bytes into",
        len(steps),
        "one USB session per step, with a replug in between" if replug else "all in ONE USB session"))
    say("Nothing is written to flash. A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in CINEEI_NOTES:
        say("  - " + line)
    if putback:
        say("  - Putback order: cineei2 (level 38, clamps RAM <= 1 / 0) -> ceiiso (level 38) -> bkclamp3 (level 38).")
    elif check_only:
        say("  - Read-only check (level 36): verifies all three components without writing.")
    else:
        say("  - Apply order: bkclamp3 (level 37, Backup_write safety clamp FIRST) -> ceiiso (level 37) -> cineei2 (level 37).")
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for firmware %s. Nothing was sent." % FIRMWARE)
    if not check_only and input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            if got:
                clear = got
            if not ok:
                say()
                say("STOPPED at step %d: %s" % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
    say()
    say("=" * 78)
    say("DONE: Cine EI bundle PUT BACK." if putback else "DONE: Cine EI check finished." if check_only else "DONE: Cine EI bundle APPLIED (RAM only).")
    say("=" * 78)
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


def ff4k60_standalone(putback, argv):
    """Standalone apply (--ff4k60-58k50-only) or putback (--ff4k60-58k50-putback) of ff4k60_58k50 on A7 IV 6.02."""
    replug = "--replug" in argv
    steps = ([FF4K60_UI_PB, FF4K60_MP_PB, FF4K60_COMMIT_PB, FF4K60_CAVE_PB] if putback
             else [FF4K60_CAVE, FF4K60_COMMIT, FF4K60_MP, FF4K60_UI])
    if "--selftest" in argv:
        return offline("--selftest", steps, one=not replug)
    if "--dry-run" in argv:
        return offline("--dry-run", steps, one=not replug)
    title = ("Sony A7 IV (firmware %s) — put back FF 4K 60p/50p & 5.8K 50p (4 steps)" % FIRMWARE if putback
             else "Sony A7 IV (firmware %s) — FF 4K 60p/50p, 3.5K OG & 5.8K 50p (OFFLINE-EMULATED ONLY)" % FIRMWARE)
    say(title)
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into camera RAM in 4 atomic steps (%s)." % (
        "one USB session per step, with a replug in between" if replug else "all in ONE USB connection"))
    say("Nothing is written to flash or NVRAM. A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in FF4K60_NOTES:
        say("  - " + line)
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            clear = got or clear
            if not ok:
                say()
                say("STOPPED at step %d: %s." % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
            say()
            say("Step %d: %s." % (n, text))
    say()
    say("=" * 78)
    say("DONE: FF 4K 60p/50p & 5.8K 50p PUT BACK." if putback else "DONE: FF 4K 60p/50p & 5.8K 50p APPLIED (RAM only).")
    say("=" * 78)
    if not putback:
        say("  MENU > Shooting > Image Quality > File Format -> Extended Format (Stock / FF 4K 60p / 3.5K OG 60p / 3.5K HD 60p / 5.8K PAL 50p / 5.8K PAL C60 50p).")
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


def main():
    for line in CREDIT:                                                     # Appropriate Legal Notices (GPL-3.0 section 0; NOTICE term 1b)
        say(line)
    say()
    if "--shutter-angle-only" in sys.argv[1:] or "--shutter-angle-putback" in sys.argv[1:]:
        if "--shutter-angle-only" in sys.argv[1:] and "--shutter-angle-putback" in sys.argv[1:]:
            raise SystemExit("--shutter-angle-only and --shutter-angle-putback do not go together. Nothing was sent.")
        return shutterangle3_standalone("--shutter-angle-putback" in sys.argv[1:], sys.argv[1:])
    if "--ff4k60-58k50-only" in sys.argv[1:] or "--ff4k60-58k50-putback" in sys.argv[1:]:
        if "--ff4k60-58k50-only" in sys.argv[1:] and "--ff4k60-58k50-putback" in sys.argv[1:]:
            raise SystemExit("--ff4k60-58k50-only and --ff4k60-58k50-putback do not go together. Nothing was sent.")
        return ff4k60_standalone("--ff4k60-58k50-putback" in sys.argv[1:], sys.argv[1:])
    for flag_on, flag_pb, s_on, s_pb, lbl, notes in (
        ("--awbprio-only", "--awbprio-putback", AWBPRIO97, AWBPRIO97_PB, "FX2-style AWB priority (erlla-97: -1/0/97)", AWBPRIO_NOTES),
        ("--awbprio-88-only", "--awbprio-88-putback", AWBPRIO88, AWBPRIO88_PB, "FX2-style AWB priority (fx2-stock-88: -1/0/88)", AWBPRIO_NOTES),
        ("--lenscompat-only", "--lenscompat-putback", LENSCOMPAT, LENSCOMPAT_PB, "third-party lens AF filter bypass", LENSCOMPAT_NOTES),
        ("--lut-custom-keys-only", "--lut-custom-keys-putback", LUTCK, LUTCK_PB, "LUT Custom Keys unlock (0x59c/0x1f5; mutually exclusive with lut3d)", LUTCK_NOTES),
        ("--histogram-level-overlay-only", "--histogram-level-overlay-putback", HISTLVL, HISTLVL_PB, "electronic level on Histogram DISP screen", HISTLVL_NOTES),
        ("--og-remaintime-300m-only", "--og-remaintime-300m-putback", OG_RT300, OG_RT300_PB, "remaining-time 300 Mbps fix (a7iv#40; never pair w/ --rate100)", OG_RT300_NOTES),
        ("--lcd-display-cal-only", "--lcd-display-cal-putback", LCDDCAL, LCDDCAL_PB, "LCD-only warm-d65 VPH P1 calibration (mutually exclusive w/ hdmi32_pro)", LCDDCAL_NOTES),
    ):
        if flag_on in sys.argv[1:] or flag_pb in sys.argv[1:]:
            if flag_on in sys.argv[1:] and flag_pb in sys.argv[1:]:
                raise SystemExit("%s and %s do not go together. Nothing was sent." % (flag_on, flag_pb))
            return _simple_cp_standalone(flag_pb in sys.argv[1:], sys.argv[1:], s_on, s_pb, lbl, notes)
    if "--hfr-fallback-only" in sys.argv[1:] or "--hfr-fallback-putback" in sys.argv[1:]:
        if "--hfr-fallback-only" in sys.argv[1:] and "--hfr-fallback-putback" in sys.argv[1:]:
            raise SystemExit("--hfr-fallback-only and --hfr-fallback-putback do not go together. Nothing was sent.")
        return hfr_fallback_standalone("--hfr-fallback-putback" in sys.argv[1:], sys.argv[1:])
    if "--ibis-roll-lock-only" in sys.argv[1:] or "--ibis-roll-lock-putback" in sys.argv[1:]:
        if "--ibis-roll-lock-only" in sys.argv[1:] and "--ibis-roll-lock-putback" in sys.argv[1:]:
            raise SystemExit("--ibis-roll-lock-only and --ibis-roll-lock-putback do not go together. Nothing was sent.")
        return ibisroll_standalone("--ibis-roll-lock-putback" in sys.argv[1:], sys.argv[1:])
    if "--cineei-only" in sys.argv[1:] or "--cineei-putback" in sys.argv[1:]:
        if "--cineei-only" in sys.argv[1:] and "--cineei-putback" in sys.argv[1:]:
            raise SystemExit("--cineei-only and --cineei-putback do not go together. Nothing was sent.")
        putback = "--cineei-putback" in sys.argv[1:] or "--putback" in sys.argv[1:]
        if putback and "--check" in sys.argv[1:]:
            raise SystemExit("--check and putback do not go together. Nothing was sent.")
        return cineei_standalone(putback, sys.argv[1:])
    if "--ddx-fix-only" in sys.argv[1:] or "--ddx-fix-putback" in sys.argv[1:]:
        if "--ddx-fix-only" in sys.argv[1:] and "--ddx-fix-putback" in sys.argv[1:]:
            raise SystemExit("--ddx-fix-only and --ddx-fix-putback do not go together. Nothing was sent.")
        return ddx_fix_standalone("--ddx-fix-putback" in sys.argv[1:], sys.argv[1:])
    if "--big6-only" in sys.argv[1:] or "--big6-putback" in sys.argv[1:]:
        if "--big6-only" in sys.argv[1:] and "--big6-putback" in sys.argv[1:]:
            raise SystemExit("--big6-only and --big6-putback do not go together. Nothing was sent.")
        return big6_standalone("--big6-putback" in sys.argv[1:], sys.argv[1:])
    if "--nr-off-only" in sys.argv[1:] or "--nr-putback" in sys.argv[1:]:
        if "--nr-off-only" in sys.argv[1:] and "--nr-putback" in sys.argv[1:]:
            raise SystemExit("--nr-off-only and --nr-putback do not go together. Nothing was sent.")
        return nr_standalone("--nr-putback" in sys.argv[1:], sys.argv[1:])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.set_defaults(hs_only=False, with_xavc_s=False, test=None, lcd32=False, cycle=False, spatial=False, spatial_only=False)
    ap.add_argument("--real57", action="store_true", help="the real 5760x3840 state (F906): first scaler 5760x3840 (og57n_v1), XAVC HS 4K at 24p, with the rear-screen steps")
    ap.add_argument("--si", action="store_true", help="XAVC S-I 4K (All-Intra, AVC 4:2:2 10-bit, both encoder cores) as well: one more encoder step after the state's, at 3840x2560 or "
                    "5760x3840 (the 5.7K one ran at 24p, F1014; the 3840x2560 one has not run). Set File Format XAVC S-I 4K. A V90 card")
    ap.add_argument("--si-hevc", dest="si_hevc", action="store_true", help="XAVC S-I 4K recorded as HEVC (H.265), I pictures only (every frame a sync sample): one more encoder step "
                    "after the state's, at 3840x2560 or 5760x3840 (the 5.7K one ran, F1017; the 3840x2560 one has not run). Set File Format XAVC S-I 4K. Sony's 300 Mbps figure "
                    "(not the menu's 240M / 250M): a V90 card. Not with --si, --no-meta or --rate100")
    ap.add_argument("--hevc25", action="store_true", help="PAL only: two more code words (hevc25_v1) so that XAVC S 4K 25p 4:2:2 10-bit records HEVC (H.265) instead of AVC, at the "
                    "state's size (the FX2 kit's pull request 19, which ran on a PAL FX2; NOT YET RUN ON AN A7 IV). Set XAVC S 4K, 25p, 140M 4:2:2 10-bit. Not with --si, "
                    "--si-hevc or --rate100")
    ap.add_argument("--size", choices=BEYOND_SIZES + ("6912x2880",), help="6912x2880 (2.4:1, the whole 3:2 sensor squeezed vertically; NTSC or PAL), or PAL only (the FX2 kit's pull request 18, ported 2026-12-01; NOT YET RUN ON AN A7 IV): open gate BEYOND 5.7K, "
                    "XAVC S 4K 25p at 300 Mbps in this size, in place of the 4K / --real57 state; the rear-screen steps as the other states have them. 6144x4096 and "
                    "up: record 100M 4:2:0 8-bit")
    ap.add_argument("--hevc-gop1", action="store_true", help="with --test si-hevc-5.7k: the fallback step ogfilesih57p1_v1 (XAVC HS's I/P channel with a GOP of one picture) "
                                                             "instead of the HEVC intra channel")
    ap.add_argument("--hevc-gop1-intrarc", action="store_true", help="with --test si-hevc-5.7k: ogfilesih57p2_v1, the --hevc-gop1 channel with the intra "
                                                                     "rate-control set-up (M 0, rates 0, a per-picture budget of about 300 Mb/s); a test of the 10-frame pulse")
    ap.add_argument("--hevc-gop1-bits", action="store_true", help="with --test si-hevc-5.7k: ogfilesih57p3_v1, the --hevc-gop1 step plus a per-picture budget "
                                                                  "of about 300 Mb/s; a test of the 10-frame pulse")
    ap.add_argument("--old-lcd", action="store_true", help="use the rear-screen steps as they were before 2026-11-21 (lcdfill_v1, lcdcycle_v5: proven, but no focus frames on the rear screen, F966)")
    ap.add_argument("--rate100", action="store_true", help="5.7K: the encoder step as it was before 2026-11-21 (ogfile57_v1): the menu's own bit rate, at most 100 Mbps, instead of 300 Mbps on the 100M settings (B pictures and the MP4 header size as then)")
    ap.add_argument("--no-meta", action="store_true", help="the encoder step without the MP4 header size (before 2026-11-24): the headers say 3840x2160 as the camera's own (4K: ogfile2560_hs_s_v1; 5.7K: ogfile57r300m1_v3)")
    ap.add_argument("--two-units", action="store_true", help="with --test s35-2560 or s35-band: one more step, units2_v1, so that 4K runs on two scaler "
                                                             "units (the owner's camera comes up with four since 2026-11-19, F800); a test of the slow 60p timer")
    ap.add_argument("--no-cycle", action="store_true", help="leave out the C3 anamorphic preview cycle (step 6): C3 keeps its own function in movie mode")
    ap.add_argument("--no-lcd32", action="store_true", help="leave out the rear-screen step: live view squeezed in a 16:9 letterbox, as before 2026-11-19")
    ap.add_argument("--nr-off", action="store_true", help="switch the camera's movie noise reduction off (temporal and spatial): two more steps at "
                                                          "the end, nrvoff_v1 and nrsoff_v1 (proven on the camera, F1058); combine with --lim28-off for all three")
    ap.add_argument("--nrv-off", action="store_true", help="switch temporal 3DNR off alone (nrvoff_v1)")
    ap.add_argument("--nrs-off", action="store_true", help="switch spatial NR off alone (nrsoff_v1: CamNrOnOff 0x1a39189)")
    ap.add_argument("--lim28-off", action="store_true", help="switch high-ISO limiter LIM28 off (S_LIM28_ONOFF 0x1a3918b; combines with --nr-off or --nrs-off via nrslim28off_v1)")
    ap.add_argument("--nr-off-only", action="store_true", help="apply only the noise reduction switch(es) (standalone; defaults to temporal + spatial)")
    ap.add_argument("--nr-putback", action="store_true", help="put back the noise reduction switch(es) (level 17; defaults to temporal + spatial)")
    ap.add_argument("--nr-on", action="store_true", help="keep the camera's noise reduction (no question)")
    ap.add_argument("--dsq-menu", action="store_true", help="one more step at the end: the De-Squeeze Display menu item (MENU > Display Option, "
                                                            "movie and stills) with 3:2, 2:1, 2.25:1, 2.39:1, 2.55:1, 1.33V, 1.5V, 1.6V, 1.7V and a "
                                                            "custom key (dsqmenu_v7); needs the rear-screen steps (lcdfill_v2 and lcdcycle_v7)")
    ap.add_argument("--ddx-fix", action="store_true", help="open-gate dead/hot-pixel fix (ddxbase_a7iv_v1, Issue #18): two atomic RAM-only steps "
                                                           "(cave at 0xb10f40, then single commit word at 0x7d9ea4) redirecting open-gate DDX lookup to "
                                                           "Sony's full-sensor 0x8000 BASE list. OFFLINE-EMULATED ONLY — NOT YET RUN ON AN A7 IV")
    ap.add_argument("--no-ddx-fix", action="store_true", help="skip the open-gate dead/hot-pixel fix without asking")
    ap.add_argument("--ddx-fix-only", action="store_true", help="apply only the open-gate dead/hot-pixel fix (2 atomic steps; standalone or on top of open gate)")
    ap.add_argument("--big6-only", action="store_true", help="apply only the Big 6 step (standalone or on top of open gate)")
    ap.add_argument("--big6-putback", action="store_true", help="put back the Big 6 step")
    ap.add_argument("--ddx-fix-putback", action="store_true", help="put back the open-gate dead/hot-pixel fix (commit word first, then zero cave)")
    ap.add_argument("--big6", action="store_true", help="one more step at the end: Sony's HOME function on the movie custom keys (MENU > Setup > "
                                                        "Custom Key, movie), which opens the FX2's Big 6 Home Screen (big6_v1; ran on an A7 IV: works)")
    ap.add_argument("--ibis-roll-lock", action="store_true", help="append 4-axis Anamorphic IBIS Roll Lock (ibisroll_a7iv_v1, level 16; OFFLINE-EMULATED ONLY)")
    ap.add_argument("--shutter-angle", action="store_true", help="append True Shutter Angle 3.0 (shutterangle3_a7iv_v1, level 37; OFFLINE-EMULATED ONLY)")
    ap.add_argument("--cineei", action="store_true", help="append Cine EI / Base ISO (800/2500) / Exposure Index bundle (bkclamp3 + ceiiso + cineei2, level 37; OFFLINE-EMULATED ONLY)")
    ap.add_argument("--replug", action="store_true", help="the old way: each step in its own USB session, with an unplug and replug of the "
                                                          "cable in between. Without it every step goes in ONE USB session (since 2026-11-29)")
    ap.add_argument("--ntsc", action="store_true", help="the camera's NTSC/PAL Selector is on NTSC (24p); without --ntsc or --pal the script asks")
    ap.add_argument("--pal", action="store_true", help="the camera's NTSC/PAL Selector is on PAL (25p, XAVC S 4K): step 2 is the design for drive mode 0x880 (F965)")
    ap.add_argument("--dry-run", action="store_true", help="show what each step would send, on a simulated camera; nothing is sent")
    ap.add_argument("--selftest", action="store_true", help="run each step's self-test on a simulated camera; nothing is sent")
    args = ap.parse_args()
    if sum(bool(x) for x in (args.test, args.hs_only, args.real57, args.size)) > 1:
        raise SystemExit("--test, --hs-only, --real57 and --size do not go together. Nothing was sent.")
    beyond = args.size in BEYOND_SIZES
    if beyond and (args.rate100 or args.no_meta):
        raise SystemExit("--rate100 and --no-meta do not go with these sizes: they have one encoder step (300 Mbps, headers at the real size). Nothing was sent.")
    if args.size == "6912x2880" and args.rate100:
        raise SystemExit("--rate100 does not go with 6912x2880 (--no-meta gives the classic step with the menu's bit rate). Nothing was sent.")
    if beyond and args.ntsc:
        raise SystemExit("--size %s is for a camera set to PAL (XAVC S 4K 25p, drive mode 0x880): the sensor steps of these sizes exist for PAL only. Nothing was sent." % args.size)
    st = STATES[args.test or (("beyond-" if beyond else "size-") + args.size if args.size else "real57" if args.real57 else "hs-only" if args.hs_only else "default")]
    steps, formats, size = st["steps"], st["formats"], st["size"]
    if args.lcd32 and LCD_32 not in steps:
        steps = steps + [LCD_32]
    if args.cycle and args.no_lcd32:
        raise SystemExit("--cycle needs the rear-screen step (lcdfill_v2): do not combine it with --no-lcd32. Nothing was sent.")
    if args.no_lcd32:
        steps = [x for x in steps if x != LCD_32 and x not in CYCLES]   # the cycle starts from lcdfill's 3:2 state
    if args.no_cycle:
        steps = [x for x in steps if x not in CYCLES]
    if args.cycle and not any(x in steps for x in CYCLES):
        if LCD_32 not in steps:
            steps = steps + [LCD_32]
        steps = steps + [CYCLE_V7]
    if args.rate100:
        if args.test in ("5.7k-300-m1", "5.7k-300-m1all", "5.7k-meta"):
            raise SystemExit("--rate100 does not go with the M = 1 tests: they are 300 Mbps tests. Nothing was sent.")
        if args.test == "si-hevc-5.7k":
            raise SystemExit("--rate100 does not go with the HEVC S-I test: its MP4 track takes the 5760x3840 size from step 4's header sites. Nothing was sent.")
        steps = [ENC_57 if x in (ENC_57_300, ENC_57_300_M1_V4) else x for x in steps]
    if args.no_meta:
        if ENC_SIH_57 in steps:
            raise SystemExit("--no-meta does not go with the HEVC S-I test: its MP4 track takes the 5760x3840 size from step 4's header sites. Nothing was sent.")
        steps = [{ENC_HS_S_V2: ENC_HS_S, ENC_57_300_M1_V4: ENC_57_300_M1ALL, ENC_AN69_V4: ENC_AN69}.get(x, x) for x in steps]
    if sum(bool(x) for x in (args.si, args.si_hevc, args.hevc25)) > 1:
        raise SystemExit("--si, --si-hevc and --hevc25 do not go together: one codec choice. Nothing was sent.")
    if args.si or args.si_hevc or args.hevc25:
        if args.test:
            raise SystemExit("--si, --si-hevc and --hevc25 go with the kit's own states, not with --test. Nothing was sent.")
        at = next((i for i, x in enumerate(steps) if x in (ENC_HS_S_V2, ENC_HS_S, ENC_57_300_M1_V4, ENC_57_300_M1ALL, ENC_57_300, ENC_57, ENC_AN69_V4, ENC_AN69) + tuple(d["enc"] for d in BEYOND.values())), None)
        if at is None:
            raise SystemExit("This state has no encoder step to put the codec step after. Nothing was sent.")
        if args.hevc25:
            if args.ntsc:
                raise SystemExit("--hevc25 is for a camera set to PAL (XAVC S 4K 25p): on NTSC XAVC HS 4K records HEVC already. Nothing was sent.")
            if args.size in BEYOND_SIZES and not REC_422[args.size]:
                raise SystemExit("--hevc25 changes XAVC S 4K 4:2:2 10-bit only, and %s records 4:2:0 8-bit (AVC at 100M): it would do nothing there. Nothing was sent." % args.size)
            if args.rate100:
                raise SystemExit("--hevc25 does not go with --rate100 (the 300 Mbps encoder steps carry the HEVC edit-list and size sites it needs). Nothing was sent.")
            steps = steps[:at + 1] + [HEVC25] + steps[at + 1:]
            formats = "XAVC S 4K"
            st = dict(st, formats="XAVC S 4K", pal_formats="XAVC S 4K", notes=st["notes"] + [
                "HEVC at 25p: XAVC S 4K 25p 4:2:2 10-bit records HEVC (H.265) (140M; also 100M). Do not use XAVC S 4K 24p at 200M or 280M, 4:2:2 at 30p / 50p / 60p, or change",
                "the file format or the frame rate while it is applied. It ran on a PAL FX2 (stock picture and 5.7K); NOT YET RUN ON AN A7 IV."])
        else:
            kind = {"3840x2560": "2560", "5760x3840": "57"}.get(st["size"])
            if kind is None or args.size:
                raise SystemExit("--si and --si-hevc go with the 3840x2560 and 5760x3840 states (not with --size). Nothing was sent.")
            if args.si_hevc and (args.no_meta or args.rate100):
                raise SystemExit("--si-hevc does not go with --no-meta or --rate100: its MP4 track takes the real size from the encoder step's header sites. Nothing was sent.")
            add = {("si", "2560"): ENC_SI_2560, ("si", "57"): ENC_SI_57, ("hevc", "2560"): ENC_SIH_2560_P1, ("hevc", "57"): ENC_SIH_57_P1}[("hevc" if args.si_hevc else "si", kind)]
            steps = steps[:at + 1] + [add] + steps[at + 1:]
            formats = "XAVC S-I 4K"
            st = dict(st, formats="XAVC S-I 4K", pal_formats="XAVC S-I 4K", notes=st["notes"] + (
                ["XAVC S-I 4K is recorded as HEVC (H.265) with I pictures only: every frame a sync sample, Sony's 300 Mbps figure (not the menu's 240M / 250M), a rate-control",
                 "pulse about every tenth frame. Set File Format XAVC S-I 4K (24p 240M / 25p 250M). A V90 card. The 5.7K one ran on an A7 IV (F1017); NOT YET RUN at 3840x2560."]
                if args.si_hevc else
                ["XAVC S-I 4K (All-Intra, AVC 4:2:2 10-bit) is set up as well as XAVC HS 4K and XAVC S 4K. Set File Format XAVC S-I 4K (24p 240M / 25p 250M). A V90 card.",
                 "The 5.7K step ran on an A7 IV (F1014); NOT YET RUN at 3840x2560."]))
    chosen = [(flag, step) for flag, step in (("--hevc-gop1", ENC_SIH_57_P1), ("--hevc-gop1-intrarc", ENC_SIH_57_P2), ("--hevc-gop1-bits", ENC_SIH_57_P3))
              if getattr(args, flag[2:].replace("-", "_"))]
    if len(chosen) > 1:
        raise SystemExit("Choose one of --hevc-gop1, --hevc-gop1-intrarc, --hevc-gop1-bits. Nothing was sent.")
    if chosen:
        if ENC_SIH_57 not in steps:
            raise SystemExit("%s goes with --test si-hevc-5.7k only. Nothing was sent." % chosen[0][0])
        steps = [chosen[0][1] if x == ENC_SIH_57 else x for x in steps]
    if args.two_units:
        if args.test not in ("s35-2560", "s35-band"):
            raise SystemExit("--two-units goes with --test s35-2560 or --test s35-band. Nothing was sent.")
        at = steps.index(OUT_2560) + 1 if OUT_2560 in steps else 1
        steps = steps[:at] + [UNITS2] + steps[at:]
    if st.get("ntsc_only") and args.pal:
        raise SystemExit("This test changes only XAVC HS 4K 24p 100M 4:2:2 10bit, which a camera set to PAL does not offer. Set the "
                         "NTSC/PAL Selector to NTSC for it. Nothing was sent.")
    if args.old_lcd:
        steps = [{LCD_32: LCD_32_V1, CYCLE: CYCLE_V5, CYCLE_V7: CYCLE_V5}.get(x, x) for x in steps]
    if args.spatial or args.spatial_only:
        if args.test not in NR_TESTS:
            raise SystemExit("--spatial and --spatial-only go with --test nr-4k or --test nr-5.7k. Nothing was sent.")
        if args.spatial and args.spatial_only:
            raise SystemExit("Choose one of --spatial (both steps) and --spatial-only. Nothing was sent.")
        steps = [x for x in steps if x != NRV_OFF] + ([NRV_OFF] if args.spatial else []) + [NRS_OFF]      # the noise-reduction steps stay last
        head = st["notes"][:5] if args.spatial else ["THIS IS A TEST of the spatial step alone. Temporal noise reduction stays as the camera has it."]
        st = dict(st, notes=head + NR_SPATIAL_NOTES + st["notes"][6:])
    elif args.test in NR_TESTS:
        steps = [x for x in steps if x != NRV_OFF] + [NRV_OFF]                      # last, whatever the rear-screen flags did
    if args.ntsc and args.pal:
        raise SystemExit("--ntsc and --pal do not go together. Nothing was sent.")
    any_nr_off = any((args.nr_off, args.nrv_off, args.nrs_off, args.lim28_off))
    if any_nr_off and args.nr_on:
        raise SystemExit("--nr-on does not go with --nr-off / --nrv-off / --nrs-off / --lim28-off. Nothing was sent.")
    if (any_nr_off or args.nr_on) and args.test:
        raise SystemExit("Noise-reduction options go with the open-gate states, not with --test (the noise tests have their own steps). Nothing was sent.")
    if args.ddx_fix and args.no_ddx_fix:
        raise SystemExit("--ddx-fix and --no-ddx-fix do not go together. Nothing was sent.")
    nr_sel = ((bool(args.nr_off or args.nrv_off), bool(args.nr_off or args.nrs_off), bool(args.lim28_off)) if any_nr_off
              else (False, False, False) if (args.nr_on or args.test) else None)
    ddx_fix = True if args.ddx_fix else False if (args.no_ddx_fix or args.test) else None
    tail = []
    if args.dsq_menu:
        if LCD_32 not in steps or CYCLE_V7 not in steps:
            raise SystemExit("--dsq-menu needs the rear-screen steps lcdfill_v2 and lcdcycle_v7 (do not combine it with --no-lcd32, --no-cycle "
                             "or --old-lcd). Nothing was sent.")
    if args.dry_run or args.selftest:
        nr_extra = nr_steps(*nr_sel) if nr_sel else []
        ddx_extra = [DDX_CAVE, DDX_COMMIT] if ddx_fix else []
        dsq_extra = [DSQ_MENU] if args.dsq_menu else []
        ibis_extra = [IBIS_ROLL_LOCK] if args.ibis_roll_lock else []
        shutter_extra = [SHUTTERANGLE3] if args.shutter_angle else []
        cineei_extra = [BKCLAMP3_APPLY, CEIISO_APPLY, CINEEI_APPLY] if args.cineei else []
        big6_extra = [BIG6] if args.big6 else []                                    # last, as in the real run
        return offline("--dry-run" if args.dry_run else "--selftest",
                       for_family(steps + nr_extra, "PAL" if args.pal or st.get("pal_only") or st.get("pal_size") or args.hevc25 else "NTSC") + ddx_extra + dsq_extra + ibis_extra + shutter_extra + cineei_extra + big6_extra,
                       one=not args.replug)

    say(st["title"])
    say("-" * 78)
    family = "PAL" if args.pal or st.get("pal_size") or args.hevc25 else "NTSC" if args.ntsc else ask_family()
    if nr_sel is None:
        nr_sel = ask_nr()
    if any(nr_sel):
        steps = steps + nr_steps(*nr_sel)                                          # before tail: a refusal leaves the open gate state complete
        st = dict(st, notes=st["notes"] + nr_notes(*nr_sel))
    if ddx_fix is None:
        ddx_fix = ask_ddx()
    if ddx_fix:
        tail += [DDX_CAVE, DDX_COMMIT]
        st = dict(st, notes=st["notes"] + DDX_NOTES)
    if args.dsq_menu:
        tail.append(DSQ_MENU)                                                       # after everything: it drives the lines those two set up
    if args.ibis_roll_lock:
        tail.append(IBIS_ROLL_LOCK)
        st = dict(st, notes=st["notes"] + IBIS_ROLL_LOCK_NOTES)
    if args.shutter_angle:
        tail.append(SHUTTERANGLE3)
        st = dict(st, notes=st["notes"] + SHUTTERANGLE3_NOTES)
    if args.cineei:
        tail.extend([BKCLAMP3_APPLY, CEIISO_APPLY, CINEEI_APPLY])
        st = dict(st, notes=st["notes"] + CINEEI_NOTES)
    if args.big6:
        tail.append(BIG6)                                                           # last: nothing depends on it
    if st.get("ntsc_only") and family != "NTSC":
        raise SystemExit("This test changes only XAVC HS 4K 24p 100M 4:2:2 10bit, which a camera set to PAL does not offer. Set the "
                         "NTSC/PAL Selector to NTSC for it. Nothing was sent.")
    steps, rate = for_family(steps, family) + tail, st.get("rates", RATE)[family]
    if family == "PAL":
        formats = st.get("pal_formats", "XAVC S 4K")   # on PAL the camera's own menu offers XAVC HS 4K at 50p only (Super 35); 25p exists in XAVC S 4K (and S-I 4K)
    say()
    if st["test"]:
        say(st["test"] + ".")
        say()
    say("This writes TEMPORARY settings into the camera's memory, in %d steps (%s). Nothing is" % (
        len(steps), "one USB session per step, with a replug in between" if args.replug else "all in ONE USB session"))
    say("written to flash. A cold boot (battery out for 10 seconds) removes all of it.")
    say()
    say("Before you start:")
    say("  1. The camera is set to %s: in the menu, set File Format to %s and the frame rate to %s." % (family, formats, rate))
    if st.get("s35"):
        say("     Record Setting: any 4K %s setting. 4K %s is always Super 35 on this camera (APS-C S35 is used by itself)." % (rate.split()[0], rate.split()[0]))
        say("     Proxy Recording: Off.")
    say("  2. Cold boot the camera: power off, battery out for 10 seconds, battery in.")
    say("  3. Turn it on with the mode dial on STILLS (not movie).")
    if any(x in steps for x in CYCLES):
        say("     For the C3 cycle nothing needs setting: in movie mode the C3 key itself is taken over (whatever it is")
        say("     assigned to); in stills C3 works as before.")
    if CYCLE_V7 in steps:
        say("     The cold boot matters here: this C3 step is refused while the earlier one (open_gate_apply.cmd) is applied.")
    say("  4. Connect the USB cable. USB Connection Mode: Mass Storage.")
    say()
    say("While it is applied:")
    if st.get("band"):
        say("  - Only drive mode 0x821 changes (Super 35 4K at 25p, 30p, 50p and 60p): its picture should be stock. Full frame, Super 35")
        say("    4K 24p and Super 35 HD are not touched. The encoder is not touched.")
    elif st.get("s35"):
        say("  - Only %s at %s (Super 35) records properly. Do NOT record in another 4K format or" % (formats, rate))
        say("    frame rate, and do not record full-frame 4K (24p/25p/30p) in this state: the encoder is set for the new size")
        say("    (a mode that is not set up can stop the camera responding; it then needs a cold boot).")
    else:
        say("  - Only %s at %s records properly. Do NOT record in another 4K format or" % (formats, rate))
        say("    frame rate, and stay in full-frame 4K: do not switch to HD or to APS-C/Super 35")
        say("    (a mode that is not set up can stop the camera responding; it then needs a cold boot).")
    for k, line in enumerate(st["notes"]):
        say(("  - " if k == 0 or line[:1].isupper() and st["notes"][k - 1].endswith((".", ")")) else "    ") + line)
    say("  - Do not change the NTSC/PAL Selector while it is applied.")
    if st.get("s35"):
        say("  - Step 1 carries the stored sensor record for NTSC (59.94p) and for PAL (50p) and writes the one the camera holds.")
    elif family == "PAL" and st.get("pal_formats"):
        say("  - On PAL: XAVC S-I 4K at 25p (and XAVC S 4K at 25p as a control). That S-I 25p uses the same full-frame mode as")
        say("    XAVC S 4K 25p (drive mode 0x880) is assumed, not read from a camera: if the picture looks stretched, say so.")
    elif family == "PAL":
        say("  - On PAL use XAVC S 4K: the camera offers XAVC HS 4K at 50p only (Super 35), which this state does not cover.")
        say("  - PAL is new (first camera runs 2026-11-21, one camera): step 2 changes drive mode 0x880, the mode PAL uses for 25p.")
        say("    If the picture looks stretched or the camera restarts, say so.")
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")

    clear = last_result_sha()
    for n, (level, design, sha, facts_key, what) in enumerate(steps if args.replug else (), 1):
        try:
            ready = wait_for_drive(first=(n == 1))
        except KeyboardInterrupt:
            ready = False
        if not ready:
            say()
            say("STOPPED before step %d: the camera did not show as a USB drive." % n)
            if n > 1:
                say("Steps 1 to %d are in the camera's memory, the rest are not. Do not record like this." % (n - 1))
                say(COLD_BOOT)
            raise SystemExit(1)
        ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
        clear = got or clear
        if not ok:
            say()
            say("STOPPED at step %d: %s." % (n, text))
            say("The settings are NOT complete. Do not record like this.")
            if n == 1 and "nothing is written" in text:
                say("Step 1 only works straight after a cold boot with the dial on stills, before movie mode has been used.")
            if level == 5 and "holds neither" in text:
                say("Step 2 was run for a camera set to %s and the camera's stored sensor record is not the %s one. Check Menu > Setup >" % (family, family))
                say("Area/Date > NTSC/PAL Selector and give that answer next time. Nothing of step 2 was written.")
                if family == "PAL":
                    say("If the camera is on PAL: the record of drive mode 0x880 has not been read from a camera yet; send the session folder.")
            say(COLD_BOOT + " Then start again from the list at the top.")
            raise SystemExit(1)
        say()
        say("Step %d: %s." % (n, text))
    if not args.replug:
        one_session_apply(steps, shown, family, clear)

    say()
    say("=" * 78)
    say("ALL %d STEPS ARE IN PLACE." % len(steps))
    say("=" * 78)
    say("Now:")
    say("  1. Unplug the USB cable. Do not power the camera off.")
    if LCD_32 in steps or LCD_32_V1 in steps:
        say("  2. Turn the dial to movie. The rear screen shows the full-height picture at 3:2, filling the screen.")
    if LCD_32 in steps:
        say("     The focus frames are drawn on the rear screen (since 2026-11-21). For a tracking box on a touched subject,")
        say("     set the camera's touch function to Touch Tracking.")
    if CYCLE_V7 in steps:
        say("     Press C3 to step the rear screen 3:2 -> 2:1 -> 2.25:1 -> 2.4:1 -> 3:2 (say what")
        say("     each press shows). Avoid touching the screen or other buttons while the steps run.")
    if BIG6 in steps:
        say("     Big 6 (ran on an A7 IV: works):")
        for line in BIG6_NOTES[:3]:
            say("       " + line)
    if DSQ_MENU in steps:
        say("     MENU > Display Option > De-Squeeze Display (movie or stills): 3:2, 2:1, 2.25:1, 2.39:1, 2.55:1 (1.7x), and 1.33V / 1.5V /")
        say("     1.6V / 1.7V for an anamorphic lens turned 90 degrees (bars left and right). One setting for both: a choice sets the movie")
        say("     and the stills preview. In movie C3 cycles 3:2 / 2:1 / 2.25:1 / 2.4:1 (the movie preview only; not from 2.55:1 or a V")
        say("     choice: pick another choice first). To put it on a key: MENU > Setup > Custom Key (movie or stills), a key other than")
        say("     C3, page Display Option. A custom key stays assigned after a cold boot but then does nothing.")
    elif CYCLE in steps or CYCLE_V5 in steps:
        say("     Press C3 to step the rear screen 3:2 -> 2:1 -> 2.4:1 -> 3:2 (say what")
        say("     each press shows). Avoid touching the screen or other buttons while the steps run.")
    elif st.get("look"):
        for line in st["look"]:
            say(line)
    else:
        say("  2. Turn the dial to movie. The rear screen shows the full-height picture, squeezed.")
    if SHUTTERANGLE3 in steps:
        say("     True Shutter Angle 3.0 active in Movie S/M, S&Q S/M and Flex Tv manual (default 180deg; C1 toggles Angle <-> Time).")
    if st.get("record"):
        for line in st["record"]:
            say(line % rate if "%s" in line else line)
    elif st["test"]:
        say("  3. Record a few seconds in %s at %s, stop, and play the clip back." % (formats, rate))
        say("     The file should be %s." % size)
    else:
        say("  3. Record in %s at %s. The file is %s." % (formats, rate, size))
    say()
    say("Remember:")
    if st.get("band"):
        say("  - This state records the stock 3840x2160 file in every mode; only the sensor window of Super 35 4K 25p-60p is changed.")
    else:
        say("  - Stay in %s at %s, %s. Other formats and frame rates do not work in this state." % (formats, rate, "Super 35" if st.get("s35") else "full frame"))
    say("  - Power-off, a restart or a cold boot removes the settings; run this again to get them back.")
    if args.test in ("5.7k", "5.7k-300", "5.7k-300-m1", "5.7k-300-m1all", "5.7k-300-slot8", "4k-meta", "5.7k-meta", "si-4k", "si-5.7k", "si-hevc-5.7k", "s-hevc-4k", "s-hevc-5.7k") + S35_TESTS + NR_TESTS:
        say("  - IF IT FAILS: leave the camera on if you can, connect USB, and report what you saw before any cold boot.")
    say("  - When you are done, cold boot the camera to return it to stock.")
    say("  - If the camera misbehaves and will not respond: " + COLD_BOOT)


if __name__ == "__main__":
    main()
