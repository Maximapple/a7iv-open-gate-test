# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""One step of the open-gate apply: send one pinned helper library to the camera in service mode, let it run, fetch its
result, remove it. Called by open_gate_apply.py; every packet is checked against a fixed list before it is sent.
"""
import argparse
import posixpath
import re
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(HERE / "helper"))
import ct1_common as c

# level -> (file, SHA-256): the builds inspected by check_built.py and run by emu_built.py. --level picks one; main() sets the three names below.
LIBS = {1: ("libJit_level1.so", "70b2695e917a19e05ca15f674f1260dab6e19f479bb963a697ea510eec3beeec"),
        2: ("libJit_level2.so", "2e1b083463392604af3f33a0bb84237ebeecc5bc19a6741c90509ef7fcf1f51f"),
        3: ("libJit_level3.so", "d6993559673619795e52b07fbf0c842dcfc1c102f0cd1e7d65cc328452e1bbd4"),
        4: ("libJit_level4.so", "8a373006706bfddc0d067b020dc35bad09c6683a61ff124da36dd2cc568e66e1"),   # level 4 WRITES 64 bytes to coprocessor memory and restores them
        # levels 5 and 6 WRITE the test change (13 sites of og4k_data_v1 and 24 bytes of the stored drive-parameter record) and put it back
        5: ("libJit_level5.so", "8bfb946009ef166dc7990cd10a86ad5bc776217389a4ca9f1b3fcc7a3aa0ecf4"),
        6: ("libJit_level6.so", "1020aaaee7f20ca53d51c25b9b8e7fa72670169bc8e1318d7becc08c355250a2"),
        7: ("libJit_level7.so", "0c68b776d0cb860675d1e53a0c297f00d50747f22edc57a46ac0423513647226"),   # level 7 is read-only: the stored drive-parameter records
        8: ("libJit_level8.so", "81c578a2ecb147aca119df5cb9835dd79c05cd5cd19487d5daa9300ae3bf06ac"),   # level 8 is read-only: level 7 plus what the 14 sites hold and the working state
        9: ("libJit_level9.so", "02033967cc92ad97d4d7a744ae2c0b260327ce2ad1413aa77a6bd8246a35fef6"),   # level 9 is read-only, main processor only: /log and the kernel log buffer
        10: ("libJit_level10.so", "2ca49ecf301e0c18ef2ed401ced681fca17c472d193097d6f618c158862b2f90"),  # level 10 is read-only: the coprocessor's kprint and boot-time logs
        # level 12 is read-only: the state of the coprocessor's memory manager (there is no level 11 build)
        12: ("libJit_level12.so", "0b5f6ad293a693834019498d29ab873bbf7f7d6f697cb7b27cd37ff18eb96a28"),
        # level 15 is read-only: the movie output state (output records with their format code, size table, resize state, the memory id table; F684)
        15: ("libJit_level15.so", "5917c00c4909f6324e62c2526ac1635c0c58bc1055fe31df3b5e276653f0aba2"),
        # level 21 is read-only: the raw ports' state, the encoding type each RDC port object last had set (level 15's code, its own ranges)
        21: ("libJit_level21.so", "50fe0a917cce83e9503cf3813fc9f33fb618a55b6a7a2732c0908b38028e085f"),
        # level 28 is read-only: the frame widgets' state (the model rings cpActAfWindow and cpActTrackingFrame read, their rectangle tables, the
        # display's fit-word page; F966, F967; level 15's code, its own ranges; build/frame_state.py decodes it)
        28: ("libJit_level28.so", "d0b0735cd888df6ca0766732b620ca6d884b93486de96842854e67d509eecdcd"),
        # level 33 is read-only: the tone-curve state (the picture-quality module's variables with the four computed curves, the curve pointer
        # table, the S-Log source tables, the settings block; F1043; level 15's code, its own ranges; build/tone_state.py decodes it)
        33: ("libJit_level33.so", "c2b67fa33bc1fdf5e5e56926c5f1b61381711acba24a643a9f6c88754a2af865"),
        # level 34 is read-only: the spatial noise-reduction state (run-time tuning tables 0x12af000+0x7000, the picture calculation's state,
        # output buffers, toggle and debug copies, the camera context, the settings block with the setter arrays; F1053, request 79;
        # level 15's code, its own ranges; build/nrs_state.py decodes it)
        34: ("libJit_level34.so", "77e5ee9361aee599bc09a13f2e539c85c7486c3f151ec25ba9af4df2d99b0b0e"),
        # level 35 is read-only: the display state (the memory the display driver, the display framework and the InfraBB video code address
        # directly, 21 ranges, 491,520 bytes, and the camera core's context; F1067, modding/TONE12_TEST.md; level 15's code, its own
        # ranges; build/disp_state.py holds the table and compares two reads)
        35: ("libJit_level35.so", "ea28cd97907790a6ea7941c4e70f3d6eb75e2957990692868611111a3e087c6c"),
        # level 22 is read-only, main processor only: the VCD codec's clock word, its window registers and its program area (stage V2)
        22: ("libJit_level22.so", "ae7c5d2018a500ffbc1b157ecba8a6070d0ecb0f2a285d811f6b8bb29091c10d"),
        # level 26 is read-only, main processor only: the VCD program area as plain memory (F780), before any code of ours runs there
        26: ("libJit_level26.so", "ebc16c4fa6e2bf9ac10c4b862565363a6d34cdfc0b7748e25950a096dce7dbe6"),
        # level 27 WRITES: hello_v1 run on the VCD codec CPUs (stage V4); everything written is put back
        27: ("libJit_level27_hello_v1.so", "706285a5af410115ad69f5b7ef9933341341c85c768744d8565dcb4d9346c69b")}
RECORDS = HERE.parent.parent / "evidence" / "pipeline" / "og4k_drvparam_records_emu.json"     # the emulated stock and design records of mode 0x8c0
# --design: another design's builds of levels 5, 6 and 8 (helper/gen_expected.py --design, build commands in README.md). Checked by
# check_built.py and emu_built.py with CT6_DESIGN set to the design's name.
DESIGN_LIBS = {"fhband_v1": {5: ("libJit_level5_fhband_v1.so", "982d2ea9d8916246a171c204004715a6cd6a080c2e97a509ad2a0157b9a78ef1"),
                             6: ("libJit_level6_fhband_v1.so", "87df78823088ad546e6243025840fece07745fca21a4500b45c8a4a6fbf1328e"),
                             8: ("libJit_level8_fhband_v1.so", "51c7fbc0120c33805ebe5a17e70bd6d08546f4032ff53b1ff5c7feaf12fe7d9b")},
               # ogsq_v1: 3:2 full-height open gate, squeezed into the stock 4K picture (modding/OGSQ_V1.md)
               "ogsq_v1": {5: ("libJit_level5_ogsq_v1.so", "81e95f87df890a72f899bc74c32ac296495116dbdbea2a5e24e33c2a49b99559"),
                           6: ("libJit_level6_ogsq_v1.so", "a8c04568e3cf551df7f137f5b7fe0abf70398d1d77b401c5e0dcfc5d37a8f87e"),
                           8: ("libJit_level8_ogsq_v1.so", "a87a4c2a777362213e8d771c2bef9170148e8c924d94102e0c3e476cde895e14")},
               # the stage-height bracket (build/build_fhstage.py, F663): a 4080-row and a 4112-row first stage, bottom-aligned, stock after the scaler
               "fhs4080_v1": {5: ("libJit_level5_fhs4080_v1.so", "51f965e59fc90dfff458283b2672f1c9a4649642a6d928ea2591b7817a40bea0"),
                              6: ("libJit_level6_fhs4080_v1.so", "06d22ac563eaa1137a5cd02c0b7953f1fb1e33ea20c63848b7dcf85a31d40600"),
                              8: ("libJit_level8_fhs4080_v1.so", "98812b36e08445f5d5eea1e331ce34afbc8e75a78d54993dc38acf2e03f4cba5")},
               # rebuilt 2026-11-17 with the corrected rule for the four stage-height fields (F664); never run with the earlier build
               "fhs4112_v1": {5: ("libJit_level5_fhs4112_v1.so", "f14c560db32a2b899109a37eb76ae180783e1c837a4d6bb530739f2a4c043335"),
                              6: ("libJit_level6_fhs4112_v1.so", "34d666cdf3b187e8b2419aa47c2af6c295f4b6372344cae4bc63c3c18dae338c"),
                              8: ("libJit_level8_fhs4112_v1.so", "7649ac2158f53207f1d0546d621ebf48da1b7d4e8ad5158cb90d85bb4ae9a080")},
               # F664: the four stage-height fields (+0xb1c, +0xb40, +0xb48, +0xb58) as stage height + 28 (+27); og_build's model gave them 6 rows too many
               "ogsq_v2": {5: ("libJit_level5_ogsq_v2.so", "4439c6b69b97c96db394154c73671c201d9b658221f28481cb852b49d38c6a43"),
                           6: ("libJit_level6_ogsq_v2.so", "b055e2837e20f67c555da5a5d430e610de8f5ebd86d70cff00dd105ccab248c6"),
                           8: ("libJit_level8_ogsq_v2.so", "dbe99733ba1a891b954f6a666090b948c0fb0e4c17b2d06f3dd0ed233f0cdb2b")},
               # F681: ogsq_v2 plus the vertical sampling ratio 27/32 in the stored record (+6, +7), so that the resize fit keeps the whole
               # 3:2 window and the picture comes out squeezed (26 record bytes where the others have 24). Goes with level 13 dmmwb4688_v1.
               # ogh2560_v1: ogsq_v3 with the first-stage scaler giving 4336x2560 instead of 4336x2438 (stock widths and seam): real 2,560 rows for the
               # 3840x2560 file, and a test of a taller picture after the first scaler without og4k_data_v1's six-row error (build/build_fhpost.py, F711)
               # ogw5760_v1: ogsq_v3 with the first-stage scaler giving 5760x2438: halves 2924/2892 wide, wider than any stock mode (F711)
               "ogw5760_v1": {5: ("libJit_level5_ogw5760_v1.so", "bc38d0bb851a25dc3be16e103d0f491739fe0161951dea92434116ea2bf6ffdd"),
                              6: ("libJit_level6_ogw5760_v1.so", "9f3933363f0bc759c0e04c9a46484ca6e38490462a6c5f42a1c0b4ca315ed35d"),
                              8: ("libJit_level8_ogw5760_v1.so", "98400f79ea611f96308c83bf8334df19c731e60f139889aeacea4496583648eb")},
               # half-width bracket after F793/F795/F797: first scaler 4640x2438 (halves 2364/2332, the FX30's width) and 5152x2438 (2620/2588)
               "ogw4640_v1": {5: ("libJit_level5_ogw4640_v1.so", "db09829e8bbbe657413ea63827be73b588c4cbfe3c0b4a9128cbeba5ea691eab"),
                              6: ("libJit_level6_ogw4640_v1.so", "4153c33a6785593248ac48c99733c73fbdc6d5b0fdc6480dbfd8063bc18f656f"),
                              8: ("libJit_level8_ogw4640_v1.so", "e935a97bf954b5512e2de2465e34fb78aca9fe2f4b2727568e95860b797ede30")},
               # ogw4640_v2: ogw4640_v1 with per-half history line sizes 584/576 (no 8-byte overlap of the two halves' history writes, F801)
               "ogw4640_v2": {5: ("libJit_level5_ogw4640_v2.so", "82e5a2080413c2b7c2a60a65a3ba3d982e9ba8eceb689963f84f7f2f51a4985b"),
                              6: ("libJit_level6_ogw4640_v2.so", "8bbe5b43795225c9d60b1ce5e0d2ad29d10b0c7211b649d775690b16d54fd1cd"),
                              8: ("libJit_level8_ogw4640_v2.so", "7c4bc1f290e98dc2fd9e8ad1eb6408aa339a0429b5e1008027a63c5f36a5d301")},
               "ogw5152_v1": {5: ("libJit_level5_ogw5152_v1.so", "d4bf87907122933816e456221ba913a401dc3d915aff3cef07291c07ef0895e3"),
                              6: ("libJit_level6_ogw5152_v1.so", "abb6acb4bc06dabe4a049b7bd762e9cd88c8e54f7627495f346d94f38562490e"),
                              8: ("libJit_level8_ogw5152_v1.so", "7fd9e863c05bd4fb836da6f41d61ef302a7e257f56cb545b49813a205f5e2b2a")},
               # 2026-11-20, build/build_fhnative.py (F900-F902): the same Lrc pictures with the firmware planner's own column geometry and the
               # stock row rule. Unlike the designs above they break none of the rules of build/lint_split_record.py (85 of 85 stock pairs).
               # ogw4640n_v1 4640x2438 (halves 2364/2332, pad 8); ogw5760n_v1 5760x2438 (2912/2912, pad 10); og57n_v1 5760x3840 (rows padded 6).
               "ogw4640n_v1": {5: ("libJit_level5_ogw4640n_v1.so", "c7837e773e57b1e1c542aa5fa84303bacc79b8df50119bfd45626ea8c746acc0"),
                               6: ("libJit_level6_ogw4640n_v1.so", "6e505668ef89649d7fa8dd8b0c56e988d0fffb355ecc96b1e450787195d11e87"),
                               8: ("libJit_level8_ogw4640n_v1.so", "471a43bbe700cca65cd51c25d0579f226466ecabf12e180fbaf3996fff2af614")},
               "ogw5760n_v1": {5: ("libJit_level5_ogw5760n_v1.so", "6d6afa9704d72834b1e6b612fe3665eef35162b07beb48d9bfca4affd7c8bb0c"),
                               6: ("libJit_level6_ogw5760n_v1.so", "ed22efb822e5355b73a80865d32a6fd181eb66cee2724648deb7a62ca0a07b33"),
                               8: ("libJit_level8_ogw5760n_v1.so", "6e9d648fefd006b00befe994efe5b9eca4960b59b9a46a93767f1396ccff00da")},
               "og57n_v1": {5: ("libJit_level5_og57n_v1.so", "2ad88f667330657007d7666a0d88c651d77a7d9f6487b39c88640e85aac1f7b4"),
                            6: ("libJit_level6_og57n_v1.so", "5245ada6ca32ff2065fbed8cc828d40c2180518e78c900dbfeaa2b971dfd51f5"),
                            8: ("libJit_level8_og57n_v1.so", "dc3194e69586be4f5ed562900048f3bcf324e5bd8783c6e4c82a62cd493ab465")},
               # 2026-11-20, the anamorphic-native 2.4:1 state (a 3:2 sensor picture through a 1.6x lens, stored with square pixels; file 6912x2880).
               # ogan7008_v1: first scaler 7008x2920, one to one across (step 4096) and 1.6 down; halves 3552/3520 x 2928; the second scaler reduces
               # 1.4% to 6912x2880. ogan6912_v1: first scaler 6912x2880 directly (halves 3488/3488 x 2888), second one to one. build_fhnative.py.
               "ogan7008_v1": {5: ("libJit_level5_ogan7008_v1.so", "1a38d659b36173dfdbc8f064de324dfde68f0b21d13bdc62919f0e023be974a8"),
                               6: ("libJit_level6_ogan7008_v1.so", "05575e1713af106652152945f7f63c3897213f2635fe8effb3aea3631ff16425"),
                               8: ("libJit_level8_ogan7008_v1.so", "c9b57b3e060fda955b442ef06bebea664889f9e6b94b185f4b44baed39e54315")},
               # 2026-11-26, Super 35 open gate at 50p / 59.94p (build/build_og_s35.py; drive mode 0x821, index 23): the sensor's window 4672x3120 from
               # row 774 in a NEW register-matrix column 18 (index 23 only; 0x8c1/0xb21/0xbc1 keep column 14), index 23's table rows and geometry
               # row, 0x821's picture records, and its stored record in an NTSC and a PAL variant (MULTI_REC header, gen_sites_multirec.py: one
               # library for both). og35sq_v1: first scaler squeezed into the stock 4336x2438 (file 3840x2560 with outsz2560_v1); og35n_v1: first
               # scaler 4672x3120 one to one (file 4672x3120 with og35cp_v1). Levels 5 and 6 only (level 8's record report reads one variant).
               # helper/emu_s35_write.py: 33 cases pass. Not run on a camera.
               "og35sq_v1": {5: ("libJit_level5_og35sq_v1.so", "d9ad9728f4b388acc53c7fb2af568a4602b90fbba68a1fc0d0dc5832f963863a"),
                             6: ("libJit_level6_og35sq_v1.so", "770c45cd398247305a13c14fe9d88c18580a60a06bc8be3bf7f74f5fc58e7824")},
               "og35n_v1": {5: ("libJit_level5_og35n_v1.so", "d79527c8f4f028cf2324414b71d9afcba1e86d77eb318c636d4e230c55172c86"),
                            6: ("libJit_level6_og35n_v1.so", "b28eb45511ce282f1d3b4500f9413f7b7bc2ef049f6f7b1ee4dd495035cce29f")},
               # og35band_v1 (test 0 of request 77; build/build_og_s35_band.py): the same sensor side, the first crop taking the stock 2628-row band
               # back out of the 3136-row frame (fhband_v1's model on the S35 pair), everything after it stock, no sampling ratio. emu_s35_write.py.
               "og35band_v1": {5: ("libJit_level5_og35band_v1.so", "55401f055f384769e1459722e147267b669a769e86eb1de490f045b8b31c363f"),
                               6: ("libJit_level6_og35band_v1.so", "d7e8f2004350393656aacaf6bb45619ed6b49ae10f858f97c37e2a63f4783a51")},
               "ogan6912_v1": {5: ("libJit_level5_ogan6912_v1.so", "3788b9dc3f69e14a376dbd1f974487ccac0c18b179e7ad91ebd6ebb01750072c"),
                               6: ("libJit_level6_ogan6912_v1.so", "ab793c3424c3eb69935d8ea7d831c9ecf59b168d073b1cade91a000ff23477e6"),
                               8: ("libJit_level8_ogan6912_v1.so", "2a96fd3342aaa67cb61b019338d43ef8c08c0b514106ee9ad0d48df0190c8937")},
               # og57full_v1: ogsq_v3 with the first-stage scaler giving 5760x3840: the real 5.7K picture (F711)
               "og57full_v1": {5: ("libJit_level5_og57full_v1.so", "6c9f1fa0df4d8d02d17783b0c12853ffd55e39c45454c6a866a312156da496ba"),
                              6: ("libJit_level6_og57full_v1.so", "da3379c74d91e66acc5a56f8e051c275a17f4503d980ebbd22401c88f213e212"),
                              8: ("libJit_level8_og57full_v1.so", "fc9ce2fb6cfa308722a53753065b5b217f6083100846f2d55d6dc84f9ae2accb")},
               "ogh2560_v1": {5: ("libJit_level5_ogh2560_v1.so", "14cf91406f68428e553ce71a627bf930248fd5b132ce9fb889dda409f95d0c8a"),
                              6: ("libJit_level6_ogh2560_v1.so", "0b50a0e9ea27bdcbb0d7cd2115bbf1c8e6bae8c5ee16092e1d3e3e6874ed489e"),
                              8: ("libJit_level8_ogh2560_v1.so", "113851cecc39807d8d8df8ff9cafea16c768883562ac86bb42295d33698eed90")},
               "ogsq_v3": {5: ("libJit_level5_ogsq_v3.so", "527c12d151824a5431dafc46693033ea53add09b96dd59e39aa975139e454446"),
                           6: ("libJit_level6_ogsq_v3.so", "4286cf74b8efab46cc42f51d5a466467d547fd94d1ee58802eacb8e3f7399457"),
                           8: ("libJit_level8_ogsq_v3.so", "f51691c100d0902f5270b76e1f2e072c91b04a602656c2d679a6c9a8ef8de794")},
               # 2026-11-21: the same designs for a camera set to PAL (build/build_pal_records.py). The 13 sites are the same; the stored record's
               # stock and new bytes are those of frame-rate family 1 (input table 0xc98d80), six of the 26 differ from the NTSC ones. The stock
               # bytes equal the record read from the camera on PAL (level 7, 2026-11-21). An NTSC library refuses on a PAL camera and the reverse.
               "ogsq_v3_pal": {5: ("libJit_level5_ogsq_v3_pal.so", "775f6cdad18ea622b1f0440b09d395292510d26791961ac16886cc821fb3c821"),
                               6: ("libJit_level6_ogsq_v3_pal.so", "67d11df3e9530d57b2e86f6adb7fd68b34713e61a611307e4ffa1a1bd837cf90"),
                               8: ("libJit_level8_ogsq_v3_pal.so", "0b0cf33ac57eefb071e8b6b9d9306f918be308f923977ccf7e73c99e42912291")},
               "og57n_v1_pal": {5: ("libJit_level5_og57n_v1_pal.so", "5d1b256ebfa9567cd2aac1ce3b3d9b23369561c4f8b14234bd8152cc50fbd04a"),
                                6: ("libJit_level6_og57n_v1_pal.so", "c266f1847161fac07ebcddb38ef7ffae91a16b77b60544c3eb6897401b28d17c"),
                                8: ("libJit_level8_og57n_v1_pal.so", "7eec2a84659946a30e6c83511273be3b5261a3a56fd32f267ae9811efaec74be")},
               # 2026-11-21: the same two designs moved to drive mode 0x880 (index 9), the mode a camera set to PAL uses for full-frame 4K 25p
               # (build/build_mode880.py; level 8 on the camera read drive mode 0x880 with the PAL state above applied). 13 sites one table row
               # before 0x8c0's, the 0x880 image records 0xbf5ec8 / 0xbf6a80, and the stored record of index 9 with the PAL family's bytes.
               "ogsq880_v1": {5: ("libJit_level5_ogsq880_v1.so", "f7db0d936713a2a41acdfc7746828ea7d0a201b32fc58a166529bbf519620636"),
                              6: ("libJit_level6_ogsq880_v1.so", "b53856345106b9fd67a2871663ce25538721139f6e034a22a6d9d07118901b8a"),
                              8: ("libJit_level8_ogsq880_v1.so", "94bb67c72d26e423170f7dbae4150c40b0538a15f85f339f2b7a04b0916e775b")},
               "og57n880_v1": {5: ("libJit_level5_og57n880_v1.so", "e2908a73cecab247d5d37be5d757beeb9a1c30fcf60f55aa0a481b93af527760"),
                               6: ("libJit_level6_og57n880_v1.so", "87f58556213a04d6bfa28865ddaa891b6b14e58e2229d46dee53009a7bcfe14e"),
                               8: ("libJit_level8_og57n880_v1.so", "78c0f1a1d1cdb16394f489fda56fb44a57e166a7bb4acf763360874b3382db6c")},
               # T3: the stock 3958-row stage and stock scaler, moved to the bottom of the full-height frame (ends on the same row as the failures)
               "fhs3958b_v1": {5: ("libJit_level5_fhs3958b_v1.so", "604ee7454e5841775853f955692a534facf8ef0bc549b4822dfd161818e7e8e8"),
                               6: ("libJit_level6_fhs3958b_v1.so", "f36006754d58a5603618bb91ef13b05be4a77512daac83564ecddeb4c76e7174"),
                               8: ("libJit_level8_fhs3958b_v1.so", "e9da317543e24b0afd5683d082aefcae80379789cc43a0a21263aa3301fc6dc2")},
               # request 19 (F666): H = fhs4080_v2 with the scaler cropped back to 3942 rows (stock vertical step); S = T3 with the scaler using 3700 rows
               "fhs4080c_v1": {5: ("libJit_level5_fhs4080c_v1.so", "580c7bea0a8437fce80d9d9896ee50ac7c4eb9d15d5380a581c5dd679c0a9275"),
                               6: ("libJit_level6_fhs4080c_v1.so", "5f59a62ebc5cae5631c925dede3955527ec4a393f53891cd2034a85258973e36"),
                               8: ("libJit_level8_fhs4080c_v1.so", "c35f725ad02e165459f572192498493fb419e253fb0a2f9e43ceaf6b2e1522f8")},
               "fhs3958s_v1": {5: ("libJit_level5_fhs3958s_v1.so", "7dcb10b52531dc72f07a000725d163b4050e257578a546d3cc2a8125e981a14e"),
                               6: ("libJit_level6_fhs3958s_v1.so", "f09176407b353854e329204853e78ed70deed7e4275ee53e95ec42d1b0f04aa6"),
                               8: ("libJit_level8_fhs3958s_v1.so", "2b84c86034c7387e2d2bdc68c8fd9ed7e506b52e326a626f275d42c3c0ed48b1")},
               # levels 13 (apply) and 14 (put back): four words of the memory manager's unit records, so that the raw write buffer (memory id 0x43e)
               # holds 4,080 or 4,688 rows (build/build_dmm_sites.py, helper/gen_expected.py --dmm; F674). They go with a level 5 design, not instead of one.
               "dmmwb4080_v1": {13: ("libJit_level13_dmmwb4080_v1.so", "f8d738d334ebd54979fa37d347babdf29a683251c5afb7b3ec929f4eda5b5f23"),
                                14: ("libJit_level14_dmmwb4080_v1.so", "cac7b3c326093aea39888bab62561aa7a4a446120cbea169e51f922d1f555ffe")},
               "dmmwb4688_v1": {13: ("libJit_level13_dmmwb4688_v1.so", "938f9baf7d9d77a4163cc3568341614e1023dea1a4c4210bc85975ae437a6009"),
                                14: ("libJit_level14_dmmwb4688_v1.so", "ae578b454c255bfb3219824f2a1d87c3083f52310846eec9d2fb1de71ea65147")},
               # levels 16 (apply) and 17 (put back): words of a RAM table (build/build_ram_words.py, helper/gen_expected.py --words). outsz2560_v1 is the
               # output size of the stock 4K size class in the movie size table, 3840x2160 to 3840x2560 (F684, F687). It goes on top of the baseline.
               "outsz2560_v1": {16: ("libJit_level16_outsz2560_v1.so", "af755e0b5dc17586565947f49cc4be839d1cdef6dfd2db739b9123db53ab59d7"),
                                17: ("libJit_level17_outsz2560_v1.so", "7e57634d7198a724495768561348f89f04b062bbccfe11a6db9fc52453e92fea")},
               # og2560e4_v1: outsz2560_v1 and the unit-count setting 0x143c9b8 = 3, four scaler units (a test of the four-unit division at the size that
               # records). og57cp_v1: the coprocessor words of a 5760x3840 output: four scaler units, memory id 0x43f made from the row of an id that
               # cannot be opened, with the key list of id 0x608 (units of 27,864,320 bytes), and the output size (F701, request 30).
               "og2560e4_v1": {16: ("libJit_level16_og2560e4_v1.so", "919a5e8f68f8e15a41ed885db774ff5df00b9ba66dd4499c072940e44735c1a4"),
                               17: ("libJit_level17_og2560e4_v1.so", "7ccbbe31f3ae39f8952cfe160f725c47a434fa89ae0ab97a9c765b9cf105e74c")},
               "og57cp_v1": {16: ("libJit_level16_og57cp_v1.so", "d33f392b96630640106871cf2b77eead151fd75b63c58ea5a13acab3ea1b33c7"),
                             17: ("libJit_level17_og57cp_v1.so", "3cfe8b8f0319516496c8e3ca4f8d9ca06a5fa4ff652cffb5f369cf5606706978")},
               # og57cp_v2 = v1 plus the size table's own memory id for the output, 0x143c7c0, 0x2d9 to 0x43f. With v1 on the camera the 27.6 MB
               # planes went into units of 13,271,040 bytes: the sequence takes its output buffer id from the table, not from the size (F704).
               # og57cp_v3 = v2 with id 0x43f on key 0x5f2 (30.8 MB, three to a 0x39 block) instead of 0x6a3, whose units take a 0x2f block that the
               # recording needs for id 0x60c (F707, F708; the firmware's allocator: evidence/hardware/dmm_server_id_0x43f_keys_compared.json).
               "og57cp_v3": {16: ("libJit_level16_og57cp_v3.so", "eb14cbfff320dd8b23e5fd70326a115fc23350029e7dbe187b9979301dd6d599"),
                             17: ("libJit_level17_og57cp_v3.so", "5cf92e5debd2400bc9440e5859436394f8fccbc90c290a1a8e9f75a407fe8a32")},
               # 2026-12-01 (session BEYOND; build/build_og_beyond57k.py, modding/OGBEYOND57K_PORT.md): open gate beyond 5.7K on a camera set to PAL, the five sizes of
               # the FX2's pull request 18 (5760x4224, 6144x3968, 6144x4096, 6528x4224, 6528x4288). Each size = sensor step (levels 5/6/8: og57n880_v1's cells and
               # stored record with the size's two first-stage records, drive mode 0x880), output step (levels 16/17: og57cp_v3 with the size and, from 6144x4096
               # up, the three key-0x5f2 output units enlarged) and encoder step (levels 18/19/20: ogfile57r300m1_v4 at the size). Not run on an A7 IV.
               "og5760x4224n880_v1": {5: ("libJit_level5_og5760x4224n880_v1.so", "e4d933fea900e7f0e606eb2dddee1dbdbe13d90e0457cf12f84011553a00e51f"),
                                      6: ("libJit_level6_og5760x4224n880_v1.so", "9747807088ad476a276d46759753c0a8bec6a04823422642d81b68fda022f26f"),
                                      8: ("libJit_level8_og5760x4224n880_v1.so", "297151d47af797130e5e1215b7988aa1ebbb562da7738ebbed5679c53e174a6f")},
               "og5760x4224cp_v1": {16: ("libJit_level16_og5760x4224cp_v1.so", "07da30c4a51a574890e1dd337df90466a6d5d7e1bcc8401a5cca723796171b26"),
                                    17: ("libJit_level17_og5760x4224cp_v1.so", "9f49bd6b8c509d7d395ca223ab445504fdff711f156a2a9566406ca3ce2e7271")},
               "ogfile5760x4224_v1": {18: ("libJit_level18_ogfile5760x4224_v1.so", "4b9f1418bf0a564c6cd2931b2ca587ce9d843ce6d103f8dc508356efa3b6a7b8"),
                                      19: ("libJit_level19_ogfile5760x4224_v1.so", "6792f9588e57d5caf769a619402c6849d6d5ce96a60b77094895bc86da690c4b"),
                                      20: ("libJit_level20_ogfile5760x4224_v1.so", "7f2ec5bd4ba29232153a09c2ea1a8b976bd8b7e0bee64f34b584118b91ef5d7b")},
               "og6144x3968n880_v1": {5: ("libJit_level5_og6144x3968n880_v1.so", "1d05e419e9925f5599ab573af45504240025ddd38d8b05c22fb2607d155a2aae"),
                                      6: ("libJit_level6_og6144x3968n880_v1.so", "1efcf14bc8331e8205cd8a26b41a3132d23e64d084a80931473070674dd0b718"),
                                      8: ("libJit_level8_og6144x3968n880_v1.so", "42bd90b9962a8a2218773b72da0246d3a724544ef93dc82655b9ee5ed769d415")},
               "og6144x3968cp_v1": {16: ("libJit_level16_og6144x3968cp_v1.so", "09d6f463f768978bb22bec855aedc4ea6b3114e35c24af8a04f894a2643fa282"),
                                    17: ("libJit_level17_og6144x3968cp_v1.so", "26f04fac17918ebf6b3948d9160a07f3fa64b4372050fd2415aef1b06b2a6b44")},
               "ogfile6144x3968_v1": {18: ("libJit_level18_ogfile6144x3968_v1.so", "7f336584d4304b775af340f0b7811bc1a76b1dd6c9ad4c27bffac6971b356a43"),
                                      19: ("libJit_level19_ogfile6144x3968_v1.so", "8a960593f90982c91d84111788d9ecc840c45310915a47b5773bb20bbd7c973d"),
                                      20: ("libJit_level20_ogfile6144x3968_v1.so", "ed5da8a370ca93599b4966abd6df0b7f1b695064778cd813fc31f33c75cc0cda")},
               "og6144x4096n880_v1": {5: ("libJit_level5_og6144x4096n880_v1.so", "582f4d37a70917f3923d844a3020d59b3970e106ee1856bbf3aceb41a5888611"),
                                      6: ("libJit_level6_og6144x4096n880_v1.so", "854d7c906decbec2b95a406086f001173537d442eee2aa59ae10c8cd73e6b481"),
                                      8: ("libJit_level8_og6144x4096n880_v1.so", "8d12d0f5497496b06f92db32551ca7f839577f1532f8e8967c1da1157625b5e6")},
               "og6144x4096cp_v1": {16: ("libJit_level16_og6144x4096cp_v1.so", "7bc0e6cccee89e4e655b598d5c5285dd02f6d76b89cf6ebfb506d23d0b3d4318"),
                                    17: ("libJit_level17_og6144x4096cp_v1.so", "00724184e2f073cdaf602c8d3ebf1751396eb6d51175d24c6a483301f78a1aee")},
               "ogfile6144x4096_v1": {18: ("libJit_level18_ogfile6144x4096_v1.so", "b7a6b1a056a3a4d40396099ca9672ba7112a488a37f8fbc993f858a32701b27f"),
                                      19: ("libJit_level19_ogfile6144x4096_v1.so", "1825d687bbd65f7d1944acbe3447d941a0e1574009798e8f2aa090a2923ddb4b"),
                                      20: ("libJit_level20_ogfile6144x4096_v1.so", "63f09facd1f3ea41ada252566f5d988ce25f71dc714b4599e145d56281317453")},
               "og6528x4224n880_v1": {5: ("libJit_level5_og6528x4224n880_v1.so", "42334812835351d2a5f55fbe87b8f8468dd32e14a90006a13d9b82abeae0117d"),
                                      6: ("libJit_level6_og6528x4224n880_v1.so", "dd1fa1bbc8f681e4a55460ca4d56b57137032f8772895ef54edb5d20cd8cf021"),
                                      8: ("libJit_level8_og6528x4224n880_v1.so", "3333e4557871d2c2b243333199469a185ba0ccb37d785ff87f20f4c57f8195af")},
               "og6528x4224cp_v1": {16: ("libJit_level16_og6528x4224cp_v1.so", "f3dd35c99fad8bce41af82ee5870e55912479b6224f9c0a259e51a45df04cbdb"),
                                    17: ("libJit_level17_og6528x4224cp_v1.so", "927625852de94a122b75754dbad598b5ae60ff8420d4ba94fedfef247d464abe")},
               "ogfile6528x4224_v1": {18: ("libJit_level18_ogfile6528x4224_v1.so", "e25a46a10e94fd009a6b39648b097fbc4b9918deb8f94874657106584c18ee68"),
                                      19: ("libJit_level19_ogfile6528x4224_v1.so", "8e0078b7ccb8e5543783bdf1a1fb78c7ece1b6dc85162c4f19fd7109dfcf7af1"),
                                      20: ("libJit_level20_ogfile6528x4224_v1.so", "1651afa59bbdb9380a319e2297fbb080677b58dffbdba19737c811a79de0c0c8")},
               "og6528x4288n880_v1": {5: ("libJit_level5_og6528x4288n880_v1.so", "515768c2f58bd26ad1cf442484b2d5aea5273d7f460620ba82a3e683a7f2664c"),
                                      6: ("libJit_level6_og6528x4288n880_v1.so", "d3b6f41a4c2a3ba3384e4f1ffdcda8a443b5930a8078265cf6bc47610bbf4f18"),
                                      8: ("libJit_level8_og6528x4288n880_v1.so", "59e040cceeb1dd453d380892ee1690a7422ed0851fc013940fa497cb3fead60d")},
               "og6528x4288cp_v1": {16: ("libJit_level16_og6528x4288cp_v1.so", "7a98a8c4ab2d62d1417bb3a8bff55ff10e8c723e17492198d6aacdcb552c3c24"),
                                    17: ("libJit_level17_og6528x4288cp_v1.so", "6710b2d264d016ebf408403dbabd4e7ddaae24373be751a7579bc3b3118d0e7a")},
               "ogfile6528x4288_v1": {18: ("libJit_level18_ogfile6528x4288_v1.so", "f8bc989dcea5d14a82272ec75681d67d60442974fc7308e92f2b208c10dbf2d4"),
                                      19: ("libJit_level19_ogfile6528x4288_v1.so", "b782c7ac913fb99ddbe1776cba202b54d42c9ab3a8e25a5df8225382b5863dcb"),
                                      20: ("libJit_level20_ogfile6528x4288_v1.so", "e461e1de95d9c97f558285626b5711dbc71b13f8d22b945eebbe77e08932773a")},
               # dmmslot8_v1 (2026-11-24; build/build_dmm_slot8.py): trial 3 of the 5.7K cadence trials in RAM after start-up: layout 0x8b's two units on
               # key 0x5f2, layout 0x49's scene-0 limit 3 -> 2, and the start-up's key-to-layout lookup of keys 0x5f2 and 0x6a3 (0x94 first). Room for
               # eight 30.8 MB output planes (four pictures) instead of six. Goes after og57cp_v3. 10 words, 20 guards. Not run on a camera.
               "dmmslot8_v1": {16: ("libJit_level16_dmmslot8_v1.so", "40d8e5067d749ef9e73ac8a671b2b5c866415056f4ebb71227d7e72c46dfdfee"),
                               17: ("libJit_level17_dmmslot8_v1.so", "c3269a02d8b37f35e0a8f837e830c339d0c93e12fa6e7647cf6d0f53bb6bef43")},
               # dmmslot8_v2 (2026-11-24): v1 was refused on the camera before any write (request 57): it guarded lookup entries past a count, which
               # start-up never writes (the camera held other bytes at 0x1ed8a64) and the memory manager never reads. v2 writes and guards only the
               # entries below the counts: 7 words, 12 guards; the same as the trial's file in all 63 cases with those bytes random. Not run.
               "dmmslot8_v2": {16: ("libJit_level16_dmmslot8_v2.so", "92a5607039bd5daf108e1222249f09601f7a6f09445fb3570eb6b412eb890014"),
                               17: ("libJit_level17_dmmslot8_v2.so", "c4cff4092df28fafd93e0f28cc70012ebe1c0029e6e71d8bf733578ead56e313")},
               # ogan69cp_v1 (2026-11-20) = og57cp_v3 with the output size 6912x2880 (2.4:1) instead of 5760x3840: the same four units, id 0x43f and
               # 30.8 MB units (the plane is smaller: 24.9 MB). 7008 wide is refused by the four-unit division (multiples of 128 only).
               "ogan69cp_v1": {16: ("libJit_level16_ogan69cp_v1.so", "54f3225321135c6553fa273929502673237357fea9bf4c2c6c52103c61739eb8"),
                               17: ("libJit_level17_ogan69cp_v1.so", "e22bac5119a433b6af51b33003966e405d4d4b13f805f8daf7b4dc63e7bb56a9")},
               # og35cp_v1 (2026-11-26, Super 35 native 4672x3120): og57cp_v3's output buffer (id 0x43f on 30.8 MB units) and its id in the size
               # table, the output size 4672x3120, and the stock TWO scaler units (the division job takes 4672 one to one with two, not four).
               "og35cp_v1": {16: ("libJit_level16_og35cp_v1.so", "5b8566744421162420d1ade541d7dbe1204b7701dbf94d1374026c1bc9ba1dfe"),
                             17: ("libJit_level17_og35cp_v1.so", "75d34d996626c0dbf2482a9824c214250b1d755ae102b5eb2da191e18386ce02")},
               # og35cp_v2 (2026-11-26): v1 was refused on the camera before any write (it guarded the unit-count setting 0x143c9b8 as 0; the owner's
               # camera holds 3 after every cold boot since 2026-11-19, F800). v2 writes it 3 -> 0 (two units: four refuse 4672 one to one).
               # units2_v1: that one word alone, a diagnostic step for the S35 3840x2560 and band tests (--two-units).
               "og35cp_v2": {16: ("libJit_level16_og35cp_v2.so", "532a7bbc13e7e53c80879ac6ecb78f51e8932657f66174c15550dbe76107c7e5"),
                             17: ("libJit_level17_og35cp_v2.so", "f636eebfdeee65863945f7e1de46df18d783d4c54b419f9a855f909524e99b55")},
               "units2_v1": {16: ("libJit_level16_units2_v1.so", "8b773f08b551f8b8d95422a524ecf11802d614ab2ae771618bfe68100b87e152"),
                             17: ("libJit_level17_units2_v1.so", "534abf799dca661ccb2d7d7c7d22fb836debc955de93b0c603fb563cd658279b")},
               "og57cp_v2": {16: ("libJit_level16_og57cp_v2.so", "276666af4d51f5bc9591106908f747bfa3d384021ba59c9aaa52511847c0af7f"),
                             17: ("libJit_level17_og57cp_v2.so", "328670b4352a08f7eec7828297b6afeb3307a354a9b2844ecfb4150d9b21fd95")},
               # lcdfill_v1: the rear screen at 3:2 in movie mode. One word of VDF's fit-mode table in the loaded image (0x1e4bcc, 16:9 picture on the
               # 3:2 panel: 3 letterbox to 0 fill), so the squeezed live view of ogsq_v3 is stretched x32/27 over the whole panel (modding/LCD32_V1.md).
               # lcdratio21_v1 / lcdratio24_v1: on top of lcdfill_v1, letterbox again with VDF's ratio constants (FUN_001e4da0 0x1e4dc4, 0x1e4dc8) set
               # to 1/2 or 5/12: the rear screen shows the squeezed live view at 2:1 or 2.4:1 (1.33x / 1.6x anamorphic preview). Level 17 = back to 3:2.
               "lcdratio21_v1": {16: ("libJit_level16_lcdratio21_v1.so", "c20d022f30f8426049bc5855c2db37a341f26a1ee3548f5b186844b938684299"),
                                 17: ("libJit_level17_lcdratio21_v1.so", "975b425f8f3299123c7bc1de1c8737bef59443e401d27150c491efe1a046ff99")},
               "lcdratio24_v1": {16: ("libJit_level16_lcdratio24_v1.so", "a916fed727a658cddd0ff1759c773a711b12437b1f37885e611502c7a2a0afc0"),
                                 17: ("libJit_level17_lcdratio24_v1.so", "982c4e4a12d72c77ecfe0f72645f5ce0b357aa09c404979ce342871a34fb31ba")},
               # lcdfill_v2 (F966): lcdfill_v1 plus the frame widgets' expected rectangle for a 16:9 picture on the rear panel (three table entries,
               # 0xd7b5a0, 0xd7b618, 0xd7b690: the stock letterbox to the whole panel), so that the focus frames are drawn on the filled screen.
               "lcdfill_v2": {16: ("libJit_level16_lcdfill_v2.so", "1393e38434ac21b2f1050cde5534fb06feed459bd9c837e0d5d69a0a0bd2f22c"),
                              17: ("libJit_level17_lcdfill_v2.so", "468a2a922726da4bd870f4e5a5ba6e5022ef36fc833234f64d3eac124f2dda9f")},
               "lcdfill_v1": {16: ("libJit_level16_lcdfill_v1.so", "1141376a1dd43614a6b9950fd89b7449d292adceaecc254a4561a1f18c4cb57d"),
                              17: ("libJit_level17_lcdfill_v1.so", "1d9d823c49d4dc3c481a98e3ee9fadaeaf3b64dab42df56507326451a4db854c")},
               # level 18 (read-only, main processor only): what the sites of an encoder-side design hold now, in the kernel's copy of av-cam.bin and in
               # libmpr.so in the camera's own process (build/build_ogfile.py, helper/gen_expected.py --mp; F690). It writes nothing but its result file.
               # levels 19 (apply) and 20 (put back) WRITE MAIN-PROCESSOR MEMORY: the sites level 18 reads, av-cam.bin's through a read-write mapping of
               # /dev/mem (no O_SYNC) checked against the kernel's own view, libmpr.so's through /proc/self/mem. Built for the HS design only, whose
               # sites were read on the camera and found stock (request 27, F692).
               "ogfile2560_hs_v1": {18: ("libJit_level18_ogfile2560_hs_v1.so", "87e93b8e7878d100753a7273fbc29e3d2551075f352b74e9368b6c21cac4650d"),
                                    19: ("libJit_level19_ogfile2560_hs_v1.so", "e86a60c88fb3d9317fb3a805823263ebaa2f09105af3f3d8dde4f7b6a9b7f19c"),
                                    20: ("libJit_level20_ogfile2560_hs_v1.so", "f2d96549bf3a6b357b8a413414957116f2b57fb1390497bb2d9bb863fd1ee7f4")},
               "ogfile2560_s_v1": {18: ("libJit_level18_ogfile2560_s_v1.so", "a5feb779e732722bead9115f0be0318cdd2b16de98ff0654fe533a2f2fbe9d60")},
               # the union of the two designs: XAVC HS 4K and XAVC S 4K both at 3840x2560 (build/build_ogfile.py; F699). Level 18 reads its 105 sites,
               # level 19 applies them, level 20 puts the stock bytes back. The HS half is the one that recorded on the camera (F698).
               # lcdcycle_v1 (F850): the C3 'Not set' key steps the rear-screen preview 3:2 -> 2:1 -> 2.4:1 in movie mode. CODE in appFw.so: a cave at
               # 0x50bba60 and two hooked instructions (0x1f06594, 0x35c02fc), written cave first, put back hooks first (MP_LM_ORDERED). Not run.
               # lcdcycle_v2 (F852): v1 with a trigger that emits an event ('Switch Aspect Marker' / 'Exp. Effect Select' / 'Wireless Test Flash',
               # taken over in movie mode only and turned into the ignored 'Not set' event). v1's 'Not set' trigger emits nothing (request 39).
               # lcdcycle_v3: v2 plus the trigger 'Grid Line Type' (EVENT_FUNC_GRID_LINE_TYPE_ON 0x216003e); the A7 IV's movie C3 list offers none of v2's.
               # lcdcycle_v4: the raw C3 key press (EVENT_INPUT_KEY_TACT_CUSTOM3_ON 0x2150006) in movie mode is the trigger, whatever C3 is assigned
               # to; v3's function-event trigger never reaches process_input_event (the classifier makes it later).
               # lcdcycle_v5 (F857): v4's raw-C3 trigger; each press writes the VDF fit word and letterbox constants (3:2 / 2:1 / 2.4:1, F856) into the
               # coprocessor from appFw through libsencore (dlsym), then requests a fresh automatic layout. One hook, no hook 2.
               # lcdcycle_v6 (F966): v5 plus the frame widgets' rectangle, written per preview mode, so the focus frames are drawn in 3:2, 2:1 and 2.4:1.
               "lcdcycle_v6": {18: ("libJit_level18_lcdcycle_v6.so", "05948cf1d879d264bf05edb1a626496683fb8d74b2778de293d8ba4019194da0"),
                               19: ("libJit_level19_lcdcycle_v6.so", "64a67f1f7d541e9946e1084a382884d11b11f17031cc29a746e18e0d1b58fe10"),
                               20: ("libJit_level20_lcdcycle_v6.so", "1fbc9c43ce4e8a053e01f4900bb04bf3c4aea62543ff34d5e63ebea2301fc7ee")},
               # lcdcycle_v7 (2026-11-24, build_lcdcycle_v7.py): v6 with a fourth state 2.25:1 (1.5x; letterbox 4/9, frames (0, 80, 640, 320)) between
               # 2:1 and 2.4:1; the De-Squeeze Display variable 0x28facdc is no longer written. Same cave and hook as v6: level 20 of one before level 19
               # of the other, or a cold boot.
               "lcdcycle_v7": {18: ("libJit_level18_lcdcycle_v7.so", "f3d361a68deb092e00bf60ed6f9ceb3e3419b85a6859ff565d9a36a7b901fff9"),
                               19: ("libJit_level19_lcdcycle_v7.so", "306b255606bd39454785e40e9244ab004db6646d362f524eb6c45008fbe748ae"),
                               20: ("libJit_level20_lcdcycle_v7.so", "873d09d93f9ceba9ac0ee6edc646b4ecaef08265128d4d82f1d2b2c104d55381")},
               # dsqmenu_v1 (2026-11-26, build_dsqmenu.py, F1040, F1041, modding/DSQMENU_V1.md, request 75): Sony's hidden De-Squeeze Display menu item made
               # visible for the A7 IV: four flag halfwords, DATA only, three in appFw.so's first segment (option rows) and one in its data segment (the
               # leaf; the MP_LD table, addressed at the load base + virtual address after its mapping and file offset are checked). Not run on a camera.
               "dsqmenu_v1": {18: ("libJit_level18_dsqmenu_v1.so", "a94d564011c41ba80a8da575b204e82f6f9921cb7af5fe01eb88a19287e0ea60"),
                              19: ("libJit_level19_dsqmenu_v1.so", "0086c0ec3654d10550b50508c1b533dd5b13d243f57bfa62def349949f374f07"),
                              20: ("libJit_level20_dsqmenu_v1.so", "b9a028e3a8e727001678fac53437fa8dc41b11c09e96fffbf98b251282e5e9f7")},
               "lcdcycle_v5": {18:("libJit_level18_lcdcycle_v5.so", "3ad5810ffeb6fa954dc5517b9f54802e8029d68f92ef048862c528dc1fb546f4"),
                               19: ("libJit_level19_lcdcycle_v5.so", "590a450de873e70bce6b5a7414183aa46892e71e2afa5ac6b54055380c5d728c"),
                               20: ("libJit_level20_lcdcycle_v5.so", "70e66d2757378d7e2391fcf512f68525a667bcb728c19feebe54afcb267843ec")},
               "lcdcycle_v4": {18: ("libJit_level18_lcdcycle_v4.so", "43105d821d730a784704cf2addbc5e4b076deb15be529787d5cbb64b65ab73f6"),
                               19: ("libJit_level19_lcdcycle_v4.so", "3e392ba3bb161a175212ab5d8db38e3ee0ca30410754f4cc83795afcb78e7478"),
                               20: ("libJit_level20_lcdcycle_v4.so", "bde1ab93de7e2e6523e82f581ea8b546eb16153c326efda00a90bee981bf1e4b")},
               "lcdcycle_v3": {18: ("libJit_level18_lcdcycle_v3.so", "e3eeeaf0d732b793c28c3cb6f5bcf178762b54e5a2eade72042a05edeec00051"),
                               19: ("libJit_level19_lcdcycle_v3.so", "7db8fdaa2f2f3d021d1f8131345a4df14ea929e67659aac1072047c889aadb9a"),
                               20: ("libJit_level20_lcdcycle_v3.so", "40ea3dacba761ef1e6e7696caab89d2ba3bdabd151194879d356c93d721d23e1")},
               "lcdcycle_v2": {18: ("libJit_level18_lcdcycle_v2.so", "a8a6f247bfc5b0fabbf728c7ca8768071a73f75d64fc836e2f2ca41bca3c8a42"),
                               19: ("libJit_level19_lcdcycle_v2.so", "8d082304486b2d55f53e203eb82b82fc9017b9616dc986dcf39371f881055960"),
                               20: ("libJit_level20_lcdcycle_v2.so", "aa03ba24fb1d4f990e782750895fbafa8353f69941f4087082c9c16c6a7c989c")},
               "lcdcycle_v1": {18: ("libJit_level18_lcdcycle_v1.so", "bb003153cb872f29cfb8b011b03da826e7cfc98af11f478bbcfd3ba781f78603"),
                               19: ("libJit_level19_lcdcycle_v1.so", "3664cde6e0a1c419539fa92de977a52cb9d94b3a2af079fef63819e10de3b4a6"),
                               20: ("libJit_level20_lcdcycle_v1.so", "15ec5f0af45259add7a2f87f06a7b76dcd611dcace4516537c6281d2ae913bc4")},
               "ogfile2560_hs_s_v1": {18: ("libJit_level18_ogfile2560_hs_s_v1.so", "b322a716e7ef15267f5ac66e8fae89d29b8869041399baedb97ecd6ae2d00980"),
                                      19: ("libJit_level19_ogfile2560_hs_s_v1.so", "7a354f584b36bc38309f8257cd04784c6d245d3de2ae8e4a96a7b3ca0a21a7a2"),
                                      20: ("libJit_level20_ogfile2560_hs_s_v1.so", "674e5529c3d3e7dfd75be1e395c863637b77182a31e1177da673c98fd43c4c18")},
               # ogfile2560_hs_s_v2 (2026-11-24; build_ogfile.py --meta): v1 plus the MP4 header heights (libmpr.so 0x222b90, 0x222bdc -> 2560;
               # build/mp4_meta_sites.py, build/emu_mp4_meta.py): tkhd, stsd and Sony's PROF say 3840x2560. Sony's XML unchanged. Not run.
               "ogfile2560_hs_s_v2": {18: ("libJit_level18_ogfile2560_hs_s_v2.so", "031615c3df4420b3a5652c4f3f8c11ef07cc2fd32234e71431a5843cc551d008"),
                                      19: ("libJit_level19_ogfile2560_hs_s_v2.so", "cbd83147596c92ba5c5f715fc336d09839576a94673af2644b4021fa2f60964d"),
                                      20: ("libJit_level20_ogfile2560_hs_s_v2.so", "644b6c4830f46e8a7440705e665cde942d3f785a0d3186f8d7c8f568d3868ee9")},
               # the encoder side of a 5760x3840 file on XAVC HS 4K and XAVC S 4K (build/build_og57.py; F701): both encoder cores, the 4K memory blocks
               # in an order that holds the picture, 29 descriptors and their profiles. 209 sites. Not run on a camera.
               "ogfile57_v1": {18: ("libJit_level18_ogfile57_v1.so", "00b099ed7a787e3a9402b5dd7cfe1c1d81531863ed0c81651f9d38a6b47ca5d3"),
                               19: ("libJit_level19_ogfile57_v1.so", "aa1f318fafe1a71a5286b076c2f4fc274f68f196aeaf9bf8518b4841dd2c5f8a"),
                               20: ("libJit_level20_ogfile57_v1.so", "7f739de98479d67e907286fb771bd048173e22c1896a16947df695fd38899e4c")},
               # ogfile57r300_v1 (2026-11-21; build/build_og57.py --rate300; a test the owner asked for): ogfile57_v1, and in the 11 profiles at 97
               # million or more (the 100M record settings) the three rate fields get the figures of Sony's own dormant 5760x3240 profiles
               # (300, 340, 340 million) and the level byte Level 6.1. 242 sites. Not run on a camera.
               "ogfile57r300_v1": {18: ("libJit_level18_ogfile57r300_v1.so", "7ea1b14d914074136b687bb871e662eb1c4855b9af2d954fa132f6281f6e6613"),
                                   19: ("libJit_level19_ogfile57r300_v1.so", "56f4af121f1b944fb50e94924035af3212b4e041ee3393e39d20d90a08693c75"),
                                   20: ("libJit_level20_ogfile57r300_v1.so", "1a093b909f326695aad2e220df185ddc6815401386c91f00f82fd3c079b8f0c0")},
               # ogfile57r300m1_v1 (2026-11-24; build/build_og57.py --rate300 --m1; a test the owner asked for, trial 2 of the 5.7K cadence trials):
               # ogfile57r300_v1 plus two bytes for XAVC HS 4K 23.98p 100M 4:2:2 10-bit: descriptor 406 PredMode and profile 101702 MParam 3 -> 1
               # (I and P pictures only, no picture reordering). 244 sites. Not run on a camera.
               "ogfile57r300m1_v1": {18: ("libJit_level18_ogfile57r300m1_v1.so", "f44d2da857892406d97a15fa5180a502be2f2244bcf7f22a888c37d6571146ed"),
                                     19: ("libJit_level19_ogfile57r300m1_v1.so", "ee265074c8f7936df865236ca2a292fe1b57abc255cc5cd19873246ed65775dd"),
                                     20: ("libJit_level20_ogfile57r300m1_v1.so", "e3f35fed13db8a803d446d2a108b0ee82743c179478a588a95061ba9434741b1")},
               # ogfile57r300m1_v2 (2026-11-24; build/build_og57.py --rate300 --m1all; after F981): ogfile57r300_v1 with M = 1 in all 29 descriptors
               # (XAVC HS 4K and XAVC S 4K, every record setting, 23.98p and 25p) and one libmpr.so instruction, 0x118004 csinc -> mov w0,#0: the
               # video edit list starts at 0 instead of one frame. 301 sites (one code site, guarded by the instructions around it). Not run.
               "ogfile57r300m1_v2": {18: ("libJit_level18_ogfile57r300m1_v2.so", "cd856bddf903c8c47d0c2bb30bcdbf6c64e7873aa1d33f48461d461e275762cb"),
                                     19: ("libJit_level19_ogfile57r300m1_v2.so", "cd07c6c69be4a20633b4ef14e389d903bf27290da427afb5b843ef1ee161784f"),
                                     20: ("libJit_level20_ogfile57r300m1_v2.so", "e96ab402bd848b3b80c2f5cd2d9e1db763f13a816a5eded8017943a241c840dc")},
               # ogfile57r300m1_v3 (2026-11-24; build_og57.py --rate300 --m1all; after F986): v2's av-cam sites, and the libmpr.so code site moved
               # to where a normal recording sets the edit list's start: 0x11f4e0 in 0x11f030, HEVC branch only (csel -> mov w0,#0). AVC keeps its
               # one frame (its constant one-frame composition offset needs it). v2's 0x118004 changed nothing on the camera. Not run.
               "ogfile57r300m1_v3": {18: ("libJit_level18_ogfile57r300m1_v3.so", "88398f48a526003e7c49bbae938543e32fc68a5c983b73c71e3b17616cf31c35"),
                                     19: ("libJit_level19_ogfile57r300m1_v3.so", "65e77094e90af45556ed9ae3c743b538f716ffc325a7b2629b41bdc5f606b36c"),
                                     20: ("libJit_level20_ogfile57r300m1_v3.so", "abd3b88ce65a80322f8b064873dbe8b6c105e374d5de88afdc82a7f8bdfc518e")},
               # ogfile57r300m1_v4 (2026-11-24; build_og57.py --rate300 --m1all --meta): v3 plus the MP4 header size 5760x3840 (libmpr.so: the
               # four size immediates of 0x222b18, the 7680 compares of 0x2240cc / 0x225d30 -> 5760, the three width reads of 0x2256fc -> 3840;
               # build/emu_mp4_meta.py). tkhd, stsd and Sony's PROF say 5760x3840. Sony's XML unchanged. Not run.
               "ogfile57r300m1_v4": {18: ("libJit_level18_ogfile57r300m1_v4.so", "7624199d22ae13ddb0525597aca82adf6810d7af6b58eeff47e1fbfe9b7a6ad7"),
                                     19: ("libJit_level19_ogfile57r300m1_v4.so", "cbd9c4e942676ca29f62acd966ba73750919d416c0641dbe7447c471480296ad"),
                                     20: ("libJit_level20_ogfile57r300m1_v4.so", "45bbfb719cd7e3b1d97be0a9c2d137c0b65721b86725e83f6a8498eb0669a038")},
               # XAVC S-I 4K in the open-gate states (2026-11-25; build/build_ogfile_si.py; the owner asked for a test script that applies the same open
               # gate to XAVC S-I 4K). One more level 19 step after the state's step 4; data only, no site shared with it (build/emu_ogfilesi_on_state.py).
               # ogfilesi2560_v1: libmpr comb row 9 height -> 2560; the four reachable S-I 4K 23.98p/25p descriptors (#113, #114, #116, #117) and
               # their profiles (+0x06, +0x38, rows for the first core 1072 -> 1280). 17 sites. Not run on a camera.
               "ogfilesi2560_v1": {18: ("libJit_level18_ogfilesi2560_v1.so", "df97e797b2406138ed091ebaa6077894d11179b82b2a46c657fec926445f8c5f"),
                                   19: ("libJit_level19_ogfilesi2560_v1.so", "d8bba034c1ecb5e476f839ee0fe362423eefadbf032d4e82187553d11fa6fe49"),
                                   20: ("libJit_level20_ogfilesi2560_v1.so", "951e40d8a4f176dc430960b7ed71e2008e2cf7b7b3b296e3eb7cb5c762def247")},
               # ogfilesi57_v1: comb row 9 -> 5760x3840; the same four descriptors' raster; their profiles' rasters, +0x4c 8640, rows for the first
               # core 1920, Level 6. 25 sites. Not run on a camera.
               "ogfilesi57_v1": {18: ("libJit_level18_ogfilesi57_v1.so", "9fc7153d68f4631edb1c03256c2b13cc6553d9beff0718fdf92b50f97480be07"),
                                 19: ("libJit_level19_ogfilesi57_v1.so", "62fa8f86f367255dde5f9924b15b7204dc30233072538d7a43673e047e04b5d9"),
                                 20: ("libJit_level20_ogfilesi57_v1.so", "d8dd845b2854c5d9b64d0e8371861bb2cdd27a962c52724f6f0a5aa84560f54c")},
               # The HEVC variants of the 5.7K S-I step (2026-11-25; build/build_ogfile_sih.py; the owner: "make it use HEVC in S-I mode (so I
               # frames only)"), INSTEAD of ogfilesi57_v1 after ogfile57r300m1_v4 (each refuses while another is applied). libmpr: comb row 9 codec
               # AVC -> HEVC + 5760x3840 and its MP4 track-config case -> row 7's (hvc1); av-cam: S-I descriptors #113/#114/#116/#117 -> HEVC
               # two-core landing channels, keys -> Sony's dormant 5760x3240 HEVC 4:2:2 profiles 101000/100901, rewritten as intra profiles.
               # ogfilesih57_v1: PredMode 0, M 0, N 1, 10,080,256 bits a picture, rate fields 0 (32 sites). ogfilesih57p1_v1 (fallback): PredMode 1,
               # M 1, N 1, Sony's 300 Mbps figures (28 sites). Not run on a camera.
               "ogfilesih57_v1": {18: ("libJit_level18_ogfilesih57_v1.so", "3bcfced0b6fdd2632c0ce24dab31a6855d82e27e946873367a0ae1fac8546bd3"),
                                  19: ("libJit_level19_ogfilesih57_v1.so", "d7427d2c895a52fa2b16e7d48aecb8fa3f0de67b192f8274e0b175a11387be98"),
                                  20: ("libJit_level20_ogfilesih57_v1.so", "3c2b5477c10e418c8522589d970a371ffe429d2180ca42678c1fe69b2ac5a421")},
               "ogfilesih57p1_v1": {18: ("libJit_level18_ogfilesih57p1_v1.so", "e668242b03afbcf73941fec1d4ec44645c83ac382cef898fb7486c6a5a0368ca"),
                                    19: ("libJit_level19_ogfilesih57p1_v1.so", "0c605aea3853809c23c0c8da53756d4c31711b77262d96db376a210392f6d095"),
                                    20: ("libJit_level20_ogfilesih57p1_v1.so", "899a56332e02ac201f127ba4c15e5540ef05f206258d9ae74e618c0c6c3e06e5")},
               # After F1017 (p1 records, but its long-GOP rate control keeps a 10-picture cycle), two bisection variants on p1's channel, each with
               # about 300 Mb/s as bits per picture (12,513,280 at 23.98p, 12,001,280 at 25p): p2 = the intra rate-control set-up of AVC S-I / HEIF
               # (M 0, N 1, rate fields 0, +0x58 budget); p3 = p1 plus the +0x58 budget. Not run on a camera.
               "ogfilesih57p2_v1": {18: ("libJit_level18_ogfilesih57p2_v1.so", "8f2c278ef7876e54d7786dcd3cacac13153a94530dd2532b19dd41d0ab1de781"),
                                    19: ("libJit_level19_ogfilesih57p2_v1.so", "5c62681a84ed6884e36a5acc9b175de91b1782c9a64246674bcd6af1cd46ef7f"),
                                    20: ("libJit_level20_ogfilesih57p2_v1.so", "ebfa4cbeb3b5e5c0ef62a049122c4d942bf0dd046cebe157d95f8a25b1b8b7b5")},
               "ogfilesih57p3_v1": {18: ("libJit_level18_ogfilesih57p3_v1.so", "3bcf4066e30f219179f9c6a0c05ff035d85fbb67c6c5b26ce6c75bbd03d1d739"),
                                    19: ("libJit_level19_ogfilesih57p3_v1.so", "4266fef9a657418aee507751f307d0daf3878a3dce9b41b044455efe1ff98ab8"),
                                    20: ("libJit_level20_ogfilesih57p3_v1.so", "afcd051c49614ba64f558811da424e075c65df6120da0959998b99e30bf206de")},
               # 2026-12-01 (fork F2, modding/OGSI_PORT.md): the p1 design at 3840x2560, INSTEAD of ogfilesi2560_v1 after ogfile2560_hs_s_v2 (each
               # refuses while the other is applied: they share comb row 9's raster). The same sites as ogfilesih57p1_v1 at 3840x2560 (rows for the
               # first core 1280) plus +0x4c 8640 -> 5760 in both profiles (1.5 x the width, as Sony's own two-core HEVC profiles). 28 + 2 sites.
               # Emulated (build/run_ogfile_sih_emu_ports.py --build a7iv_602); never run on a camera.
               "ogfilesih2560p1_v1": {18: ("libJit_level18_ogfilesih2560p1_v1.so", "928d01bb40c066c439d65d9ebee6729e3aba0c1904f19e17d98b453d09065e05"),
                                      19: ("libJit_level19_ogfilesih2560p1_v1.so", "ee296a456f87cb84170f00796c4e92057fb938572a04e00ef6bcdfc82bab0912"),
                                      20: ("libJit_level20_ogfilesih2560p1_v1.so", "a65e2c22777ac24e5f9bda7c96572c7823fad8564911c106e213ff4fa7e72105")},
               # ogfilesh25_v1 (2026-11-26; build/build_ogfile_sh25.py; the owner: "change the 25p XAVC S mode to actually use HEVC", a proof of
               # concept): one more step after either state's step 4 (ogfile2560_hs_s_v2 or ogfile57r300m1_v4). libmpr only, three table entries:
               # comb row 2 (XAVC S 4K 4:2:2 10-bit) codec AVC -> HEVC, its MP4 track-config case -> row 7's (hvc1), m_vpcSt row 2 codec -> HEVC.
               # XAVC S 25p 140M then finds XAVC HS 4K 25p 4:2:2's descriptor #428 (NTSC 24p 100M: #406). Put back before step 4 (step 4 guards
               # row 2's codec word). Not run on a camera.
               "ogfilesh25_v1": {18: ("libJit_level18_ogfilesh25_v1.so", "b681f18ec93f4be96e6fad8d6c5f8865c3cce285cb9cda50ebb9b3d7aff6f44b"),
                                 19: ("libJit_level19_ogfilesh25_v1.so", "581535d95333ee02e7f5006ae8216192668bbd34f736f0b0cf7b02cc5da15754"),
                                 20: ("libJit_level20_ogfilesh25_v1.so", "df994f5d7fe272a79551391749d491c79e2f5c901f8dbdc72f1488dd3e28b409")},
               # hevc25_v1 (2026-12-01; build/build_hevc25.py; the FX2 repo's "HEVC at 25p on PAL" ported, modding/OGHEVC25_PORT.md): two instruction words of
               # appFw.so's code, `mov w0,#2` -> `mov w0,#7` (VideoParamComb 2 AVC -> 7 HEVC, the XAVC HS 4K 4:2:2 stream) in mpr_SetMovieRecParam (0x361df24)
               # and convert2MovieMainParams (0x36183f4), guarded over the whole of the first function; the record word first, put back in reverse.
               # libmpr and av-cam.bin are not touched: apply it after the state's encoder step (it needs no other). Not run on an A7 IV.
               "hevc25_v1": {18: ("libJit_level18_hevc25_v1.so", "9c88690eec488642adae9d7bf3f93d67bf8422ffb2b56e90e9285acfea4bbc06"),
                             19: ("libJit_level19_hevc25_v1.so", "ac4b24cad1872c91be03a892a831109f82a15a4f87813bde73867897050c6132"),
                             20: ("libJit_level20_hevc25_v1.so", "6aacec36a41808acb4125236bdecb8ac30385b5ab524c2a83427dbacd62c5982")},
               # ogfile69_v1 (2026-11-20; build/build_og57.py --raster 6912 2880): the same 209 sites for a 6912x2880 picture (2.4:1): rows for the
               # first core 1440, +0x4c 10368, Level 6. The codec's own calculation asks less memory than for 5760x3840. Not run on a camera.
               "ogfile69_v1": {18: ("libJit_level18_ogfile69_v1.so", "15bccab5d034cabaf90b153c1e288193456a57a9dc1d01c774dbc323633dcdc3"),
                               19: ("libJit_level19_ogfile69_v1.so", "a3a6e068c53bc49adecfb48e55894c5310effdfa8fe0948123c03350165b32e0"),
                               20: ("libJit_level20_ogfile69_v1.so", "4f571c140f127159ff49fafe8905f471d407ba9ad56cb9fe36c584822c7dea75")},
               # ogan7008_880_v1 (2026-12-01; build/build_mode880.py): ogan7008_v1 moved to drive mode 0x880 (25p on a camera set to PAL), as og57n880_v1 is
               # og57n_v1's. Same eleven cells and stored-record bytes as og57n880_v1, the two records carry the 7008x2920 geometry. Not run on a camera.
               "ogan7008_880_v1": {5: ("libJit_level5_ogan7008_880_v1.so", "c05b6b42a762b0ce1ef13a3923fd792384fda04b74f8fa276029465110fade5f"),
                                   6: ("libJit_level6_ogan7008_880_v1.so", "b623e614cc660be22c4082a94b53e44e2e29eceb4d27ddd5ae5b650857182435"),
                                   8: ("libJit_level8_ogan7008_880_v1.so", "d703b1ed925f1d33a87ed97927e4dc49de47efe4bee9cd08ffe83f5dab54b20b")},
               # ogfile69r300m1_v4 (2026-12-01; build/build_og57.py --raster 6912 2880 --name ogfile69_v1 --rate300 --m1all --meta): ogfile69_v1 (which ran,
               # F908) with the 5.7K state's later improvements, as ogfile57r300m1_v4: 300 Mbps on the 100M settings, M = 1 everywhere, the HEVC edit list
               # at 0, the MP4 headers (tkhd, stsd, PROF) saying 6912x2880. The same 310 sites as ogfile57r300m1_v4, the raster-dependent bytes aside.
               # Not run on a camera (build/run_og57_emu.py ogfile69r300m1_v4, build/emu_mp4_meta_69k.py).
               "ogfile69r300m1_v4": {18: ("libJit_level18_ogfile69r300m1_v4.so", "0faf74e3fc52f9715a6ea9ae054dad4d4a516573ee5f82a24550ed2880852a89"),
                                     19: ("libJit_level19_ogfile69r300m1_v4.so", "ce9336515168f7d2f2c3f00e422bef09a26bc784251ba24f0da514159c635811"),
                                     20: ("libJit_level20_ogfile69r300m1_v4.so", "952f4e6632037bf3fa22480dad488f479b8667ea4bad86fa512987cda502b83f")},
               # 2026-11-26, Super 35 open gate at 50p / 59.94p (build/build_og57.py --raster W H --rates 0,1 --meta): the 26 descriptors of XAVC HS 4K
               # and XAVC S 4K at coding-rate codes 0 (59.94p) and 1 (50p), one core -> both cores, raster, profiles (+0x4c, rows for the first
               # core), Level 6; unit-type row 3 in the 5.7K order; comb rows 0/2/5/7; clip row 1; the MP4 header sizes. 23.98p/25p/29.97p are
               # NOT set up in these states. ogfile2560r60_v1: 3840x2560; ogfile4672r60_v1: 4672x3120. build/run_og57_emu.py: selection as
               # designed, codec memory fits, start block accepted. Not run on a camera.
               "ogfile2560r60_v1": {18: ("libJit_level18_ogfile2560r60_v1.so", "059105664bb9ff546445f58abea3dcb12e1ad1713eb058b91c29aaa8981bda46"),
                                    19: ("libJit_level19_ogfile2560r60_v1.so", "534b0edf01e924ec820b852ca4773aaec89daa738ba10b9aff8d649a5b590b9a"),
                                    20: ("libJit_level20_ogfile2560r60_v1.so", "f7ca58adf54d9c11e69782ede09d41330ec88621dd26af8c10441dc6e14af908")},
               "ogfile4672r60_v1": {18: ("libJit_level18_ogfile4672r60_v1.so", "a8e7ea7b34c636ec9a0d4e6a2917dc12367d4fe6f9facdfdb6461b6a63f2945a"),
                                    19: ("libJit_level19_ogfile4672r60_v1.so", "8013fea26e6be8e00be0685ca235201ed2e5e44ee5425d951170bc4854070666"),
                                    20: ("libJit_level20_ogfile4672r60_v1.so", "22aac1117b639faeac9f4aedc788f8c3bd611771b1b9426645bf283910d5dcba")},
               # ask the encoder for 12-bit (build/build_bd12.py, 2026-11-19): BitDepth code 2 in the profile rows of XAVC HS 4K and XAVC S 4K at
               # 23.98p and in the HEIF still template; 19 one-byte data sites in av-cam.bin, nothing in libmpr.so. Goes on a STOCK camera. Not run.
               "bd12_v1": {18: ("libJit_level18_bd12_v1.so", "3da227d1222ee6c9cee6b2fb67a78c37e50e1d53f948f2c791d6149b61905807"),
                           19: ("libJit_level19_bd12_v1.so", "6538e8977426fe166c794dcb04ebda8576090b777ff4961fed7845ebf705e47f"),
                           20: ("libJit_level20_bd12_v1.so", "537f465daed426ec15d62b1939d48fd689319148288b099912134074e9f796da")},
               # the codec firmware's own 10-bit set-up made 12-bit (build/build_vcd12.py, 2026-11-19): two words in every copy of
               # vcd_firmware_imola2.bin found in DMM region key 0x22 (the shadow av-cam copies over the program area at each codec power-up).
               # Level 23 reads (READY / APPLIED / NOT FOUND), 24 applies, 25 puts back. Goes on a STOCK camera. Not run.
               "vcd12_v1": {23: ("libJit_level23_vcd12_v1.so", "0a6aa8471df950a1c43c8871305ddffc32ec512e144902724264946d213f3b55"),
                            24: ("libJit_level24_vcd12_v1.so", "73a37de4f67072dcb7aa8cd42a01944e2c9b011d31f33702f24499dc93f299d3"),
                            25: ("libJit_level25_vcd12_v1.so", "a401d07cde7593445aba203e1e85d33471eb430b7e355f736f1b5bf3ed9f51ee")},
               # vcd12_v2 (build/build_vcd12.py --design vcd12_v2, 2026-11-25): code 1 set up exactly as the builder's code 2 (12-bit) plus 12-bit
               # profiles: HEVC QpBdOffset 0x8015d3f8 12->24, depth 0x8015d450 2->4, Main 4:2:2 12 constraints 0x8015d914 0x1a1->0x121; AVC
               # 0x80163ed8..e0 depth 4 + profile 244. Six words, eleven guards; same levels and route as vcd12_v1. Replaces v1. Not run.
               "vcd12_v2": {23: ("libJit_level23_vcd12_v2.so", "cef41ec624f82fa0d15030328ff56e5aab4aca9265e805c4b4194aa31381c2ec"),
                            24: ("libJit_level24_vcd12_v2.so", "d36df1383c4e6f8de6e77fc9cbb17985c9d6d98df30932679c8fe0b5736f6355"),
                            25: ("libJit_level25_vcd12_v2.so", "f35e62cbbbac5483504ac2a3542b46c4f4becd837d4af60b053bb0fb13a6b6b2")},
               # vcd12_v3 (build/build_vcd12.py --design vcd12_v3, 2026-11-25, F993/F994): vcd12_v2's six words plus the input front end's depth:
               # cmd_adaptor_vbb@323 0x80187c04 (HEVC) / 0x80187d4c (AVC) 'sltu v0,zero,v0' -> 'sll v0,v0,1', so the VBB record and registers
               # 0xbf078200 / 0xbf078600 bits 4-5 get 2 (12-bit) while the surface geometry stays 10-bit. 8 sites, 23 guards. On a camera with v2
               # applied only the two new words are written. Not run.
               "vcd12_v3": {23: ("libJit_level23_vcd12_v3.so", "826d8a8320d5c1ca96008bf5b6574bbde46765fb3bc054b81d7cb44a7322429d"),
                            24: ("libJit_level24_vcd12_v3.so", "edf6b5d453f4f9c3c618f5a374ab83a137cfbc5e81692a9b29a2f49789ed0f2a"),
                            25: ("libJit_level25_vcd12_v3.so", "6619ebd01041a7fe3d678739392184561f6fda315b6e5ed7290df2f02318feff")},
               # vcd12_v4a / vcd12_v4b (2026-11-25, F995/F996): vcd12_v2 plus ONE input front-end depth field doubled inside imola_ft_drv@399, both
               # driver copies (core 0 / core 1), adapter stock: v4a field 0x200 (ext 0x18,4 -> 0x17,5 at 0x801bebf4/0x801bf9ec), v4b field 0x600
               # bits 4-5 (sll 4 -> 5 at 0x801becd8/0x801bfad0). 8 sites, 19 guards; the guards refuse a copy holding vcd12_v3 or the other
               # variant. Not run.
               "vcd12_v4a": {23: ("libJit_level23_vcd12_v4a.so", "9d7c5637f6613f7d87b81089728c15afca5c7696c8aea8d2052673def7f30d32"),
                             24: ("libJit_level24_vcd12_v4a.so", "573ccba95a259870dee4bee76dcea1b3a61093336e64917a4b24c7e3e340599c"),
                             25: ("libJit_level25_vcd12_v4a.so", "1cae6eec35a51b01d96d9d56595816d39421b4739a9792055faccd54203e37c3")},
               # vcd12_v5 (2026-11-25, F997/F998): vcd12_v2 with the core's selector 0x400 depth class back to 1 (10-bit) on both MBPs, HEVC and
               # AVC ('srl x,y,1' -> 'sltu x,zero,y' at 0x807653ac/0x809103ac and 0x8074fbc0/0x808fabc0); adapter and front end stock. 10 sites,
               # 29 guards (refuses v3/v4a/v4b copies). Not run.
               # ebccd2_v1 (2026-11-25, F1000; build/build_bd12.py --design ebccd2_v1): av-cam.bin descriptor +0x87 EbcModeCD 4 (EBC_10_6) -> 2
               # (EBC_10_10x2) in the 11 XAVC HS 4K / XAVC S 4K 4:2:2 10-bit descriptors at 23.98p; data only. With vcd12_v3 = test vcd12_v6. Not run.
               "ebccd2_v1": {18: ("libJit_level18_ebccd2_v1.so", "438b0447c9a9e856f72214e8eeba975e6aa5f510040b04ed2545400f1e4d6371"),
                             19: ("libJit_level19_ebccd2_v1.so", "a501f123798cf0ad4f588b2f8058399a6852a325805bba9e0b2c1d43c9fabe87"),
                             20: ("libJit_level20_ebccd2_v1.so", "a0f5957c1767df8d904389208b9fd7bba50c2a801f67b528e32f2de6bd3f8ce7")},
               # ebccd2all_v1 (2026-11-25, F1001/F1002; build/build_bd12.py --design ebccd2all_v1): descriptor +0x87 EbcModeCD := 2 (EBC_10_10x2)
               # in all 457 descriptors that share a core's CD block (EncCdMode 1; stock 228 x EBC_10_6, 229 x EBC_8_6), after ebccd2_v1's
               # restart (F1001: codec sharing check 0x80193a68 refuses mixed storage modes, 0x3408). Data only; 459 guards. With vcd12_v3 =
               # test vcd12_v6b. Not run.
               # ebccd2land_v1 (2026-11-25, F1003/F1004): ebccd2_v1's 11 descriptor bytes + av-cam data word 0x31d4d0 (landing CD block id for
               # UseCore 0) 0x470 -> 0x486 (the idle 100.8 MB 4K frame-buffer CD block of the same layout). With vcd12_v3 = test vcd12_v6c. Not run.
               # ebccd3_v1 (2026-11-25, F1005/F1006): descriptor +0x87 EbcModeCD 4 -> 3 (EBC_10_10x1.5) in ebccd2_v1's 11 descriptors; landing table
               # stock (need 2,228,224 fits the on-chip 0x470). With vcd12_v3 = test vcd12_v6d. Not run.
               # ebccd2si_v1 (2026-11-25, F1008; after F1007 and the 'After v6d' notes): descriptor +0x87 EbcModeCD 4 -> 2 (EBC_10_10x2) in the
               # four XAVC S-I HD 4:2:2 10-bit 23.98p rows 120/139/172/177 (non-landing; need 25,100,288 <= every reachable HD CD block).
               # With vcd12_v5 = test vcd12_v7. Not run.
               "ebccd2si_v1": {18: ("libJit_level18_ebccd2si_v1.so", "0f12df1781035d51052ba5f79606628ae55f19067b2a38d9d1febbf21ab56816"),
                               19: ("libJit_level19_ebccd2si_v1.so", "88ccad8ebe39ea1fbb3a4a1e4c6622142cf649d7d9a6c3e07b12fbcd157335f6"),
                               20: ("libJit_level20_ebccd2si_v1.so", "836a9851e01c202fc00e6aa98f32f52c4cbcbf63807db632ab68f3b252661873")},
               "ebccd3_v1": {18: ("libJit_level18_ebccd3_v1.so", "f29e7ac2190dc7bf86e50b5b91816f94064f057f78be8f5f205ca294695c0088"),
                             19: ("libJit_level19_ebccd3_v1.so", "e18b38f6ec565edfb5c4bca2d4db0bd44c231dd7807974001e1aac0546d3e0a1"),
                             20: ("libJit_level20_ebccd3_v1.so", "166e1c87a6acc3e7996db68b29dcb30e4974a3b92d6c9c395d3e24e089fbc9ff")},
               "ebccd2land_v1": {18: ("libJit_level18_ebccd2land_v1.so", "97ba5753b025682c88fd0159f1b696d3472cf5f293c65712d824de338c9f5c04"),
                                 19: ("libJit_level19_ebccd2land_v1.so", "00ecb9c971eeda2ea89da5230910c89ef523420771bd67252a2b509cf950bb93"),
                                 20: ("libJit_level20_ebccd2land_v1.so", "b55b07d1b3a834d629918ebb0f547bb97bb5fe41f47512e90c0b19b27cddc61b")},
               "ebccd2all_v1": {18: ("libJit_level18_ebccd2all_v1.so", "f017b65e73ba78f880dabcbe92afccce73cdc5cf66f879ce778d638784ca29d8"),
                                19: ("libJit_level19_ebccd2all_v1.so", "4af22140da886fcf57c1382e6eb28628ba9f4d9d6df611ea0ad5a75f0e84c1b8"),
                                20: ("libJit_level20_ebccd2all_v1.so", "e69b603bffda244213168975f3e88035893a10d6654bdd819304172b1837cdbc")},
               "vcd12_v5": {23: ("libJit_level23_vcd12_v5.so", "5f1b2e20dd20b1108aeb549c555f91d8bbf8b85287c1ab1fe07355875c94e561"),
                            24: ("libJit_level24_vcd12_v5.so", "f7d51092612ae1493762599266ed54c2a67937dd44cbcb6d18e719b35bf61604"),
                            25: ("libJit_level25_vcd12_v5.so", "ba4f5d7b2f5ea91d19cf0c4337a30fca3aff031a119990b1473a980c19a14a82")},
               "vcd12_v4b": {23: ("libJit_level23_vcd12_v4b.so", "680dbb9ff8fd1d00f2abcb251ac9bcb9ae5d2bb1e07e5bed8af025b2ffc3c7a6"),
                             24: ("libJit_level24_vcd12_v4b.so", "9b42a547bfaa84d02b4baa72b9d693d41d24ce26e5dab397af8fc65ce3893a80"),
                             25: ("libJit_level25_vcd12_v4b.so", "dfa837becc87a22424be04eb8c0bef40d3e4c989a113812989c2e93abe859f9a")},
               "fhs4080_v2": {5: ("libJit_level5_fhs4080_v2.so", "dd7eab5eceb496b457fe9a1fabc24397f5d73c379155686be71ac83bc7d28dc0"),
                              6: ("libJit_level6_fhs4080_v2.so", "8d0df2f806a34f3e499e98848ecf30aa6f5c445303d6439a6636fabdc4551608"),
                              8: ("libJit_level8_fhs4080_v2.so", "39716663b63dc83f4ce0a12f95a34f1b28fdbe04768e8aff771d9fb1e521f3f0")}}
DESIGN = "og4k_data_v1"
# the sensor register shadow a fhband_v1 level 8 copies out (0x1033c40, 0x440 bytes): (offset, register, value in mode 16, value in mode 2)
SHADOW = ((0x3E, "0x01", 16, 2), (0x4E, "0x05", 4, 0), (0x72, "0x0e", 8, 0), (0x7A, "0x10", 41, 0), (0x9E, "0x19", 51, 59))
# level 27 with hello_v2 (stage V5, modding/VCD_V5_PLAN.md): --level 27 --design hello_v2
# level 31 (2026-11-25, F1010): read-only copies of DRAM spans, here the encoder's mode-2 picture buffers after an XAVC S-I HD recording
# with vcd12_v7 (design cddump_si_v1: 30 spans, 1,376,256 bytes, in DMM blocks 0x664/0x486, 0x665, 0x600 and 0x601 at their DmmCfg bases)
DESIGN_LIBS["cddump_si_v1"] = {31: ("libJit_level31_cddump_si_v1.so", "a8a8208e459e93d1ff4e5cc1b262f042f8f0ad2be29651cd1c4869d3731a06a2")}
# cddump_si_v2 (2026-11-25, F1012): block 0x664 only (F1011: the S-I stream's CD block): a scan every 512 KB plus 64 KB at the competing
# picture / chroma starts, to place the chroma plane and pictures 1-2 (50 spans, 1,015,808 bytes)
DESIGN_LIBS["cddump_si_v2"] = {31: ("libJit_level31_cddump_si_v2.so", "ed85397f1dc7ee3e8d5bf0583589eab6f759bfadd6c06c84906ac6bc600acbe3")}
# the hand-off (2026-11-26, after F1021): codec designs that move the S-I HD mode-2 front end's write to picture slot 1 (vcd12_v5 or vcd12_v2
# plus 20 words), and level 32's fixture (fixture_si_v1) written into slot 0 for the core to read
DESIGN_LIBS["vcd12_ho5_v1"] = {23: ("libJit_level23_vcd12_ho5_v1.so", "a359309b7b20d3847b31d059f7856e0a4acb360683e353a85ac6330233a284bf"),
                               24: ("libJit_level24_vcd12_ho5_v1.so", "94e7905ce74d820450600cb38b8d0c2e54d3880b7739c5e92303092f59b7b461"),
                               25: ("libJit_level25_vcd12_ho5_v1.so", "c6d61380ba8fd91d6ca54bf36d986e394f133c7351acc8fdbe8cfecef7022c79")}
DESIGN_LIBS["vcd12_ho2_v1"] = {23: ("libJit_level23_vcd12_ho2_v1.so", "d76a587232e2266302698815b6f9eb0f30a48b1ebef1464d6b1e40e196d65c84"),
                               24: ("libJit_level24_vcd12_ho2_v1.so", "8b36185044cdb08e975f411bda2722acf21b74bb18c277f5f27c8a275a1a23d0"),
                               25: ("libJit_level25_vcd12_ho2_v1.so", "b2b9241f70ee4d880fdc1a4eeb41fe47627dc0dc76285fdb43b772867ce08389")}
DESIGN_LIBS["fixture_si_v1"] = {32: ("libJit_level32_fixture_si_v1.so", "a22576f4edd2c8bf5113a4ca21799590cdbc7a012932d3a63a514cb78e6814c5")}
# the per-frame producer (2026-11-29, modding/BAYER_PRODUCER.md): level 40 starts it (WRITES DRAM, STARTS A TASK), level 31 reads its log back
DESIGN_LIBS["prodsi_v1"] = {40: ("libJit_level40_prodsi_v1.so", "e413f1c29baefdee491cf5cb79cec3c9b4ae8476ffd7cae7ec75ca92e424a075")}
DESIGN_LIBS["cddump_prod_v1"] = {31: ("libJit_level31_cddump_prod_v1.so", "3946df2f42c0756a7dc5a7e04042fe99c702cd0812eb2a4f7be72ce1b3835435")}
# L12 step S2 (2026-11-29, modding/L12_S2_TRANSPORT.md, F1255): the same producer with a synthetic 12-bit linear picture in the fold + guide
# carrier (build/build_l12_prod.py; picture camera_tests/CT6_memory_read_check/l12_prod.py; its log read back by cddump_prod_v1 as above), and
# ebccd2si_b24_v1 = ebccd2si_v1's four bytes + Sony's S-I 4K picture budget and level in the S-I HD 23.98p profile (build/build_bd12.py; S2b)
DESIGN_LIBS["prodl12_v1"] = {40: ("libJit_level40_prodl12_v1.so", "ba3b34b7642de4190890e54ae4dcd61fbba91df7add51a6326b882a2b3ae23d8")}
DESIGN_LIBS["ebccd2si_b24_v1"] = {18: ("libJit_level18_ebccd2si_b24_v1.so", "d3c674c75fa9d03d322de7ab3802166fa23f567fd89a5183f006487b0fdf3f57"),
                                  19: ("libJit_level19_ebccd2si_b24_v1.so", "73aa698d65195140c958247871e89fceaafb60402f5aa188c9e91c9db87291c5"),
                                  20: ("libJit_level20_ebccd2si_b24_v1.so", "33caf24cde41627d2760cb164634e6c84679f97c3f9ff5e18ee5ae628affeb4e")}
DESIGN_LIBS["hello_v6"] = {27: ("libJit_level27_hello_v6.so", "ed813ee9e80b34684cc21dd8ca1e52029c682e191546c20fa04669ae20a1a7bf")}   # the first codec hardware job (V5 step 4c)
DESIGN_LIBS["hello_v5"] = {27: ("libJit_level27_hello_v5.so", "e5a3f356bb4a10fee48537fb3c9bd95acf1d9dabcf045a4d2b22379a19274f69")}   # a read-only look at the codec block registers (V5 step 3)
DESIGN_LIBS["hello_v4"] = {27: ("libJit_level27_hello_v4.so", "cef5863220798234df1e5f140930c1443cc360e429bbf003ddff534dc8147d48")}   # the codec CPUs' DRAM bandwidth (V5 step 2)
DESIGN_LIBS["hello_v3"] = {27: ("libJit_level27_hello_v3.so", "0171359dbfb4bd220c073d383c5582b20982235383a35145e23c52cc4a93cd1d")}   # hello_v2 plus the block set-up and progress words
DESIGN_LIBS["hello_v2"] = {27: ("libJit_level27_hello_v2.so", "9852db7f38894360041d7d9b368df34be822013a6ef61f35408813e04579bf58")}
# The noise-reduction test (2026-11-27, request 78, modding/NR_TEST.md, build/build_nr_words.py; levels 16 apply / 17 put back). Not run on a camera.
# nrvoff_v1: one byte of the debug settings block, 0x143ca55, 0 to 1: the sequence set-up's own override that gives the temporal stage
# (CamNrv) mode 1 in every movie request. 1 word, 2 guards.
# nrsgate_v1 (EXPERIMENTAL): the word +0x50 of the two main CamNrs objects, 1 to 0, the live-view object's value: two sub-blocks of the
# spatial stage stopped. 2 words, 6 guards.
DESIGN_LIBS["nrvoff_v1"] = {16: ("libJit_level16_nrvoff_v1.so", "767a7baffb48446f6cf6e950a3e4376719207fd57f4606d69ab76246869e3385"),
                            17: ("libJit_level17_nrvoff_v1.so", "306a1bd783b51aab75571a422e09cc54b0a724d3123925ffae2adc237252818a")}
DESIGN_LIBS["nrsgate_v1"] = {16: ("libJit_level16_nrsgate_v1.so", "95d73dbf5be15a0efbb621b22a0e94a5f301db7f67857da5305319934f692788"),
                             17: ("libJit_level17_nrsgate_v1.so", "bf1120f9bc9bd50d4fd9800164bcf7fdf79cf346bd62609c698415180c4b7c83")}
# nrsoff_v1 (2026-11-27, F1053): the spatial stage's own developer switch CamNrOnOff, byte 0x1a39189 0 to 1 (word 0x1a39188, guard 0x1a3918c).
# Replaces nrsgate_v1 behind open_gate_apply.py --spatial. 1 word, 1 guard. Not run.
DESIGN_LIBS["nrsoff_v1"] = {16: ("libJit_level16_nrsoff_v1.so", "5ff2dc8e4988f00c9bf52b0d89416535705616c4506d6201a25ff9c4a608e199"),
                            17: ("libJit_level17_nrsoff_v1.so", "16d02878efff93f5a3f81dc36d521f9241e7b92a59318dc617326c5a455d641b")}
# lim28off_v1 & nrslim28off_v1: high-ISO post-spatial noise/edge limiter S_LIM28_ONOFF (byte 0x1a3918b -> 1, shares 32-bit word 0x1a39188 with CamNrOnOff 0x1a39189).
# Offline-emulated on cpapp-b.bin 6.02 (FUN_00342ee4 via FUN_00843b68); 1 word, 3 code guards (0x843b8a, 0x843c66, 0x843d4c).
DESIGN_LIBS["lim28off_v1"] = {16: ("libJit_level16_lim28off_v1.so", "7f8bed7a0f648d491da9ab801935a8e8e92a89d2ffc13491db11d50cd676e8e6"),
                              17: ("libJit_level17_lim28off_v1.so", "38cd04019fc8a4ccc1fc5d84e103486d2419d42dea626a83ad861a376b118fee")}
DESIGN_LIBS["nrslim28off_v1"] = {16: ("libJit_level16_nrslim28off_v1.so", "81d91dd220167ba05efa203b35369c2350208a16318dd464d78a7f566de217cc"),
                                 17: ("libJit_level17_nrslim28off_v1.so", "2effbfa3f7b0991906f47f1e4153b04b18ee8c6b2040248c987c81656f8046bb")}
# finecurve_v1 (2026-11-27, F1059, modding/TONE12_TEST.md stage 3, build/build_tone_words.py): the S-Log3 tone-curve source table the camera
# uses in S-Log3 movie mode at ISO 800 (table 31, variant 6, 0xcb4cf0) becomes a window curve, four times steeper over the top of the range:
# its 129 outputs and its maximum / minimum words. 131 words, 5 guards. Not run.
DESIGN_LIBS["finecurve_v1"] = {16: ("libJit_level16_finecurve_v1.so", "131c8a1a1f654caa7226386f31b9da755c98416ec78e7ee177c16082b590acc4"),
                               17: ("libJit_level17_finecurve_v1.so", "fadf6f6ccbc475e08ef75b9862c368d3658487ce769b7b17fa1185812e24e916")}
# finecurve12_v1 (2026-11-27, after F1061): the same table with the window placed for vcd12_v5's 12-bit stream: fine code = 4 x S-Log3 code
# - 1536 for S-Log3 codes 400 to 634, so the 12-bit file holds the 12-bit S-Log3 code itself. 131 words, 5 guards. Not run.
DESIGN_LIBS["finecurve12_v1"] = {16: ("libJit_level16_finecurve12_v1.so", "d4edbf82283280ee8da4a8dc8f4f8d787cc756453331e7294605c32d6aa527fb"),
                                 17: ("libJit_level17_finecurve12_v1.so", "e477c81424af0589d4b58352764a7d4d4dd0619e3c2f792063cf1bf7cdc08bd4")}
# log12s_v1 (2026-11-27, after the S-I 4K run): the same table as a full-range S-shaped curve for the 12-bit stream: half of S-Log3's slope
# below S-Log3 code 402, four times from 402 to 524, about four fifths above; nothing clipped. 131 words, 5 guards. Not run.
DESIGN_LIBS["log12s_v1"] = {16: ("libJit_level16_log12s_v1.so", "db3e80e7bf039e7d3360e375bf91702d0d7020adef64589064f1eb35f070fcc5"),
                            17: ("libJit_level17_log12s_v1.so", "efa2ae3639324e2f5abd8c620be9ea6f1b433390e96a7b23466aa03931e497f1")}
# disp12_log12s_v1, disp12_fc12_v1 (2026-11-27, request 84's result, build/build_disp12.py): the display parameter block's table code 2
# (Gamma Display Assist's table, output 0) becomes the assist-off set with the 12-bit curve undone, so that the assist shows a normal
# S-Log3 picture while log12s_v1 / finecurve12_v1 is recorded. 89 words, 26 guards each; made from this camera's own block. Not run.
DESIGN_LIBS["disp12_log12s_v1"] = {16: ("libJit_level16_disp12_log12s_v1.so", "50df64da9e06b2a7c9805224a6e9a576d11b73a9b5d18049eca42e63f6c1b83e"),
                                   17: ("libJit_level17_disp12_log12s_v1.so", "573b43c8542485e81809a68fd8da449a4c5dd666009c609deca042cd19679aae")}
DESIGN_LIBS["disp12_fc12_v1"] = {16: ("libJit_level16_disp12_fc12_v1.so", "72ece67287ed7c07ad5a89469ae75f22e6a86679582afa08d26252ada771e53f"),
                                 17: ("libJit_level17_disp12_fc12_v1.so", "08286f2ed174a633f5ba8dba4aba4de3040f4c2bade053d439e2ad1f10182541")}
# disp12_log12s_v2, disp12_fc12_v2 (2026-11-27, after request 85's first run): the same 89 words. The camera refused v1 at its guard on
# the block's last 14 bytes ('the bytes at 0x01c6a04c are not as expected'): those are run-time values that differ between the state
# the block was read in (dial on MOVIE) and the state it is written in (dial on STILLS). v2 guards stored data only: the assist-off
# curves, which the camera accepted in that run, and the neighbours of the sites. 23 guards. Not run.
DESIGN_LIBS["disp12_log12s_v2"] = {16: ("libJit_level16_disp12_log12s_v2.so", "629d12056303b31dd82c96feac59f886af020cb640623175e1228e5d3ff8b4a5"),
                                   17: ("libJit_level17_disp12_log12s_v2.so", "75d5e66fb257a378fbee88783f3f95bc1398e52b71e1b4a504e16976c076e374")}
DESIGN_LIBS["disp12_fc12_v2"] = {16: ("libJit_level16_disp12_fc12_v2.so", "8c0292814fb5fbb46cc184823655291a144203ea1cfe1c01b0d1a5401b74e98e"),
                                 17: ("libJit_level17_disp12_fc12_v2.so", "e99a024e17430b28a4adc85cb53cdc2bc77ed456fc99c00d226a328da5e5fe63")}
# log12s_v2 and disp12_log12s_v3 (2026-11-27, after request 85's second run): the full-range curve with its corners and top on the display
# table's points (recorded codes 228.25, 721.0, 994.75 = display inputs 192, 768, 1088), and the screen table for it. With log12s_v1 the
# upper corner lay between two display points and the screen showed a band there (the owner: 'some kind of banding in strong highlights';
# contrast 0.57 to 2.86 times the right one around recorded code 709). 131 words / 5 guards and 89 words / 23 guards. Not run.
DESIGN_LIBS["log12s_v2"] = {16: ("libJit_level16_log12s_v2.so", "f90f0d928a92f384814ccbdc536807010713477f1c93a547425b9549b8d6314b"),
                            17: ("libJit_level17_log12s_v2.so", "06cdaa4b655104b195a58dfc4991c6f433ead5ae98676c594b2cb2b4dabb8c3f")}
DESIGN_LIBS["disp12_log12s_v3"] = {16: ("libJit_level16_disp12_log12s_v3.so", "9ea04de9c8e4edf585a498ae8732af59542d56ec80e489ef849fbc8c7558c415"),
                                   17: ("libJit_level17_disp12_log12s_v3.so", "d0dc6d818ae1e5e5d72371c427678ea8c44baca2076282896e21bcd1f167613b")}
# disp12n_log12s_v1, disp12n_fc12_v1 (2026-11-27, MIDNIGHT, after request 86): the NATIVE screen designs. The owner: with the assist on the
# screen is flat 'but nothing like slog3'; 'can we not use a lut to slog3 for the screen as well and let the screen just display it
# natively?' So the 12-bit curve is undone in the display's normal path: the assist-off curves of the display parameter block (+0x5522)
# become themselves with the curve undone, and table code 2's curves Sony's own assist of the same; no record changes. Assist OFF = the
# normal S-Log3 screen, assist ON = the 709 view. 141 and 144 words, 11 guards. Not run.
DESIGN_LIBS["disp12n_log12s_v1"] = {16: ("libJit_level16_disp12n_log12s_v1.so", "e8acfcfa3f1d5f3686f86cc71a5abc3c6c4c2a0d478811d430d2a4b989efca62"),
                                    17: ("libJit_level17_disp12n_log12s_v1.so", "43147f55bd559943335be08bb4c99ea763acbee39d6be4d9f18ff37f4f25d881")}
DESIGN_LIBS["disp12n_fc12_v1"] = {16: ("libJit_level16_disp12n_fc12_v1.so", "217be30429c005355168d1cb9c7ce62b076d9342b602e039fea32971e2eda62b"),
                                  17: ("libJit_level17_disp12n_fc12_v1.so", "71892e116a1277cdc4f95cbf1423429bd3c9a6139790362d0543acd1923727ba")}
# log12sh_v1, disp12n_log12sh_v1 (2026-11-27, MIDNIGHT SHADOWS): an OPTION beside the Midnight default, which stays log12s_v2 (the owner:
# 'keep the current version as default for Midnight, dont overwrite it with newer ones ... make a Shadows version as an option'). The same
# kind of full-range curve with the 12-bit zone in the shadows: S-Log3 codes 171.4 to 282.4 (table points 31 and 64, 4.0 to 1.95 stops under
# 18 % grey), recorded codes 132.44 / 584.13 / 994.75 = display inputs 80 / 608 / 1088; slopes 0.897 below, 4.07 inside, 0.675 above. And
# its native screen design. 131 words / 5 guards and 144 words / 11 guards. Not run.
DESIGN_LIBS["log12sh_v1"] = {16: ("libJit_level16_log12sh_v1.so", "4b53f3e4404774390b54a98a334210097a980fe9b26cdff83e9c932673c70978"),
                             17: ("libJit_level17_log12sh_v1.so", "9e48c7d3cd82e04945dbc9354c85f2f2a23ec230b641613c4e9f7440446e332e")}
DESIGN_LIBS["disp12n_log12sh_v1"] = {16: ("libJit_level16_disp12n_log12sh_v1.so", "df5e6b2bda23dff2176a0315a655a77b8f83dabe91fb9d3120a35086c5f46b09"),
                                     17: ("libJit_level17_disp12n_log12sh_v1.so", "9659276ce0786505d29f318742bf3b3a6a0173451b41c388e6384643816a4196")}
# log12w_v1, disp12n_log12w_v1 (2026-11-27, MIDNIGHT WIDE): a second OPTION beside the Midnight default (which stays log12s_v2). After the
# owner's stock-gamma test (F1146: a contrasty gamma spends about twice S-Log3's codes per stop over four stops) and their 'Yes, build it' to
# the same shape on the S-Log3 table with the highlights kept. A wide band at 2.27 times stock: S-Log3 codes 203.3 to 492.5 (table points 41
# and 87, 3.31 stops under to 0.96 over 18 % grey), recorded codes 146.125 / 803.125 / 994.75 = display inputs 96 / 864 / 1088; slopes 0.759
# below, 2.272 inside, 0.481 above. And its native screen design. 131 words / 5 guards and 144 words / 11 guards. Not run.
DESIGN_LIBS["log12w_v1"] = {16: ("libJit_level16_log12w_v1.so", "83575d54f648d093bca9581bfb0569bc9e76755cc3d5ea9ecd56af620db19fab"),
                            17: ("libJit_level17_log12w_v1.so", "44642dd983f7e9a314623d6ec0a4f137925ff77be079d8504005143ba50337db")}
DESIGN_LIBS["disp12n_log12w_v1"] = {16: ("libJit_level16_disp12n_log12w_v1.so", "9ba98dd3f572997b00c12287433169901033b374466659c57fb34e7ae84e1f85"),
                                    17: ("libJit_level17_disp12n_log12w_v1.so", "01be9e74b9c883ad23a63ac5d547f4c3a26c5974fc8b14c597a1f3314d53fd4e")}
# dsqmenu_v2 and dsqlabel_v1 (2026-11-27, build/build_dsqmenu_v2.py, F1211, modding/DSQMENU_V2.md): Sony's De-Squeeze Display item as our own
# rear-screen preview setting (3:2 / 2:1 / 2.25:1 / 2.39:1, movie only), and its optional English label '2.25:1'. Level 36 checks (read-only),
# 37 applies, 38 puts back; everything in im.elf through /proc/self/mem (helper/emu_pb.py).
# 2026-11-28: rebuilt with the dsqmenu_v3 helper (a list of tree values, label slots, the first segment put back last to first); the builds that ran
# on the camera on 2026-11-27 (request 91) were 36 b1beaeac, 37 738b0bd6, 38 6da3f727 (dsqmenu_v2) and 37 0f15b74f (dsqlabel_v1).
DESIGN_LIBS["dsqmenu_v2"] = {36: ("libJit_level36_dsqmenu_v2.so", "a82cd5129d8f5acea5870203a715fa81ccd454f86e7dd86f250f615f429ab751"),
                             37: ("libJit_level37_dsqmenu_v2.so", "71d8750e8c83a6195299d09ad78347dcf0f834c95468b62e9c5b469c8fd10e8d"),
                             38: ("libJit_level38_dsqmenu_v2.so", "cacbce6d02f8b96b5cbb28547d2de7cc31f69d0683fc5c08691d166bbc129be5")}
DESIGN_LIBS["dsqlabel_v1"] = {36: ("libJit_level36_dsqlabel_v1.so", "9bda5eb109f51da33f87518d0a66e9511544a590ad84ff215cf3a3ee061fbdfb"),
                              37: ("libJit_level37_dsqlabel_v1.so", "41d93c8b365cc86a141e7ce96473131c5fb12ec92d49d28bce6bafeea9ec56c1"),
                              38: ("libJit_level38_dsqlabel_v1.so", "9009a7c3a9e2f45f4ae644b41535806a04b651b6191d7bf02aea1e536d2e8961")}
# dsqmenu_v3 (2026-11-28, build/build_dsqmenu_v3.py, F1218-F1220, modding/DSQMENU_V3.md): dsqmenu_v2 plus the four per-choice inhibit slots
# (choices selectable), the label '2.25:1' as a runtime text record the block makes (two label slots), and the item in the movie custom-key
# lists (table entry, borrowed key events, two event-tree values). Supersedes dsqmenu_v2 and dsqlabel_v1.
DESIGN_LIBS["dsqmenu_v3"] = {36: ("libJit_level36_dsqmenu_v3.so", "8daca9794d7ee345a5fa20d680e0da06bed524def7f1b20ae6a10c4baf1a860c"),
                             37: ("libJit_level37_dsqmenu_v3.so", "ab5849eac30db27065c4c0d5a25911d9be1a52177dd91574ca82f8c0e51a53ee"),
                             38: ("libJit_level38_dsqmenu_v3.so", "41bff60a9c1ac58199f00b4dc8990efb502e4cc840e75a1aae5a2cee28736a7a")}
# dsqmenu_v4 (2026-11-28, build/build_dsqmenu_v4.py, F1223, modding/DSQMENU_V4.md): dsqmenu_v3 with the key screen fixed (+0x24 = 0xd4, F1223) and
# three more choices for an anamorphic lens turned 90 degrees (pillarbox, fit 2; borrowed Angle options 1645-1643). Supersedes dsqmenu_v3.
DESIGN_LIBS["dsqmenu_v4"] = {36: ("libJit_level36_dsqmenu_v4.so", "471f527886d12e79b55a9275af580a0ba5666053a52c20e8edb3ba771ffd27fd"),
                             37: ("libJit_level37_dsqmenu_v4.so", "2420824d66e855a297d8712edcb7e61f86a782f62d9005a40fc737fe26feead5"),
                             38: ("libJit_level38_dsqmenu_v4.so", "d72db2c8ee1b254a6f50cb43cf3e5eaef55e857ad0d397179763475647b32191")}
# dsqmenu_v5 (2026-11-28, build/build_dsqmenu_v5.py, F1236, modding/DSQMENU_V5.md): dsqmenu_v4 (works, F1225) with shorter turned-lens labels
# "1.33V" / "1.5V" / "1.6V" that fit the custom key's selector column (F1235); the same sites; block magic 'DSQ5'. Supersedes dsqmenu_v4.
DESIGN_LIBS["dsqmenu_v5"] = {36: ("libJit_level36_dsqmenu_v5.so", "5497d99c80c054d28371244fb9490feb8fbf8b0bf83d6292820652f044795070"),
                             37: ("libJit_level37_dsqmenu_v5.so", "f9dd42ef433700dbbe78151f0deb513418cd6a771be6fdd124d369de92661dbf"),
                             38: ("libJit_level38_dsqmenu_v5.so", "d98c03b06e962eb5b57e81d948229f45b7039e0e268811584542463b3d0f4538")}
# dsqmenu_v6 (2026-11-29, build/build_dsqmenu_v6.py, modding/DSQMENU_V6.md; the owner: "add 1.7x (2.55:1) for horizontal and vertical desqueeze"):
# dsqmenu_v5 plus 2.55:1 (a 1.7x lens, letterbox, n/d 20/51) and 1.7V (a 1.7x lens turned 90 degrees, pillarbox 15:17, n/d 17/15); nine choices,
# borrowed Angle rows 1646..1641; block magic 'DSQ6'. Supersedes dsqmenu_v5.
DESIGN_LIBS["dsqmenu_v6"] = {36: ("libJit_level36_dsqmenu_v6.so", "4417d10a680ad317ebac6014109ee37e92364ca49a9d3a80f601ed58b2a38687"),
                             37: ("libJit_level37_dsqmenu_v6.so", "f381c169bd0893c7d5a69980dccb55122f2f69211aef516d20abf03e2a997634"),
                             38: ("libJit_level38_dsqmenu_v6.so", "01960d26f6700014dedb16f3a142562c2c089d66e30d18f9d5531cc7f95dfb19")}
# dsqmenu_v7 (2026-11-29, build/build_dsqmenu_v7.py, modding/DSQMENU_V7.md; the owner: "allow it to work stills mode as well"): dsqmenu_v6's
# nine choices in movie AND on stills (one setting, both previews; the stills lines of the coprocessor's layout for a 3:2 picture), and on a
# stills custom key too; block magic 'DSQ7'. Supersedes dsqmenu_v6.
DESIGN_LIBS["dsqmenu_v7"] = {36: ("libJit_level36_dsqmenu_v7.so", "7963e1ac4afd7972bd2b4ef943241d43a95664bc56315fac4ff5b4c9da20bcc1"),
                             37: ("libJit_level37_dsqmenu_v7.so", "9039edd9c097095c0af505e417f7e3340f523f112f761e35d767a0c94d7f7367"),
                             38: ("libJit_level38_dsqmenu_v7.so", "225d4951555564bfd8a0394882bcdfb59ca02c2654ca7bbd3d98490f19b5f04a")}
# big6_v1 (2026-12-05): Sony's HOME custom-key function on the A7 IV's movie custom keys (three key-type bytes of the custom-key table), so
# a movie key opens Sony's Big 6 Home Screen as on the FX2. Three sites, no code block. The libraries print the design's build id, which
# must be DESIGN_BUILD's.
DESIGN_LIBS["big6_v1"] = {36: ("libJit_level36_big6_v1.so", "b0d49c1dfa334db899fa297f0eb201ca9c8c08b9c89c629655a94e59dbb8cd4e"),
                          37: ("libJit_level37_big6_v1.so", "9a9fb4da235bb91a25652af56f7606af22dc623dc12a78559e5bce7a1f3038cd"),
                          38: ("libJit_level38_big6_v1.so", "7d08857346d214de656b9bb4389ddf09bb158e43121bcb46dac41648ef4491c8")}
# The build id each level 36/37/38 library of a design prints after its first line (designs from 2026-12-05 on). A library that ran and printed
# another id, or none, is not the one this runner pins: its result is reported as a problem.
DESIGN_BUILD = {
    "big6_v1": "bcbdef84076e24a286b90a3b19d6a50a",
    "extfmt_a7iv_v1": "8a07814869f4b38bddc2bf10ab79e801",
}
# ddxbase_a7iv_v1 (Issue #18, contrib/a7iv/ddxbase): open-gate dead/hot-pixel fix in cpapp-b.bin RAM.
# Atomic 2-step build: step 1 writes 39 Thumb-2 cave words into dead-zero .text tail 0xb10f40..0xb10fdc (ddxbase_a7iv_cave_v1);
# step 2 writes 1 single 4-byte-aligned commit word at 0x7d9ea4 -> b.w 0xb10f40 (ddxbase_a7iv_commit_v1) so open-gate
# 0x08c0/0x28c0/0x0880/0x2880 (rect_h > 3958) redirects its DDX lookup to Sony's full-sensor 0x8000 BASE list.
# Putback restores commit (level 17) FIRST, then zeroes cave (level 17).
# OFFLINE-EMULATED ONLY (21/21 Unicorn checks pass); NOT YET RUN ON PHYSICAL A7 IV HARDWARE (mechanism hardware-proven on ZV-E1 2.02).
DESIGN_LIBS["ddxbase_a7iv_cave_v1"] = {
    16: ("libJit_level16_ddxbase_a7iv_cave_v1.so", "1b5f515cf435ff90351c68b5032a13c20549d474ac4eff514395af5dd45e6e45"),
    17: ("libJit_level17_ddxbase_a7iv_cave_v1.so", "0995b6c83dbebcb3ff4a6b3ec2a8213738b89d1a4e8e5c80b21b667c777dca75"),
}
DESIGN_LIBS["ddxbase_a7iv_commit_v1"] = {
    16: ("libJit_level16_ddxbase_a7iv_commit_v1.so", "f8c422ca08a8d556ba5a3ae4b46a78e52cb57dfede71636afa18927e468cbb62"),
    17: ("libJit_level17_ddxbase_a7iv_commit_v1.so", "34154d50984f757ecec0520598fd7b54c9920b178e663a91fca141637133cd89"),
}
# ibisroll_a7iv_v1 (contrib/a7iv/ibisroll): 4-Axis Anamorphic IBIS Roll Lock (5 DMA words in cpapp-b.bin).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
DESIGN_LIBS["ibisroll_a7iv_v1"] = {
    16: ("libJit_level16_ibisroll_a7iv_v1.so", "09ad869b7951864827c4efc1a72d272836134c0e19bd95f7220834d23f9ab07e"),
    17: ("libJit_level17_ibisroll_a7iv_v1.so", "d6e59310e887056958bb327164541fb1a6d2ad7b3423dcf9c9bac5741f10d93b"),
}
# FX2-style AWB priority & third-party lens AF filter bypass (cpapp-b.bin volatile RAM only; OFFLINE-EMULATED ONLY).
DESIGN_LIBS["awbprio97_a7iv_v1"] = {
    16: ("libJit_level16_awbprio97_a7iv_v1.so", "31512e0f900df09a55db5748e3c61e407c98778bbeec3661013d1f8a6a8b44ab"),
    17: ("libJit_level17_awbprio97_a7iv_v1.so", "37df77007932093981d213e3fe6929e2fa42185601d346eef55a4bc2c297e8c0"),
}
DESIGN_LIBS["awbprio88_a7iv_v1"] = {
    16: ("libJit_level16_awbprio88_a7iv_v1.so", "837a79378cfdd17947ffd2338bf52251d90ba852e7ab0fc65de17c443a0f24b3"),
    17: ("libJit_level17_awbprio88_a7iv_v1.so", "01dfe9e78216525e0e061df332cb42d890aa6f84750177078845c8367a17601f"),
}
DESIGN_LIBS["lensaf_a7iv_v1"] = {
    16: ("libJit_level16_lensaf_a7iv_v1.so", "d9723a8d8caf3f37129ddceef85e91d2d76551e781f791b0bcb9e66c1c883078"),
    17: ("libJit_level17_lensaf_a7iv_v1.so", "3488080e03359a7f245630ec87259457f65139917d92d2931b4a36dea657b2dd"),
}
DESIGN_LIBS["lutck_a7iv_v1"] = {
    16: ("libJit_level16_lutck_a7iv_v1.so", "4df3b80eb905814ae5e7d51d1541026ffc3cca49daebee1393d494ceb097fec9"),
    17: ("libJit_level17_lutck_a7iv_v1.so", "8da0864a9730252212971fcb6769e9a24865a16491206044b8d638da4a5730b4"),
}
DESIGN_LIBS["histlvl_a7iv_v1"] = {
    16: ("libJit_level16_histlvl_a7iv_v1.so", "061a9793a1a5535cb25b13f602b46783405ed823b2a6a489fff855c8dab59f97"),
    17: ("libJit_level17_histlvl_a7iv_v1.so", "e8893a2c27486464c9f7697c8c2afbc67973b43934d9486102b82c045456f7a2"),
}
# og_rt300_a7iv_v1 (a7iv#40 fix): scoped MovieRemain::CalcRecordableTime bl hook in libmpr.so -> 100 B cave @ 0x2e9e44..0x2e9ea8.
# Returns 300,000 kbps for the 11 bumped 300 Mbps Open Gate profiles only; never pair with --rate100; mutually exclusive with og35k_mpr_av_a7iv_v1.
DESIGN_LIBS["og_rt300_a7iv_v1"] = {
    16: ("libJit_level16_og_rt300_a7iv_v1.so", "8729cccd9d1af97db102469ab6dfff58d9bb89c5cfa7c6ecbd83932a5f2b8ce7"),
    17: ("libJit_level17_og_rt300_a7iv_v1.so", "f1c886f05ab65bb9460df060d2284e64fbb75a6b53a1bcd1ef9bf88c955c44da"),
}
# lcddcal_a7iv_v1: LCD-only (r4==0) warm-d65 VPH P1 cal (132 B Thumb-2 stub @ 0xb10e60..0xb10ee4, 3 BL hooks; EVF stock).
# Mutually exclusive with hdmi32_pro (shared RX cave region); 0 overlap with ddxbase (0xb10f30).
DESIGN_LIBS["lcddcal_a7iv_v1"] = {
    16: ("libJit_level16_lcddcal_a7iv_v1.so", "7a02fd5b2d610cc4a767bee42456f054bbc255df20476abdc44e5d45e8d4320f"),
    17: ("libJit_level17_lcddcal_a7iv_v1.so", "fbf4df28ef37ce1bf2a5aa2951f89ce7d3bcbec21960995f9ce6ae4f1bdc56bf"),
}
# hfr_cp_a7iv_v1 / hfr_mpr_a7iv_v1 (Wave 28C hfr-fallback): CP cave 0xb10e5c (210/212 B) + libmpr.so cave 0x6e240 (400/400 B, DT_NEEDED=[]).
# Conflicts with maximapple.xml3x2, maximapple.hdmi32, and maximapple.lcd-display-cal. OFFLINE-EMULATED ONLY.
DESIGN_LIBS["hfr_cp_a7iv_v1"] = {
    16: ("libJit_level16_hfr_cp_a7iv_v1.so", "86f625882170090e10a6f92596b641b561fae91393c7901165c3dbb989e3c1e3"),
    17: ("libJit_level17_hfr_cp_a7iv_v1.so", "2735926e26cc1d4dc20b75d26f70e82df2cf38a6e5419847c07f5c2673269567"),
}
DESIGN_LIBS["hfr_mpr_a7iv_v1"] = {
    16: ("libJit_level16_hfr_mpr_a7iv_v1.so", "cb90cf1e280e6dbc1915da4266a06bc7b8feba035b15e7373989804b10dec3a6"),
    17: ("libJit_level17_hfr_mpr_a7iv_v1.so", "79e8ccb6b7d618f5d02e64f0fb90e2ce90b29ba6bf450c54e1018896f41ef513"),
}

# shutterangle3_a7iv_v1 (contrib/a7iv/shutterangle3): True Shutter Angle 3.0 in appFw.so
# (RX cave at 0x016d3000..0x016d3a40 in dead .rela.dyn ABS64 tail + 15 code hooks, RW state at 0x08f50000).
# Auto-syncs across File Format / Movie FPS / S&Q FPS, C1 toggles Angle <-> Time in Movie/S&Q S/M/Flex Tv manual,
# dual-plane angle OSD + FooterTouch. OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
DESIGN_LIBS["shutterangle3_a7iv_v1"] = {
    36: ("libJit_level36_shutterangle3_a7iv_v1.so", "c6232fb745f13cfbe7483b489fd8555da77fe18f168a0300b89dd90a84942dec"),
    37: ("libJit_level37_shutterangle3_a7iv_v1.so", "e09fa75397ab6a68c557a65dd84a805fb5c75e8f2ec870fbeaec78e906e3cae0"),
    38: ("libJit_level38_shutterangle3_a7iv_v1.so", "4a357fac5f4d5cc2475404e57cfe7968530acdb25fcb5d2fe5ef016b3f5b0d26"),
}

# Cine EI bundle (contrib/a7iv/cineei): bkclamp3_a7iv_v1 + ceiiso_a7iv_v1 + cineei2_a7iv_v1 in appFw.so RAM.
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
DESIGN_LIBS["bkclamp3_a7iv_v1"] = {
    36: ("libJit_level36_bkclamp3_a7iv_v1.so", "58f1a048cc6cd54fef8b699901c8e3fdd933c35dda26fc871c9e119586635d93"),
    37: ("libJit_level37_bkclamp3_a7iv_v1.so", "6f3d87b43cca9c9aa26706aa26e0757a437661e1fc6cbe9b03439df47a7c4997"),
    38: ("libJit_level38_bkclamp3_a7iv_v1.so", "ea969d330180bac4be67dc5554e68346660fd95b89d4dcdc82cc036c41f44d5e"),
}
DESIGN_LIBS["ceiiso_a7iv_v1"] = {
    36: ("libJit_level36_ceiiso_a7iv_v1.so", "9108f317daadfddb28ddd1ebfeb16a1d966dac42dfea1a85be531bc39ab41084"),
    37: ("libJit_level37_ceiiso_a7iv_v1.so", "a00b2c07bc90d2dc2fb701a040b6200d0eab1f57312f500f5d929065a0de28f5"),
    38: ("libJit_level38_ceiiso_a7iv_v1.so", "077657204b2d77390dd1542e5cf78d1bebb4d811a679a51e413937ca2fc185de"),
}
DESIGN_LIBS["cineei2_a7iv_v1"] = {
    36: ("libJit_level36_cineei2_a7iv_v1.so", "fe8a32713e4a065c8f277048d89d26973796bf689fe96fc17e3c31a247cc0754"),
    37: ("libJit_level37_cineei2_a7iv_v1.so", "b223a18499fbbc4a43e24dbd8471ebfc94bb3444758cc54bf00e492f0671fd24"),
    38: ("libJit_level38_cineei2_a7iv_v1.so", "06fe3c999f88ec8459863003e55ef7c736a07122f9381b486670e5cbf8b3fdd9"),
}

# ff4k60_58k50_a7iv (Wave 3.3, contrib/a7iv/ff4k60_58k50; OFFLINE-EMULATED ONLY):
# Uncropped FF 4K 60p/50p (0x5002) + 3.5K 60p/50p OG + 3.5K HD (0xA6/A7/A8) + 5.8K PAL 50p (0x0882, 0xA9/AA).
# Four atomic RAM-only steps:
#   1) ff4k60_58k50_a7iv_cave_v1   (levels 16/17): 15 dead UART shell RX caves + 16B .bss.bound in cpapp-b.bin
#   2) ff4k60_58k50_a7iv_commit_v1 (levels 16/17): 62 Thumb-2 hook/branch words in cpapp-b.bin (no BKID 0x00030072 NVRAM writes)
#   3) og35k_mpr_av_a7iv_v1        (levels 19/20): 17 av-cam.bin + 37 libmpr.so reloc/3456px words
#   4) extfmt_a7iv_v1              (levels 36/37/38): Extended Format UI in appFw.so (no sidecar flash writes)
DESIGN_LIBS["ff4k60_58k50_a7iv_cave_v1"] = {
    16: ("libJit_level16_ff4k60_58k50_a7iv_cave_v1.so", "530194512681d42715da521b7f3b95b50077bdd0f83f404c5a3c6f026bfaa362"),
    17: ("libJit_level17_ff4k60_58k50_a7iv_cave_v1.so", "9a8afd1dcd345cffc6b69aaddd9ca46256620a81d3af525a6d1eb631f1463f29"),
}
DESIGN_LIBS["ff4k60_58k50_a7iv_commit_v1"] = {
    16: ("libJit_level16_ff4k60_58k50_a7iv_commit_v1.so", "a3990ce0ab254e3ce402db5a3eebc249b84500cd45af9cffc34db0c89126ef03"),
    17: ("libJit_level17_ff4k60_58k50_a7iv_commit_v1.so", "a2d95a9e682c2bd739f3d310c538ce1031f5c7bc669c65b0c4f7e01a541bbc30"),
}
DESIGN_LIBS["og35k_mpr_av_a7iv_v1"] = {
    19: ("libJit_level19_og35k_mpr_av_a7iv_v1.so", "8d6d56d88601a22b93eca47d32815875c8c9a941c925b0ffe9c856684c64df41"),
    20: ("libJit_level20_og35k_mpr_av_a7iv_v1.so", "48afaa67d5a82630918041085b88b2474b0681ef98147385a33e796971486152"),
}
DESIGN_LIBS["extfmt_a7iv_v1"] = {
    36: ("libJit_level36_extfmt_a7iv_v1.so", "cd5ff7d28274376048599972f83b1ab88902de4ca06f378d40e9ee19e3958544"),
    37: ("libJit_level37_extfmt_a7iv_v1.so", "3a8a84103aa1c313b2e0b31ef450474a9bcd5cf0a4c553d3c302386e4640c5db"),
    38: ("libJit_level38_extfmt_a7iv_v1.so", "6b0edd1107e5c4db54ebbbf845aee94a67c261d71758224e7212232d4e4a07ae"),
}
LEVEL = 1
LIB = HERE / "helper" / LIBS[1][0]
LIB_SHA256 = LIBS[1][1]
AV_FILE = "0700_part_image/dev/nflasha3/av-cam.bin"
LM_FILE = "0700_part_image/dev/nflasha15/lib/libmpr.so"
APPFW_FILE = "0700_part_image/dev/nflasha15/lib/appFw.so"
VCD_FILE = "0700_part_image/dev/nflasha15/codec/vcd_firmware_imola2.bin"
CP_FILE = "0700_part_image/dev/nflasha8/cpapp-b.bin"
LIB_MAX = 65520                                    # the Erlla client's bound for one upload packet

KNOWN_PATH = b"../../usr/share/pmbp/DeviceInfo.xml"
KNOWN_FILE = "0700_part_image/dev/nflasha15/share/pmbp/DeviceInfo.xml"
LIB_PATH = b"/tmp/jiritsu/libJit.so"               # must come out as exactly this string, or the camera does not load it
RESULT_PATH = b"../../tmp_wbshd/readcheck_result.txt"
BUSY_PATH = b"../../tmp/jbusy"
PATHS = (KNOWN_PATH, LIB_PATH, RESULT_PATH, BUSY_PATH)

SET_FILE_PATH, GET_FILE2, SET_FILE2, FILE_DELETE2 = 0x400F, 0x4011, 0x4010, 0x4012     # as registered in libsencore.so's routing table
JIRITSU_MOUNT = 0x4002                             # @JIRITSU_MOUNT in libsencore.so: payload 00 00 creates/mounts /tmp/jiritsu, 00 01 unmounts/removes it
MOUNT_FORM, UNMOUNT_FORM = b"\x00\x00", b"\x00\x01"
ST_OK, ST_NO_MOUNT, ST_NO_FILE, ST_LOAD_FAILED, ST_BUSY, ST_REMOVE_FAILED = 0, 0x10000004, 0x10000006, 0x10000000, 0x10000011, 0x1000000B
STATUS_TEXT = {ST_OK: "ok", ST_NO_FILE: "no such file", ST_LOAD_FAILED: "written, but the camera could not load it",
               ST_BUSY: "refused: /tmp/jbusy exists", ST_REMOVE_FAILED: "remove failed", 0x1000000F: "refused: service partition full",
               ST_NO_MOUNT: "service partition did not mount", 0x10000005: "service partition did not unmount",
               0x10000008: "open for writing failed", 0x10000009: "short write",
               0x1000000D: "mount folder create failed", 0x1000000E: "mount folder remove failed",
               0x10000015: "no transfer buffer", 0x1000001C: "folder create failed", 0x10000201: "request refused as malformed"}


def library():
    data = LIB.read_bytes()
    if c.sha256(data) != LIB_SHA256 or not 0 < len(data) <= LIB_MAX:
        raise SystemExit("%s is not the pinned build (SHA-256 %s, %d bytes). Nothing was sent." % (LIB.name, c.sha256(data), len(data)))
    return data


def rules(lib):
    return {
        (c.PFUNC_ADJUST, 0x1001, SET_FILE_PATH): ("SET_FILE_PATH", lambda p: p[:1] == b"\x00" and p[1:] in PATHS),
        (c.PFUNC_ADJUST, 0x1001, GET_FILE2): ("GET_FILE2", lambda p: p == b"\x00\xff\x00"),
        (c.PFUNC_ADJUST, 0x1001, SET_FILE2): ("SET_FILE2", lambda p: p == b"\x00\xff\x00" + lib and c.sha256(p[3:]) == LIB_SHA256),
        (c.PFUNC_ADJUST, 0x1001, FILE_DELETE2): ("FILE_DELETE2", lambda p: p == b"\x00\xff"),
        (c.PFUNC_ADJUST, 0x1001, JIRITSU_MOUNT): ("JIRITSU_MOUNT", lambda p: p in (MOUNT_FORM, UNMOUNT_FORM)),
    }


GUARDS = []                                        # the guard of the current session is the last one
# Libraries of the calling kit, SHA-256 -> name. A session that is cut off after its write (camera restart, cable, Ctrl+C) leaves its library on
# the service partition, which is flash: it is still there after a cold boot, and every later step, having another library, refused to go on
# (an FX3 tester, 2026-11-26). A file whose hash is listed here is deleted and the run goes on. Empty (this script by itself): nothing changes.
KNOWN_LIBS = {}
# How a stopped run says to name a file that is none of the kit's (the FX3 kit's wording; c2_level_run sets its own).
REMOVE_HINT = "run the read-only check with --remove-library and that SHA-256"


class Guard(c.ServiceGuard):
    """CT1's guard plus the write and mount rules: writes only onto the library path and only once; mount only via 00 00 / 00 01, once per session."""

    def __init__(self, device, session, rule_list, lib):
        super().__init__(device, session, rule_list)
        self._big = len(lib) + 7
        self.writes = 0
        self.allow_result_delete = False
        self.mounted = False                                       # True once this session's JIRITSU_MOUNT (00 00) succeeded and has not been unmounted
        GUARDS.append(self)

    def _send(self, pFunc, data, _oData):
        if len(data) > 0x1000 and len(data) != self._big:
            raise c.GuardRefusal("a %d-byte service packet that is not the pinned library" % len(data))
        device = self._device
        header = struct.pack(c.SENSER_HEADER, len(data), pFunc, device._sequence, 0, 0, 0, 0)
        device.driver.write(header + bytes(data))                      # one write, as the Erlla client does it
        response, out = c.read_service_answer(device.driver, device._sequence, self.session.log)
        device._sequence += 1
        return response, out

    def send(self, pFunc, data, oData=None):
        name = c.classify_service_packet(pFunc, data, self.rules)      # raises before any write
        if name == "JIRITSU_MOUNT":
            form = bytes(data[4:])
            if form == MOUNT_FORM and self.mounted:
                raise c.GuardRefusal("a second JIRITSU_MOUNT in one session")
            if form == UNMOUNT_FORM and not self.mounted:
                raise c.GuardRefusal("JIRITSU_MOUNT unmount form when this session did not mount the service partition")
            if form == UNMOUNT_FORM:
                self.mounted = False                                   # one unmount attempt, ok or not: never repeated
            response, out = super().send(pFunc, data, oData)
            status = struct.unpack_from("<I", out)[0] if len(out) >= 4 else None
            if form == MOUNT_FORM and response == 0 and status == ST_OK:
                self.mounted = True
            return response, out
        if name == "FILE_DELETE2" and self._path_set == RESULT_PATH and self.allow_result_delete:
            self.allow_result_delete = False                           # one delete of the result file, after its content was checked (--clear-result)
            return super().send(pFunc, data, oData)
        if name in ("SET_FILE2", "FILE_DELETE2") and self._path_set != LIB_PATH:
            raise c.GuardRefusal("%s when the path selected just before is not %s" % (name, LIB_PATH.decode()))
        if name == "SET_FILE2":
            if self.writes:
                raise c.GuardRefusal("a second file write in one session")
            self.writes += 1
        return super().send(pFunc, data, oData)


def service_session(session, inner, body, lib):
    """As CT1's service_session, with this test's guard. The stop request is always sent."""
    from pmca.usb.sony import SonySenserAuthDevice, SonySenserCamera, SonySenserDevice
    driver = c.GuardedDriver(inner, session, "senser")
    session.results["service_usb_id"] = "%04x:%04x" % driver.getId()
    auth = SonySenserAuthDevice(driver)
    session.say("Authenticating")
    auth.start()
    try:
        auth.authenticate()
        device = SonySenserDevice(driver)
        guard = Guard(device, session, rules(lib), lib)
        camera = SonySenserCamera(device)
        try:
            body(camera)
        finally:
            release_service_partition(session, camera, guard)
    finally:
        auth.stop()
        session.say("Stop request sent")


# ------------------------------------------------------------ the steps

def text(status):
    return "no status" if status is None else "0x%08x (%s)" % (status, STATUS_TEXT.get(status, "not a status this script knows"))


def command(camera, code, payload):
    """One service command: (status, data after the status). A guard refusal passes through untouched."""
    answer = camera._sendAdjustControlPacket(0x1001, code, payload)
    if len(answer) < 4:
        return None, b""
    return struct.unpack_from("<I", answer)[0], answer[4:]


def select(camera, path):
    status, _ = command(camera, SET_FILE_PATH, b"\x00" + path)
    if status not in (None, ST_OK):                 # CT1's simulated camera gives no status here; the real one gives 0
        raise c.StopTest("selecting %s: status %s" % (path.decode(), text(status)))


def mount_service_partition(session, camera):
    """Lazy mount on 0x10000004: send @JIRITSU_MOUNT (00 00) once so /tmp/jiritsu is created and mounted, then let the session retry."""
    session.say("The service partition is not mounted (status 0x10000004). Sending JIRITSU_MOUNT (mount), then reading again.")
    try:
        status, _ = command(camera, JIRITSU_MOUNT, MOUNT_FORM)
    except c.StopTest:
        raise
    except Exception as exc:
        session.results["jiritsu_mount"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
        raise c.StopTest("JIRITSU_MOUNT (mount) got no answer (%s); nothing else is sent" % exc)
    session.results["jiritsu_mount"] = {"status": status}
    if status != ST_OK:
        raise c.StopTest("JIRITSU_MOUNT (mount): status %s; nothing else is sent" % text(status))
    session.say("JIRITSU_MOUNT: status %s" % text(status))


def release_service_partition(session, camera, guard):
    """Unmount what this session mounted. Never raises: the session's own result is what matters."""
    if not guard.mounted:
        return
    try:
        status, _ = command(camera, JIRITSU_MOUNT, UNMOUNT_FORM)
        session.results.setdefault("jiritsu_mount", {})["unmount_status"] = status
        session.say("JIRITSU_MOUNT (unmount): status %s" % text(status))
    except Exception as exc:
        session.results.setdefault("jiritsu_mount", {})["unmount_error"] = "%s: %s" % (type(exc).__name__, exc)
        session.say("JIRITSU_MOUNT (unmount) got no answer (%s); the service partition may stay mounted until the camera is switched off" % exc)


def read_known(session, camera, path):
    """read() for the first read of a session (DeviceInfo.xml): if the camera reports 0x10000004, mount once and read again."""
    select(camera, path)
    status, data = command(camera, GET_FILE2, b"\x00\xff\x00")
    if status == ST_NO_MOUNT:
        mount_service_partition(session, camera)
        return read(camera, path)
    if status == ST_OK:
        return True, data
    if status == ST_NO_FILE:
        return False, b""
    raise c.StopTest("reading %s: status %s" % (path.decode(), text(status)))


def read(camera, path):
    """(True, content) if the file is there, (False, b'') if the camera says it is not; anything else stops."""
    select(camera, path)
    status, data = command(camera, GET_FILE2, b"\x00\xff\x00")
    if status == ST_OK:
        return True, data
    if status == ST_NO_FILE:
        return False, b""
    raise c.StopTest("reading %s: status %s" % (path.decode(), text(status)))


def known_answer(session, camera):
    want = (c.EXTRACTED / KNOWN_FILE).read_bytes()
    there, data = read_known(session, camera, KNOWN_PATH)
    if not there:
        raise c.StopTest("DeviceInfo.xml does not match the 6.02 file (the camera returned no file); nothing else is sent")
    if data != want:
        raise c.StopTest("DeviceInfo.xml does not match the 6.02 file (the camera returned %d bytes, SHA-256 %s; the 6.02 file has %d); nothing else is sent"
                         % (len(data), c.sha256(data)[:16], len(want)))
    session.say("Known-answer read: DeviceInfo.xml equals the 6.02 file")


def remove(session, camera, out):
    """Delete the library and confirm. Never raises for a camera answer: the outcome is recorded and said aloud."""
    out["remove_status"] = out["library_on_camera_after"] = None
    try:
        select(camera, LIB_PATH)
        out["remove_status"], _ = command(camera, FILE_DELETE2, b"\x00\xff")
        session.say("Remove request: status %s" % text(out["remove_status"]))
    except c.GuardRefusal:
        raise
    except Exception as exc:
        out["remove_error"] = "%s: %s" % (type(exc).__name__, exc)
        session.say("Remove request got no answer (%s)" % out["remove_error"])
    try:
        out["library_on_camera_after"] = read(camera, LIB_PATH)[0]
    except c.GuardRefusal:
        raise
    except Exception as exc:
        out["confirm_error"] = "%s: %s" % (type(exc).__name__, exc)
    if out["library_on_camera_after"] is False:
        session.say("Confirmed: /tmp/jiritsu/libJit.so is not on the camera")
    else:
        session.say("!! THE LIBRARY MAY STILL BE ON THE SERVICE PARTITION (/tmp/jiritsu/libJit.so). It is not loaded again by itself "
                    "(F409: only with /tmp/jmode set). Cold boot the camera, then run this script with --remove-only.")


def remove_leftover(session, camera, out, data):
    """Delete a library an earlier session left behind (its hash is in KNOWN_LIBS) and confirm; stops if it is still there."""
    sha = c.sha256(data)
    session.say("A library from an earlier session is still on the service partition: %s (%d bytes, SHA-256 %s...)." % (KNOWN_LIBS[sha], len(data), sha[:16]))
    session.say("That session was cut off before it could delete it. It is not loaded again by itself. Deleting it now.")
    left = {}
    remove(session, camera, left)
    gone = left.get("library_on_camera_after") is False
    out["leftover_removed"] = {"sha256": sha, "name": KNOWN_LIBS[sha], "bytes": len(data), "remove_status": left.get("remove_status"), "gone": gone}
    if not gone:
        raise c.StopTest("the library an earlier session left on the service partition (%s) could not be deleted (%s). Nothing was written."
                         % (KNOWN_LIBS[sha], text(left.get("remove_status"))))


def check_result(data):
    """Facts about a result file without its content (the content stays in camera_private)."""
    facts = {"bytes": len(data), "sha256": c.sha256(data)}
    head = re.match(rb"readcheck 1 level %d\neuid (\d+)\n" % LEVEL, data)
    done = re.search(rb"== done, bytes written before this line: (\d+)\n\Z", data)
    facts["header_ok"] = bool(head)
    facts["euid"] = int(head.group(1)) if head else None
    facts["complete"] = bool(done) and int(done.group(1)) == done.start(1)
    facts["sections"] = [m.group(1).decode() + " " + m.group(2).decode() for m in re.finditer(rb"^== (file|dir) (\S+)$", data, re.M)]
    facts["problems"] = len(re.findall(rb"^!! ", data, re.M))
    if LEVEL == 9:
        k = re.search(rb"^== klog raw (\d+) bytes follow\n", data, re.M)
        klog = data[k.end():k.end() + int(k.group(1))] if k else b""
        logpart = data.split(b"== level 9:", 1)[1].split(b"== klog raw", 1)[0] if b"== level 9:" in data else b""
        facts["level9"] = {"log_entries": [m.decode("latin1") for m in re.findall(rb"^== file \S*/log/(\S+)$", logpart, re.M)],
                           "log_folder_error": [m.decode() for m in re.findall(rb"^== dir \S*/log\n(!! .*)$", logpart, re.M)],
                           "klog_bytes": len(klog), "klog_sha256": c.sha256(klog), "klog_nonzero": sum(1 for b in klog if b),
                           "klog_problems": [m.decode() for m in re.findall(rb"^!! (?:mmap of the kernel log buffer|/dev/mem open failed).*$", data, re.M)]}
        facts["_klog"] = klog
    if LEVEL == 31:
        spans, blobs = [], {}
        for m in re.finditer(rb"^== span (\d+) block (\d+) (.+?) phys 0x([0-9a-f]{16})( raw (\d+) bytes follow\n)?", data, re.M):
            k, blk, what, phys = int(m.group(1)), int(m.group(2)), m.group(3).decode("latin1"), int(m.group(4), 16)
            blob = data[m.end():m.end() + int(m.group(6))] if m.group(5) else b""
            ok_end = bool(m.group(5)) and data[m.end() + len(blob):m.end() + len(blob) + 13] == b"\n== span end\n"
            spans.append({"span": k, "block": hex(blk), "what": what, "phys": hex(phys), "bytes": len(blob), "complete": ok_end,
                          "nonzero_bytes": sum(1 for b in blob if b), "distinct_u16": len(set(blob[i:i + 2] for i in range(0, min(len(blob), 8192), 2))),
                          "sha256": c.sha256(blob)})
            if blob:
                blobs["span_%02d_%x_%x" % (k, blk, phys)] = blob
        v = re.search(rb"^== level 31 verdict: (.*)$", data, re.M)
        facts["level31"] = {"spans": spans, "verdict": v.group(1).decode("latin1") if v else None}
        facts["_spans"] = blobs
    if LEVEL == 32:
        part = data.split(b"== level 32:", 1)[1] if b"== level 32:" in data else b""
        looks = {}
        for m in re.finditer(rb"^(guard: slot 1 [YC] head|before: slot 0 [YC] head|after: slot 0 [YC] head) phys (0x[0-9a-f]{16}) (\d+) bytes: "
                             rb"(?:(\d+) samples, spare bits set in (\d+), (\d+) distinct values; first 32 bytes ([0-9a-f]{64})|(!! mmap failed))$", part, re.M):
            looks[m.group(1).decode()] = ({"phys": m.group(2).decode(), "samples": int(m.group(4)), "spare_set": int(m.group(5)), "distinct": int(m.group(6)),
                                           "head": m.group(7).decode()} if m.group(4) else {"phys": m.group(2).decode(), "error": "mmap failed"})
        writes = [{"plane": m.group(1).decode(), "phys": m.group(2).decode(), "bytes": int(m.group(3)), "sum": m.group(4).decode() if m.group(4) else None,
                   "as_expected": m.group(5) == b"as expected"}
                  for m in re.finditer(rb"^write ([YC]) plane phys (0x[0-9a-f]{16}) (\d+) bytes(?:, read back: sum (0x[0-9a-f]{16}) (as expected|DIFFERS)|: !! mmap failed.*)", part, re.M)]
        v = re.search(rb"^== level 32 verdict: (.*)$", part, re.M)
        verdict = v.group(1).decode("latin1") if v else None
        done = bool(verdict) and verdict.startswith("WRITTEN: picture slot 0 holds the fixture")
        facts["level32"] = {"looks": looks, "writes": writes, "verdict": verdict, "done": done,
                            "refused": [] if done else [verdict or "no verdict line"]}
    if LEVEL == 40:
        part = data.split(b"== level 40:", 1)[1] if b"== level 40:" in data else b""
        looks = {}
        for m in re.finditer(rb"^(guard: slot 1 [YC] head|before: slot 0 [YC] head) phys (0x[0-9a-f]{16}) (\d+) bytes: "
                             rb"(?:(\d+) samples, spare bits set in (\d+), (\d+) distinct values|(!! mmap failed))$", part, re.M):
            looks[m.group(1).decode()] = ({"phys": m.group(2).decode(), "samples": int(m.group(4)), "spare_set": int(m.group(5)), "distinct": int(m.group(6))}
                                          if m.group(4) else {"phys": m.group(2).decode(), "error": "mmap failed"})
        lh = re.search(rb"^log head phys (0x[0-9a-f]{16}): (.*)$", part, re.M)
        task = re.search(rb"^producer task (\d+) started \(clone flags 0x500, run (0x[0-9a-f]{16})\)$", part, re.M)
        st = re.search(rb"^after (\d+) ms the log says: state ([A-Z ]+), task (-?\d+), base image (\d+) us, first whole picture (\d+) us, bytes (\d+), "
                       rb"reason (\d+), signal (\d+)$", part, re.M)
        v = re.search(rb"^== level 40 verdict: (.*)$", part, re.M)
        verdict = v.group(1).decode("latin1") if v else None
        started = bool(verdict) and verdict.startswith("STARTED: the producer runs")
        facts["level40"] = {"looks": looks, "log_head": lh.group(2).decode("latin1") if lh else None,
                            "mapped": b"the log read-write: yes\n" in part, "code_ok": b"code image written and read back: as built\n" in part,
                            "task": int(task.group(1)) if task else None, "run": task.group(2).decode() if task else None,
                            "state": ({"waited_ms": int(st.group(1)), "state": st.group(2).decode().strip(), "task": int(st.group(3)), "init_us": int(st.group(4)),
                                       "first_write_us": int(st.group(5)), "bytes": int(st.group(6)), "reason": int(st.group(7)), "signal": int(st.group(8))} if st else None),
                            "verdict": verdict, "started": started, "done": started, "refused": [] if started else [verdict or "no verdict line"]}
    if LEVEL == 10:
        logs = {}
        for name in (b"kprint", b"boottime"):
            k = re.search(rb"^== cp log " + name + rb" raw (\d+) bytes follow\n", data, re.M)
            logs[name.decode()] = data[k.end():k.end() + int(k.group(1))] if k else b""
        kp = logs["kprint"]
        magic = len(kp) >= 16 and struct.unpack_from("<I", kp, 0)[0] == 0x4B4C4F47
        used = struct.unpack_from("<I", kp, 4)[0] if magic else None
        txt = kp[16:16 + used] if magic and used is not None and used <= len(kp) - 16 else b""
        facts["level10"] = {"kprint_bytes": len(kp), "kprint_header_ok": magic, "kprint_used": used, "kprint_flag": struct.unpack_from("<I", kp, 8)[0] if magic else None,
                            "kprint_lines": txt.count(b"\n"), "kept_after_restart": b"Detect & keep kprint log" in txt, "initialised": b"Initialize kprint log" in txt,
                            "boottime_bytes": len(logs["boottime"]), "boottime_nonzero": sum(1 for b in logs["boottime"] if b),
                            "complete": b"\nlevel 10 complete\n" in data, "released": data.count(b"\nbuffer released\n"),
                            "problems": [m.decode() for m in re.findall(rb"^!! .*$", data.split(b"== level 10:", 1)[1] if b"== level 10:" in data else b"", re.M)]}
        facts["_cp_logs"] = logs
    if LEVEL == 12:
        sys.path.insert(0, str(HERE.parent.parent / "build"))
        import dmm_dump
        ranges = dmm_dump.parse_result(data)
        part = data.split(b"== level 12:", 1)[1] if b"== level 12:" in data else b""
        dec = dmm_dump.decode(ranges) if "globals" in ranges else {"problems": ["the page of pointers was not copied"]}
        w, cl = dec.get("workspace") or {}, dec.get("command_log") or {}
        facts["level12"] = {"complete": b"\nlevel 12 complete\n" in data, "released": data.count(b"\nbuffer released\n"),
                            "problems": [m.decode() for m in re.findall(rb"^!! .*$", re.sub(rb"== cp range \w+ at 0x[0-9a-f]{8} raw (\d+) bytes follow\n(?s:.*?)\n== cp range end\n", b"", part), re.M)],
                            "ranges": {n: {"address": "0x%08x" % a, "bytes": len(b), "sha256": c.sha256(b)} for n, (a, b) in ranges.items()},
                            "pointers": dec.get("pointers"),
                            "unit_records_equal_to_the_file": (dec.get("unit_records") or {}).get("equal_to_the_file"),
                            "unit_records_that_differ": (dec.get("unit_records") or {}).get("records_that_differ"),
                            "group_records_equal_to_the_file": (dec.get("group_records") or {}).get("equal_to_the_file"),
                            "scene": w.get("scene"), "unit_objects_live": w.get("unit_objects_live"), "unit_objects_in_use": w.get("unit_objects_in_use"),
                            "in_use_by_memory_id": w.get("in_use_by_memory_id"), "layouts_in_force": w.get("layouts_in_force"), "parents_0x6fa": w.get("parents_0x6fa"),
                            "units_of_layout_0x89": w.get("units_of_layout_0x89"), "write_buffer_change_would_take_effect": w.get("write_buffer_change_would_take_effect"),
                            "command_log": {k: cl.get(k) for k in ("tag_before_it", "entries_used", "requests", "opens_by_memory_id")} if cl else None,
                            "write_buffers": dec.get("write_buffers"), "movie_tables": dec.get("movie_tables"),
                            "decode_problems": dec.get("problems"), "report": dmm_dump.report(dec).split("\n")}
        facts["_cp_ranges"], facts["_dmm_decoded"] = ranges, dec
    if LEVEL == 15:
        sys.path.insert(0, str(HERE.parent.parent / "build"))
        import dmm_dump
        import out_state
        ranges = dmm_dump.parse_result(data)                        # the same '== cp range' sections as level 12 writes
        part = data.split(b"== level 15:", 1)[1] if b"== level 15:" in data else b""
        dec = out_state.decode(ranges)
        facts["level15"] = {"complete": b"\nlevel 15 complete\n" in data, "released": data.count(b"\nbuffer released\n"),
                            "problems": [m.decode() for m in re.findall(rb"^!! .*$", re.sub(rb"== cp range \w+ at 0x[0-9a-f]{8} raw (\d+) bytes follow\n(?s:.*?)\n== cp range end\n", b"", part), re.M)],
                            "ranges": {n: {"address": "0x%08x" % a, "bytes": len(b), "sha256": c.sha256(b)} for n, (a, b) in ranges.items()},
                            **{k: dec.get(k) for k in ("window", "resize_reference_window", "output_size", "drive_mode_id", "output_records", "for_a_3840x2560_picture",
                                                       "resize_result", "resize_working_values", "resize_settings", "drive_parameter_copy", "id_table")},
                            "saved_copy_equal": dec.get("output_records") == dec.get("output_records_saved_copy"),
                            "decode_problems": dec.get("problems"), "report": out_state.report(dec).split("\n")}
        facts["_out_ranges"], facts["_out_decoded"] = ranges, dec
    if LEVEL == 21:
        sys.path.insert(0, str(HERE.parent.parent / "build"))
        import rdc_state
        ranges = rdc_state.parse_result(data)
        part = data.split(b"== level 21:", 1)[1] if b"== level 21:" in data else b""
        dec = rdc_state.decode(ranges)
        facts["level21"] = {"complete": b"\nlevel 21 complete\n" in data, "released": data.count(b"\nbuffer released\n"),
                            "problems": [m.decode() for m in re.findall(rb"^!! .*$", re.sub(rb"== cp range \w+ at 0x[0-9a-f]{8} raw (\d+) bytes follow\n(?s:.*?)\n== cp range end\n", b"", part), re.M)],
                            "ranges": {n: {"address": "0x%08x" % a, "bytes": len(b), "sha256": c.sha256(b)} for n, (a, b) in ranges.items()},
                            "drive_mode_id": dec.get("drive_mode_id"), "output_size": dec.get("output_size"), "ports": dec.get("ports"),
                            "decode_problems": dec.get("problems"), "report": rdc_state.report(dec).split("\n")}
        facts["_out_ranges"], facts["_out_decoded"] = ranges, dec
    if LEVEL == 28:
        sys.path.insert(0, str(HERE.parent.parent / "build"))
        import frame_state
        ranges = frame_state.parse_result(data)
        part = data.split(b"== level 28:", 1)[1] if b"== level 28:" in data else b""
        dec = frame_state.decode(ranges)
        facts["level28"] = {"complete": b"\nlevel 28 complete\n" in data, "released": data.count(b"\nbuffer released\n"),
                            "problems": [m.decode() for m in re.findall(rb"^!! .*$", re.sub(rb"== cp range \w+ at 0x[0-9a-f]{8} raw (\d+) bytes follow\n(?s:.*?)\n== cp range end\n", b"", part), re.M)],
                            "ranges": {n: {"address": "0x%08x" % a, "bytes": len(b), "sha256": c.sha256(b)} for n, (a, b) in ranges.items()},
                            **{k: dec.get(k) for k in ("index", "layout_now", "tracking_now", "frames_now", "afwindow_now", "tables_16x9_rear_panel",
                                                       "tracking_check_now", "vdf_fit_word", "vdf_letterbox_words")},
                            "frames_with_a_frame": len(dec.get("frames_with_a_frame") or []),
                            "decode_problems": dec.get("problems"), "report": frame_state.report(dec).split("\n")}
        facts["_out_ranges"], facts["_out_decoded"] = ranges, dec
    if LEVEL == 33:
        sys.path.insert(0, str(HERE.parent.parent / "build"))
        import tone_state
        ranges = tone_state.parse_result(data)
        part = data.split(b"== level 33:", 1)[1] if b"== level 33:" in data else b""
        dec = tone_state.decode(ranges)
        facts["level33"] = {"complete": b"\nlevel 33 complete\n" in data, "released": data.count(b"\nbuffer released\n"),
                            "problems": [m.decode() for m in re.findall(rb"^!! .*$", re.sub(rb"== cp range \w+ at 0x[0-9a-f]{8} raw (\d+) bytes follow\n(?s:.*?)\n== cp range end\n", b"", part), re.M)],
                            "ranges": {n: {"address": "0x%08x" % a, "bytes": len(b), "sha256": c.sha256(b)} for n, (a, b) in ranges.items()},
                            **{k: dec.get(k) for k in ("drive_mode_id", "output_size", "inputs", "memory_equals_file", "differences_from_file",
                                                       "external_table_words", "colour_matrix")},
                            "contexts": {k: {f: v[f] for f in v if f not in ("outputs", "inputs")} for k, v in (dec.get("contexts") or {}).items()},
                            "decode_problems": dec.get("problems"), "report": tone_state.report(dec).split("\n")}
        facts["_out_ranges"], facts["_out_decoded"] = ranges, dec
    if LEVEL == 34:
        sys.path.insert(0, str(HERE.parent.parent / "build"))
        import nrs_state
        ranges = nrs_state.parse_result(data)
        part = data.split(b"== level 34:", 1)[1] if b"== level 34:" in data else b""
        dec = nrs_state.decode(ranges)
        facts["level34"] = {"complete": b"\nlevel 34 complete\n" in data, "released": data.count(b"\nbuffer released\n"),
                            "problems": [m.decode() for m in re.findall(rb"^!! .*$", re.sub(rb"== cp range \w+ at 0x[0-9a-f]{8} raw (\d+) bytes follow\n(?s:.*?)\n== cp range end\n", b"", part), re.M)],
                            "ranges": {n: {"address": "0x%08x" % a, "bytes": len(b), "sha256": c.sha256(b)} for n, (a, b) in ranges.items()},
                            **{k: dec.get(k) for k in ("drive_mode_id", "output_size", "spatial_switch", "developer_flags", "temporal_override_0x143ca55",
                                                       "aux", "last_computed_buffer", "apply_uses_buffer", "tables_loaded", "tables_sha256",
                                                       "thresholds_of_row", "debug_copies_present")},
                            "buffers": [{k: v for k, v in b.items() if k != "block_hex"} for b in dec.get("buffers", [])],
                            "decode_problems": dec.get("problems"), "report": nrs_state.report(dec).split("\n")}
        facts["_out_ranges"], facts["_out_decoded"] = ranges, dec
    if LEVEL == 35:
        sys.path.insert(0, str(HERE.parent.parent / "build"))
        import disp_state
        ranges = disp_state.parse_result(data)
        part = data.split(b"== level 35:", 1)[1] if b"== level 35:" in data else b""
        dec = disp_state.decode(ranges)
        facts["level35"] = {"complete": b"\nlevel 35 complete\n" in data, "released": data.count(b"\nbuffer released\n"),
                            "problems": [m.decode() for m in re.findall(rb"^!! .*$", re.sub(rb"== cp range \w+ at 0x[0-9a-f]{8} raw (\d+) bytes follow\n(?s:.*?)\n== cp range end\n", b"", part), re.M)],
                            "ranges": {n: {"address": "0x%08x" % a, "bytes": len(b), "sha256": c.sha256(b)} for n, (a, b) in ranges.items()},
                            **{k: dec.get(k) for k in ("drive_mode_id", "output_size", "bytes", "all_zero_ranges")},
                            "decode_problems": dec.get("problems"), "report": disp_state.report(dec).split("\n")}
        facts["_out_ranges"], facts["_out_decoded"] = ranges, dec
    if LEVEL in (13, 14):
        head = re.search(rb"^== level 1[34]: (apply|put back) the four memory-manager words of (\S+)$", data, re.M)
        part = data[head.start():] if head else b""
        ptr = re.search(rb"^workspace 0x([0-9a-f]{8}), unit objects 0x([0-9a-f]{8})$", part, re.M)
        facts["level1314"] = {"verb": head.group(1).decode() if head else None, "design": head.group(2).decode() if head else None,
                              "workspace": "0x" + ptr.group(1).decode() if ptr else None, "unit_objects": "0x" + ptr.group(2).decode() if ptr else None,
                              "checks_passed": b"\nchecks passed: no unit of the present division exists" in part,
                              "as_expected": len(re.findall(rb"^site 0x[0-9a-f]{8}: as expected$", part, re.M)),
                              "already": len(re.findall(rb"^site 0x[0-9a-f]{8}: already holds the target bytes$", part, re.M)),
                              "written": len(re.findall(rb"^site 0x[0-9a-f]{8}: written and read back$", part, re.M)),
                              "done": b"\nDONE: all four sites hold the target bytes (" in part, "nothing_to_do": b"\nNOTHING TO DO: " in part,
                              "undone": b"\nNOT DONE: a step failed; every site this run touched was put back\n" in part,
                              "undo_incomplete": b"UNDO INCOMPLETE" in part, "released": part.count(b"\nbuffer released\n"),
                              "refused": [m.decode() for m in re.findall(rb"^(!! .*; nothing is written)$", part, re.M)],
                              "problems": [m.decode() for m in re.findall(rb"^(?:site|undo) 0x[0-9a-f]{8}: (!! .*)$|^(!! .*)$", part, re.M) for m in m if m]}
    if LEVEL in (16, 17):
        head = re.search(rb"^== level 1[67]: (apply|put back) the words of (\S+)$", data, re.M)
        part = data[head.start():] if head else b""
        facts["level1617"] = {"verb": head.group(1).decode() if head else None, "design": head.group(2).decode() if head else None,
                              "checks_passed": b"\nchecks passed: the bytes beside the sites are as expected\n" in part,
                              "as_expected": len(re.findall(rb"^site 0x[0-9a-f]{8}: as expected$", part, re.M)),
                              "already": len(re.findall(rb"^site 0x[0-9a-f]{8}: already holds the target bytes$", part, re.M)),
                              "written": len(re.findall(rb"^site 0x[0-9a-f]{8}: written and read back$", part, re.M)),
                              "done": b"\nDONE: every site holds the target bytes (" in part, "nothing_to_do": b"\nNOTHING TO DO: " in part,
                              "undone": b"\nNOT DONE: a step failed; every site this run touched was put back\n" in part,
                              "undo_incomplete": b"UNDO INCOMPLETE" in part, "released": part.count(b"\nbuffer released\n"),
                              "refused": [m.decode() for m in re.findall(rb"^(!! .*; nothing is written)$", part, re.M)],
                              "problems": [m.decode() for m in re.findall(rb"^(?:site|undo) 0x[0-9a-f]{8}: (!! .*)$|^(!! .*)$", part, re.M) for m in m if m]}
    if LEVEL == 27:
        part = data.split(b"== level 27:", 1)[1] if b"== level 27:" in data else b""
        verdict = re.search(rb"^== level 27 verdict: (.*)$", part, re.M)
        word = re.search(rb"^avcam word (0x[0-9a-f]{8}) count (0x[0-9a-f]{8})$", part, re.M)
        before = re.search(rb"^before: scu (0x[0-9a-f]{8}) gates (0x[0-9a-f]{8}) reset (0x[0-9a-f]{8})$", part, re.M)
        after = re.search(rb"^after: scu (0x[0-9a-f]{8}) gates (0x[0-9a-f]{8}) reset (0x[0-9a-f]{8}) \((.*)\)$", part, re.M)
        ran = re.search(rb"^ran for (\d+) ms$", part, re.M)
        rel0 = re.search(rb"^vcd \+0x80 before release (0x[0-9a-f]{8})$", part, re.M)
        rel1 = re.search(rb"^vcd \+0x80 at the end (0x[0-9a-f]{8})$", part, re.M)
        names = ("magic", "version", "cpu", "rounds", "count_last", "prid", "config", "status_at_reset", "dram_window", "count_entry")

        names_v2 = {0: ("magic", "version", "cpu", "rounds", "count_latest", "timer_at_entry", "timer_ticks_1x_loop_uncached",
                        "timer_ticks_64x_loop_cached", "timer_at_mbp_release", "timer_latest"),
                    1: ("magic", "version", "cpu", "rounds", "count_latest", "timer_at_entry", "count_after_test_write", "dram_window",
                        "prid", "timer_latest")}

        def rec(h):
            b = bytes.fromhex(h.decode())
            w = struct.unpack("<10I", b[:40])
            if w[1] == 6 and w[2] == 0:                        # hello_v6 (SPU): progress, exception, tries, last outcome, flags
                r = {"magic": b[:4].decode("latin1"), "version": "0x%08x" % w[1], "cpu": "0x%08x" % w[2], "rounds": "0x%08x" % w[3],
                     "progress": "0x%08x" % w[4], "tries_started": w[7], "last_outcome": "0x%08x" % w[8], "flags": "0x%08x" % w[9]}
                if (w[9] >> 16) == 0x444F:
                    r["done"] = {"block_setup": bool(w[9] & 1), "guards": bool(w[9] & 2), "all_tries_clean": bool(w[9] & 4), "end": bool(w[9] & 8)}
                if (w[4] >> 16) == 0x5052 and not (w[9] & 8):
                    st = (w[4] >> 12) & 0xF
                    r["stopped_in"] = {0: "start", 1: "block set-up", 2: "patterns", 3: "guards", 4: "FMC programme", 5: "core programme",
                                       6: "waiting for the core", 7: "waiting for the FMC", 8: "canaries and copy", 9: "end"}.get(st, "?")
                    r["stopped_at_try_row"] = [(w[4] >> 8) & 0xF, w[4] & 0xFF]
                elif (w[4] >> 16) == 0x4558:
                    r["exception"] = {"vector": "0x%03x" % (w[4] & 0xFFFF), "epc": "0x%08x" % w[5], "cause": "0x%08x" % w[6]}
                return r
            if w[1] == 6:
                return {"magic": b[:4].decode("latin1"), "version": "0x%08x" % w[1], "cpu": "0x%08x" % w[2], "rounds": "0x%08x" % w[3]}
            if w[1] == 5 and w[2] == 0:                        # hello_v5 (SPU): progress, exception, differences, pass time, flags
                r = {"magic": b[:4].decode("latin1"), "version": "0x%08x" % w[1], "cpu": "0x%08x" % w[2], "rounds": "0x%08x" % w[3],
                     "progress": "0x%08x" % w[4], "words_differing_pass1_pass2": w[7], "pass1_ticks": w[8], "flags": "0x%08x" % w[9]}
                if (w[9] >> 16) == 0x444F:
                    r["done"] = {"block_setup": bool(w[9] & 1), "pass1": bool(w[9] & 2), "pass2": bool(w[9] & 4), "compare": bool(w[9] & 8)}
                if (w[4] >> 16) == 0x5052 and not (w[9] & 8):
                    st = (w[4] >> 12) & 0xF
                    r["stopped_in"] = {0: "start", 1: "block set-up", 2: "pass 1", 3: "the 10 ms wait", 4: "pass 2", 5: "compare"}.get(st, "?")
                    if st in (2, 4):
                        sys.path.insert(0, str(HERE.parent.parent / "modding" / "vcd_hello"))
                        import v5_regs
                        k = w[4] & 0xFFF
                        r["stopped_before_reading"] = v5_regs.name_of(k) if k < v5_regs.N else "index %d" % k
                elif (w[4] >> 16) == 0x4558:
                    r["exception"] = {"vector": "0x%03x" % (w[4] & 0xFFFF), "epc": "0x%08x" % w[5], "cause": "0x%08x" % w[6]}
                return r
            if w[1] == 5:                                      # hello_v5 (MBPs): they stay held, so normally all zero
                return {"magic": b[:4].decode("latin1"), "version": "0x%08x" % w[1], "cpu": "0x%08x" % w[2], "rounds": "0x%08x" % w[3]}
            if w[1] == 4:                                      # hello_v4: test times in timer ticks, then the flag word
                r = {"magic": b[:4].decode("latin1"), "version": "0x%08x" % w[1], "cpu": "0x%08x" % w[2], "rounds": "0x%08x" % w[3],
                     "t1_write_1MB": w[4], "t2_read_1MB": w[5], "t3_copy_512KB": w[6], "t4_uncached_read_64KB": w[7], "t5_read_1MB_together": w[8],
                     "flags": "0x%08x" % w[9]}
                if (w[9] >> 16) == 0x444F:
                    r["checks"] = {"t2_sum": bool(w[9] & 1), "t3_copy": bool(w[9] & 2), "t4_sum": bool(w[9] & 4), "t5_sum": bool(w[9] & 8), "t5_on_go": bool(w[9] & 16)}
                elif (w[9] >> 16) == 0x5052:
                    r["stopped_in"] = {1: "T1", 2: "T2", 3: "T3", 4: "T4", 5: "T5", 6: "block set-up", 7: "MBP release", 8: "waiting for ready/go", 0: "start"}.get((w[9] >> 8) & 0xFF, "?")
                elif (w[9] >> 16) == 0x4558:
                    r["exception"] = {"vector": "0x%03x" % (w[9] & 0xFFFF), "epc": "0x%08x" % w[8], "cause": "0x%08x" % w[4]}
                tick = 1 / 1.6825e6                                # seconds per codec-timer tick (F787)
                mbps = lambda nbytes, t: round(nbytes / (t * tick) / 1e6, 1) if t else None
                r["MB_per_s"] = {"write": mbps(1 << 20, w[4]), "read": mbps(1 << 20, w[5]), "copy_moved": mbps(1 << 19, w[6]),
                                 "uncached_read": mbps(1 << 16, w[7]), "read_together": mbps(1 << 20, w[8])}
                return r
            nm = names if w[1] not in (2, 3) else names_v2[0 if w[2] == 0 else 1]   # hello_v2/v3 records (version 2, 3) have their own layout
            r = {"magic": b[:4].decode("latin1"), **{n: "0x%08x" % v for n, v in zip(nm[1:], w[1:])}}
            if w[1] == 3 and (w[9] >> 16) == 0x5052:          # hello_v3: the SPU stopped while setting up; the word says before which store
                r["progress"] = {1: "block set-up, before store %d of 12" % (w[9] & 0xFF), 2: "MBP release, before store %d of 6" % (w[9] & 0xFF),
                                 3: "after the MBP release"}.get((w[9] >> 8) & 0xFF, "0x%08x" % w[9])
            if w[1] == 3 and (w[9] >> 16) == 0x4558:          # an exception: vector, EPC, Cause
                r["exception"] = {"vector": "0x%03x" % (w[9] & 0xFFFF), "epc": "0x%08x" % w[8], "cause": "0x%08x" % w[4]}
            return r
        recs = {}
        for tag, cpu, h in re.findall(rb"^rec ([abc]) (\d) ([0-9a-f]{80})$", part, re.M):
            recs.setdefault(tag.decode(), {})[int(cpu)] = rec(h)
        stores = re.findall(rb"^  st (0x[0-9a-f]{8}) (0x[0-9a-f]{8}) rb (0x[0-9a-f]{8})$", part, re.M)
        rate = None
        if ran and "a" in recs and "b" in recs and 0 in recs["b"] and recs["b"][0].get("version") in ("0x00000002", "0x00000003"):
            rate = {}
            ms = int(ran.group(1))
            for cpu in sorted(recs["b"]):
                rb_, ra_ = recs["b"][cpu], recs["a"].get(cpu, {})
                if not rb_.get("magic", "").strip("\x00"):
                    continue
                t1, c1 = int(rb_["timer_latest"], 16), int(rb_["count_latest"], 16)
                t0 = int(ra_["timer_latest"], 16) if ra_.get("magic", "").strip("\x00") else int(rb_["timer_at_entry"], 16)
                c0 = int(ra_["count_latest"], 16) if ra_.get("magic", "").strip("\x00") else 0
                dt, dc = (t1 - t0) & 0xFFFFFFFF, (c1 - c0) & 0xFFFFFFFF
                rate[cpu] = {"timer_delta": dt, "count_delta": dc, "count_per_timer_tick": round(dc / dt, 4) if dt else None}
            if 0 in rate and recs["a"].get(0, {}).get("magic") == "HELO":
                rate["timer_ticks_per_ms_approx"] = round(rate[0]["timer_delta"] / max(1, ms - 50), 1)   # snapshots at about 50 and `ms`
            u, c64 = int(recs["b"][0]["timer_ticks_1x_loop_uncached"], 16), int(recs["b"][0]["timer_ticks_64x_loop_cached"], 16)
            rate["cached_speedup"] = round(64 * u / c64, 1) if c64 else None
        elif "b" in recs and 0 in recs["b"] and recs["b"][0].get("version") == "0x00000004":
            # hello_v4: bandwidth per CPU, and all three reading together (T5): 3 MB over the longest of the three times
            rate = {cpu: r["MB_per_s"] for cpu, r in sorted(recs["b"].items()) if "MB_per_s" in r}
            t5 = [r["t5_read_1MB_together"] for r in recs["b"].values() if r.get("t5_read_1MB_together")]
            if len(t5) == 3:
                rate["read_together_all_three_MB_per_s"] = round(3 * (1 << 20) / (max(t5) / 1.6825e6) / 1e6, 1)
        elif ran and "a" in recs and "b" in recs and 0 in recs["a"] and 0 in recs["b"] and "count_last" in recs["b"][0]:
            dc = (int(recs["b"][0]["count_last"], 16) - int(recs["a"][0]["count_last"], 16)) & 0xFFFFFFFF
            rate = {"spu_count_delta_a_to_b": dc, "note": "the stub stores Count once per round; the delta over the ~250 ms between snapshots, against the main processor's ms clock, gives the Count rate (MIPS Count runs at the CPU clock or half of it)"}
        regs5 = job6 = None
        rows = re.findall(rb"^dump 0x([0-9a-f]{8}) ([0-9a-f]{128})$", part, re.M)
        if rows and bytes.fromhex(rows[0][1].decode())[:4] == b"JOB6":   # hello_v6: the job's tries and outputs
            sys.path.insert(0, str(HERE.parent.parent / "modding" / "vcd_hello"))
            import emu_v6
            dmp = b"".join(bytes.fromhex(h.decode()) for _, h in rows)
            job6 = emu_v6.parse_dump(dmp)
            for t in job6["per_try"]:
                t["outcome_meaning"] = [m for b, m in __import__("v6_job").OUTCOME_BITS.items() if t["outcome"] & b]
                for k in ("status_028_before", "status_028_after", "fmc_010_after", "fmc_2000_after"):
                    t[k] = "0x%08x" % t[k]
            job6["outputs_hex"] = {i: dmp[0x100 + i * 0x300:0x100 + i * 0x300 + 0x300].hex() for i in range(len(job6["per_try"]))}
            rows = []
        if rows:                                               # hello_v5: the register dump, named from v5_regs.py
            sys.path.insert(0, str(HERE.parent.parent / "modding" / "vcd_hello"))
            import v5_regs
            dmp = b"".join(bytes.fromhex(h.decode()) for _, h in rows)
            dw = struct.unpack("<%dI" % (len(dmp) // 4), dmp)
            hdr = dw[:4]
            valid = len(dw) >= 4 + 2 * v5_regs.N and hdr[0] == v5_regs.DUMP_MAGIC and hdr[1] == 5 and hdr[2] == v5_regs.N
            passes = hdr[3] if valid else 0
            p1 = dw[4:4 + v5_regs.N] if valid and passes >= 1 else ()
            p2 = dw[4 + v5_regs.N:4 + 2 * v5_regs.N] if valid and passes >= 2 else ()
            regs5 = {"header_ok": valid, "passes": passes,
                     "pass1": {v5_regs.name_of(i): "0x%08x" % v for i, v in enumerate(p1)},
                     "changed_between_passes": {v5_regs.name_of(i): ["0x%08x" % p1[i], "0x%08x" % p2[i]] for i in range(len(p2)) if p1[i] != p2[i]},
                     "fmc_idle": {b: (not (p1[v5_regs.OFFS.index(0x4010) + b * v5_regs.N_BLOCK] & 1)) for b in (0, 1)} if p1 else None,
                     "all_ones_words": sum(1 for v in p1 if v == 0xFFFFFFFF), "zero_words": sum(1 for v in p1 if v == 0)}
        facts["level27"] = {"verdict": verdict.group(1).decode() if verdict else None, "registers": regs5, "job": job6,
                            "avcam_word": word.group(1).decode() if word else None, "count": word.group(2).decode() if word else None,
                            "before": [x.decode() for x in before.groups()] if before else None,
                            "after": [x.decode() for x in after.groups()] if after else None,
                            "stores": len(stores), "plus_0x80_before_release": rel0.group(1).decode() if rel0 else None,
                            "plus_0x80_at_the_end": rel1.group(1).decode() if rel1 else None,
                            "ran_ms": int(ran.group(1)) if ran else None, "records": recs, "rate": rate,
                            "restored": b"\nrestored: the stubs hold the stock bytes and the record area is zero, in both views\n" in part,
                            "problems": [m.decode() for m in re.findall(rb"^.*!! .*$", part, re.M)]}
    if LEVEL == 26:
        part = data.split(b"== level 26:", 1)[1] if b"== level 26:" in data else b""
        verdict = re.search(rb"^== level 26 verdict: (.*)$", part, re.M)
        word = re.search(rb"^avcam 0xffffffc001b61268 = (0x[0-9a-f]{8})$", part, re.M)
        scu = re.search(rb"^scu 0xf1388070 = (0x[0-9a-f]{8})", part, re.M)
        base = re.search(rb"^program area at physical (0x[0-9a-f]+)$", part, re.M)
        prog = {int(m[0], 16): bytes.fromhex(m[1].decode()) for m in re.findall(rb"^prog \+(0x[0-9a-f]{8}) \d+ [^\n]*? ([0-9a-f]+)$", part, re.M)}
        stock = (c.EXTRACTED / VCD_FILE).read_bytes()
        same = lambda off: (prog[off] == stock[off:off + len(prog[off])]) if off in prog else None
        rec = prog.get(0x13f0000)
        facts["level26"] = {"verdict": verdict.group(1).decode() if verdict else None, "avcam_word": word.group(1).decode() if word else None,
                            "scu_0x70": scu.group(1).decode() if scu else None, "program_area_physical": base.group(1).decode() if base else None,
                            "spu_stub_is_stock": same(0x0), "spu_code_is_stock": same(0x9000), "mbp0_stub_is_stock": same(0xa6a000), "mbp1_stub_is_stock": same(0xa6d000),
                            "log_head": prog[0x1300000].hex() if 0x1300000 in prog else None,
                            "record_area_all_zero": (not any(rec)) if rec is not None else None,
                            "record_area_nonzero_bytes": sum(1 for b in rec if b) if rec is not None else None,
                            "problems": [m.decode() for m in re.findall(rb"^.*!! .*$", part, re.M)]}
    if LEVEL == 22:
        part = data.split(b"== level 22:", 1)[1] if b"== level 22:" in data else b""
        num = lambda m: int(m, 16)
        verdict = re.search(rb"^== level 22 verdict: (.*)$", part, re.M)
        regs = {m[0].decode(): num(m[1]) for m in re.findall(rb"^vcd (0x[0-9a-f]{8}) = (0x[0-9a-f]{8})$", part, re.M)}
        prog = {m[0].decode(): bytes.fromhex(m[2].decode()) for m in re.findall(rb"^prog \+(0x[0-9a-f]{8}) (\d+) [^\n]*? ([0-9a-f]+)$", part, re.M)}
        scu = re.search(rb"^scu 0xf1388070 = (0x[0-9a-f]{8})$", part, re.M)
        after = re.search(rb"^scu after = (0x[0-9a-f]{8})", part, re.M)
        base = re.search(rb"^program area at physical (0x[0-9a-f]+)$", part, re.M)
        stock = (c.EXTRACTED / VCD_FILE).read_bytes()
        head, rec = prog.get("0x00000000"), prog.get("0x013f0000")
        facts["level22"] = {"verdict": verdict.group(1).decode() if verdict else None,
                            "scu_0x70": "0x%08x" % num(scu.group(1)) if scu else None, "scu_after": "0x%08x" % num(after.group(1)) if after else None,
                            "clocked": b"gate: the codec is clocked" in part,
                            "pbl": {m[0].decode(): "0x%08x" % num(m[1]) for m in re.findall(rb"^pbl (0x[0-9a-f]{8}) = (0x[0-9a-f]{8})$", part, re.M)},
                            "avcam": {m[0].decode(): m[1].decode() for m in re.findall(rb"^avcam (0x[0-9a-f]{16}) = (0x[0-9a-f]+)$", part, re.M)},
                            "vcd": {k: "0x%08x" % v for k, v in regs.items()},
                            "program_area_physical": base.group(1).decode() if base else None,
                            "program_head_is_stock": head == stock[:0x40] if head is not None else None,
                            "spu_code_is_stock": prog.get("0x00009000") == stock[0x9000:0x9020] if "0x00009000" in prog else None,
                            "record_area_all_zero": (not any(rec)) if rec is not None else None,
                            "log_head": prog["0x01300000"].hex() if "0x01300000" in prog else None,
                            "problems": [m.decode() for m in re.findall(rb"^!! .*$", part, re.M)]}
    if LEVEL == 18:
        head = re.search(rb"^== level 18: the encoder-side sites of (\S+), read-only$", data, re.M)
        part = data[head.start():] if head else b""
        verdict = re.search(rb"^== level 18 verdict: (READY|APPLIED|NOT READY): ", part, re.M)
        lines = re.findall(rb"^  (av|lm|ld) (\d+) (site|guard) (0x[0-9a-f]+) (\d+) (SAME|DIFFERS|STOCK|TARGET|OTHER) ([0-9a-f]*)$", part, re.M)
        tally = lambda tag: {w.lower(): sum(1 for l in lines if l[0] == tag and l[5] == w.encode()) for w in ("SAME", "DIFFERS", "STOCK", "TARGET", "OTHER")}
        where = re.search(rb"^(?:libmpr|appFw)\.so mapped at (0x[0-9a-f]+)-(0x[0-9a-f]+) (\S+), (\d+) entries$", part, re.M)
        facts["level18"] = {"design": head.group(1).decode() if head else None, "verdict": verdict.group(1).decode() if verdict else None,
                            "av_cam": tally(b"av"), "libmpr": tally(b"lm"),
                            "data_segment": tally(b"ld") if b"\nappFw.so data segment, " in part else None,     # MP_LD designs (dsqmenu_v1)
                            "libmpr_mapping": {"start": where.group(1).decode(), "end": where.group(2).decode(), "permissions": where.group(3).decode()} if where else None,
                            "not_stock": [b" ".join(l).decode() for l in lines if l[5] in (b"DIFFERS", b"TARGET", b"OTHER")],
                            "problems": [m.decode().strip() for m in re.findall(rb"^.*!! .*$", part, re.M)]}
    if LEVEL in (36, 37, 38):
        head = re.search(rb"^== level (?:36|37|38): (check \(read-only\)|apply|put back) the sites of (\S+) in (\S+)$", data, re.M)
        part = data[head.start():] if head else b""
        ents = re.findall(rb"^  (seg0|data) (site|guard) (0x[0-9a-f]+) (\d+) (SAME|DIFFERS|STOCK|TARGET|OTHER) ([0-9a-f]*)$", part, re.M)
        ptrs = re.findall(rb"^  ptr (0x[0-9a-f]+) (0x[0-9a-f]+) (STOCK|TARGET \(the block\)|OTHER)$", part, re.M)
        trees = re.findall(rb"^  tree (0x[0-9a-f]+) key (\d+) node (0x[0-9a-f]+) value (-?\d+) (STOCK|TARGET|OTHER)$", part, re.M)
        labels = re.findall(rb"^  seg0 label (0x[0-9a-f]+) (\d+) (FILE|RUNTIME|OTHER) ([0-9a-f]*)$", part, re.M)
        blk = re.search(rb"^block (?:in place|made) at (0x[0-9a-f]+)(?:, data (0x[0-9a-f]+): staged (\d+) gets (\d+) commits (\d+) last (\d+)"
                        rb"(?: label (\d+) id (0x[0-9a-f]+))?)?", part, re.M)
        where = re.search(rb"^(\S+) mapped at (0x[0-9a-f]+)-(0x[0-9a-f]+) (\S+)$", part, re.M)
        verdict = re.search(rb"^== level 36 verdict: (READY|APPLIED|PARTLY APPLIED|NOT READY): ", part, re.M)
        build = re.search(rb"^build ([0-9a-f]{32})$", part, re.M)
        tally = lambda kind: {w.lower(): sum(1 for e in ents if e[1] == kind and e[4] == w.encode()) for w in (("STOCK", "TARGET", "OTHER") if kind == b"site" else ("SAME", "DIFFERS"))}
        facts["level3638"] = {"verb": head.group(1).decode() if head else None, "design": head.group(2).decode() if head else None,
                              "library": head.group(3).decode() if head else None,
                              "mapping": {"start": where.group(2).decode(), "end": where.group(3).decode(), "permissions": where.group(4).decode()} if where else None,
                              "sites": tally(b"site"), "guards": tally(b"guard"),
                              "pointers": {w: sum(1 for q in ptrs if q[2].startswith(w.upper().encode())) for w in ("stock", "target", "other")},
                              "trees": [{"container": c.decode(), "key": int(k), "node": n.decode(), "value": int(v), "state": s.decode()} for c, k, n, v, s in trees],
                              "labels": {w.lower(): sum(1 for q in labels if q[2] == w.encode()) for w in ("FILE", "RUNTIME", "OTHER")},
                              "block": ({"at": blk.group(1).decode(), "data": blk.group(2).decode() if blk.group(2) else None,
                                         "counters": [int(blk.group(k)) for k in (3, 4, 5, 6)] if blk.group(2) else None,
                                         "label": int(blk.group(7)) if blk.group(7) else None, "label_id": blk.group(8).decode() if blk.group(8) else None}
                                        if blk else None),
                              "block_made": b"\nblock made at " in part,
                              "verdict": verdict.group(1).decode() if verdict else None,
                              "checks_passed": b"\nchecks passed: every guard is as in the file, " in part,
                              "written": len(re.findall(rb"^(?:seg0 site|seg0 label|data site|ptr|tree node) 0x[0-9a-f]+: written and read back$", part, re.M)),
                              "done": b"\nDONE: every site holds the target bytes (" in part, "nothing_to_do": b"\nNOTHING TO DO: " in part,
                              "undone": b"\nNOT DONE: a step failed; every site this run touched was put back\n" in part,
                              "undo_incomplete": b"UNDO INCOMPLETE" in part,
                              "put_back_by_the_undo": len(re.findall(rb"^undo .*: put back$", part, re.M)),
                              "refused": [m.decode() for m in re.findall(rb"^(!! .*(?:nothing is written|see the lines above))$", part, re.M)],
                              "not_stock": [b" ".join(e).decode() for e in ents if e[4] in (b"DIFFERS", b"TARGET", b"OTHER")]
                                           + [b" ".join(q).decode() for q in ptrs if not q[2].startswith(b"STOCK")]
                                           + ["label " + b" ".join(q).decode() for q in labels if q[2] != b"FILE"],
                              "problems": [m.decode().strip() for m in re.findall(rb"^.*!! .*$", part, re.M)],
                              "build": build.group(1).decode() if build else None}
        want_build = DESIGN_BUILD.get(facts["level3638"]["design"] or "")
        if want_build and facts["level3638"]["build"] != want_build:
            facts["level3638"]["problems"].append("the library reports build %s, not %s: it is not the library this kit pins"
                                                  % (facts["level3638"]["build"] or "(none)", want_build))
    if LEVEL == 23:
        head = re.search(rb"^== level 23: the codec firmware sites of (\S+), read-only$", data, re.M)
        part = data[head.start():] if head else b""
        verdict = re.search(rb"^== level 23 verdict: (READY|APPLIED|NOT FOUND|NOT READY|NOTHING READ)", part, re.M)
        facts["level23"] = {"design": head.group(1).decode() if head else None, "verdict": verdict.group(1).decode() if verdict else None,
                            "copies_at": [m.decode() for m in re.findall(rb"^copy \d+ at physical (0x[0-9a-f]+)$", part, re.M)],
                            "found": [m.decode() for m in re.findall(rb"^copy found at physical (.*)$", part, re.M)],
                            "sites": {w.lower().decode(): len(re.findall(rb"^  copy \d+ site 0x[0-9a-f]+ 4 " + w + rb" ", part, re.M)) for w in (b"STOCK", b"TARGET", b"OTHER")},
                            "guards": {"same": len(re.findall(rb" SAME$", part, re.M)), "differs": len(re.findall(rb" DIFFERS ", part, re.M))},
                            "problems": [m.decode() for m in re.findall(rb"^.*!! .*$", part, re.M)]}
    if LEVEL in (24, 25):
        head = re.search(rb"^== level (?:24|25): (apply|put back) the codec firmware sites of (\S+)$", data, re.M)
        part = data[head.start():] if head else b""
        count = lambda text: len(re.findall(rb"^copy \d+ site 0x[0-9a-f]+: " + text + rb"$", part, re.M))
        facts["level2425"] = {"verb": head.group(1).decode() if head else None, "design": head.group(2).decode() if head else None,
                              "copies_at": [m.decode() for m in re.findall(rb"^copy \d+ at physical (0x[0-9a-f]+)$", part, re.M)],
                              "checks_passed": b"\nchecks passed: in every copy " in part,
                              "as_expected": count(b"as expected"), "already": count(b"already holds the target bytes"), "written": count(b"written and read back"),
                              "done": b"\nDONE: every site of every copy holds the target bytes (" in part, "nothing_to_do": b"\nNOTHING TO DO: " in part,
                              "undone": b"\nNOT DONE: a step failed; every site this run touched was put back\n" in part,
                              "undo_incomplete": b"UNDO INCOMPLETE" in part,
                              "refused": [m.decode() for m in re.findall(rb"^(!! .*; nothing is written)$", part, re.M)],
                              "problems": [m.decode() for m in re.findall(rb"^(!! .*)$", part, re.M)]}
    if LEVEL in (19, 20):
        head = re.search(rb"^== level (?:19|20): (apply|put back) the main-processor sites of (\S+)$", data, re.M)
        part = data[head.start():] if head else b""
        where = re.search(rb"^av-cam.bin at physical (0x[0-9a-f]+), (\d+) entries; (?:libmpr|appFw)\.so mapped at (0x[0-9a-f]+)-(0x[0-9a-f]+) (\S+), (\d+) entries$", part, re.M)
        count = lambda tag, text: len(re.findall(rb"^" + tag + rb" site 0x[0-9a-f]+: " + text + rb"$", part, re.M))
        facts["level1920"] = {"verb": head.group(1).decode() if head else None, "design": head.group(2).decode() if head else None,
                              "libmpr_mapping": {"start": where.group(3).decode(), "end": where.group(4).decode(), "permissions": where.group(5).decode()} if where else None,
                              "checks_passed": b"\nchecks passed: every guard is as in the file, " in part,
                              "as_expected": {"av_cam": count(b"av", b"as expected"), "libmpr": count(b"lm", b"as expected")},
                              "already": {"av_cam": count(b"av", b"already holds the target bytes"), "libmpr": count(b"lm", b"already holds the target bytes")},
                              "written": {"av_cam": count(b"av", b"written and read back"), "libmpr": count(b"lm", b"written and read back")},
                              "done": b"\nDONE: every site holds the target bytes (" in part, "nothing_to_do": b"\nNOTHING TO DO: " in part,
                              "undone": b"\nNOT DONE: a step failed; every site this run touched was put back\n" in part,
                              "undo_incomplete": b"UNDO INCOMPLETE" in part,
                              "data_segment": {"as_expected": count(b"ld", b"as expected"), "already": count(b"ld", b"already holds the target bytes"),
                                               "written": count(b"ld", b"written and read back")},                                     # MP_LD designs (dsqmenu_v1)
                              "put_back_by_the_undo": len(re.findall(rb"^undo (?:av|lm|ld) site 0x[0-9a-f]+: put back$", part, re.M)),
                              "refused": [m.decode() for m in re.findall(rb"^(!! .*; nothing is written)$", part, re.M)],
                              "problems": [m.decode() for m in re.findall(rb"^(!! .*)$", part, re.M)]}
    if LEVEL == 8:
        part = data.split(b"== level 8:", 1)[1] if b"== level 8:" in data else b""
        state = {a.decode(): h.decode() for a, h in re.findall(rb"^state 0x([0-9a-f]{8})\n  [^\n]*\n  ([0-9a-f]+)$", part, re.M)}
        w = struct.unpack("<8H", bytes.fromhex(state["011d1194"])) if "011d1194" in state else None
        m = struct.unpack("<2H2I", bytes.fromhex(state["011d11ac"])[:12]) if "011d11ac" in state else None
        facts["level8"] = {"record": (re.findall(rb"^stored record, its \d+ bytes: (\w+)$", part, re.M) or [b"not reported"])[0].decode(),
                           "sites": {k: len(re.findall(rb"^site 0x[0-9a-f]{8}\n  " + k.encode() + rb"$", part, re.M)) for k in ("stock", "changed", "OTHER")},
                           "state": state, "complete": b"\nlevel 8 complete\n" in data,
                           "window": None if not w else {"readout": w[0:2], "crop_start": w[2:4], "crop": w[4:6], "front_end": w[6:8]},
                           "size_source": None if not m else list(m[0:2]), "drive_mode_id": None if not m else "0x%x" % m[2]}
        if "0145091c" in state and len(state["0145091c"]) >= 40:
            # the resize result (F680): input size, then the window the second scaler takes from it, start and size as whole part and 12-bit fraction
            r = struct.unpack("<10H", bytes.fromhex(state["0145091c"])[:20])
            facts["level8"]["second_scaler"] = {"input": list(r[0:2]), "start": [round(r[2] + r[6] / 4096, 3), round(r[3] + r[7] / 4096, 3)],
                                                "size": [round(r[4] + r[8] / 4096, 3), round(r[5] + r[9] / 4096, 3)],
                                                "takes_every_row": r[3] == 0 and r[5] == r[1] - 1}
        if "01033c40" in state:
            sh = bytes.fromhex(state["01033c40"])
            vals = {r: sh[o] for o, r, _, _ in SHADOW} if len(sh) == 0x440 else {}
            facts["level8"]["sensor_shadow"] = vals
            facts["level8"]["sensor_mode"] = ("not read" if not vals else "2 (full height)" if all(vals[r] == m2 for _, r, _, m2 in SHADOW)
                                              else "16 (stock full-frame 4K)" if all(vals[r] == m16 for _, r, m16, _ in SHADOW)
                                              else "neither: register 0x01 = %d" % vals["0x01"])
    if LEVEL in (5, 6):
        # 2026-11-26: the Super 35 designs (og35sq_v1, og35n_v1) are MULTI_REC builds with 10 + 1 sites: "stored record 0x... length 348: mode 0x821",
        # "DONE: all 11 sites". Every earlier A7 IV design has 14 and the single-record line; both forms are read.
        facts["level56"] = {"record_at": [m.decode() for m in re.findall(rb"^stored record (?:of mode 0x8[0-9a-f]{2} at )?0x([0-9a-f]{8}) ", data, re.M)],
                            "as_expected": len(re.findall(rb"^site 0x[0-9a-f]{8} length \d+: as expected$", data, re.M)),
                            "already": len(re.findall(rb"^site 0x[0-9a-f]{8} length \d+: already holds the target bytes$", data, re.M)),
                            "written": len(re.findall(rb"^site 0x[0-9a-f]{8} length \d+: written and read back$", data, re.M)),
                            "done": re.search(rb"\nDONE: all (?:14|11) sites hold the target bytes \(", data) is not None, "nothing_to_do": b"\nNOTHING TO DO: " in data,
                            "undone": b"\nNOT DONE: a step failed; every site this run touched was put back\n" in data,
                            "undo_incomplete": b"UNDO INCOMPLETE" in data, "released": data.count(b"\nbuffer released\n"),
                            "problems": [m.decode() for m in re.findall(rb"^(?:site|undo) 0x[0-9a-f]{8} length \d+: (!! .*)$|^(!! (?:buffer|the stored record|a stored record|UNDO|mmap of the buffer|/dev/mem open failed).*)$", data, re.M) for m in m if m]}
    if LEVEL == 7:
        import json
        ref = json.loads(RECORDS.read_text(encoding="utf8"))
        recs = re.findall(rb"^mode id 0x([0-9a-f]{8})\n  index (\d+)\n  record at 0x([0-9a-f]{8})\n  record: ([0-9a-f]{696})$", data, re.M)
        one = lambda pat: (re.findall(pat, data, re.M) or [b""])[0].decode()
        l7 = facts["level7"] = {"flags": one(rb"^frame-rate family flags, current then requested: ([0-9a-f]{4})$"),
                                "control_object": one(rb"^control object at (0x[0-9a-f]{8})$"), "drvparam_object": one(rb"^drive-parameter object at (0x[0-9a-f]{8})$"),
                                "modes": one(rb"^modes (\d+)$"), "mode_ids_at": one(rb"^mode id list at (0x[0-9a-f]{8})$"), "records_at": one(rb"^records at (0x[0-9a-f]{8})$"),
                                "records": {}, "complete": b"\nlevel 7 complete\n" in data, "released": data.count(b"\nbuffer released\n"),
                                "problems": [m.decode() for m in re.findall(rb"^!! (?:buffer|address|transfer|not a usable|the object|mmap of the buffer|/dev/mem open failed).*$", data, re.M)]}
        for mid, idx, at, hexrec in recs:
            row = l7["records"]["0x%x" % int(mid, 16)] = {"index": int(idx), "address": "0x" + at.decode(), "record": hexrec.decode()}
            if int(mid, 16) == 0x8C0:
                got = bytes.fromhex(row["record"])
                for name in ("stock", "design"):
                    want = bytes.fromhex(ref[name + "_record_10"])
                    row["bytes_different_from_emulated_" + name] = sum(1 for x, y in zip(got, want) if x != y)
    if LEVEL == 4:
        facts["level4"] = {"buffer": [m.decode() for m in re.findall(rb"^buffer physical (0x[0-9a-f]+) handle \d+$", data, re.M)],
                           "steps": [int(m) for m in re.findall(rb"^step (\d):", data, re.M)],
                           "first16": [m.decode() for m in re.findall(rb"^  test line, first 16 bytes ([0-9a-f]{32})$", data, re.M)],
                           "page_zero_before": b"\n  the padding is all zeros, as in the update file\n" in data,
                           "write_seen": b"\n  WRITE SEEN: " in data,
                           "restored": b"\n  RESTORED: the whole page is as it was first read\n" in data,
                           "released": data.count(b"\nbuffer released\n"),
                           "problems": [m.decode() for m in re.findall(rb"^!! (?:buffer|read transfer|read-back|write transfer|restore|WRITE|PAGE|the padding|nothing|mmap of the buffer|/dev/mem open failed).*$", data, re.M)]}
    if LEVEL == 3:
        facts["level3"] = {"buffer": [m.decode() for m in re.findall(rb"^buffer physical (0x[0-9a-f]+) handle \d+$", data, re.M)],
                           "pages": [m.decode() for m in re.findall(rb"^page (\S+) address 0x[0-9a-f]+$", data, re.M)],
                           "cells": [(a.decode(), v.decode()) for a, v in re.findall(rb"^cell address (0x[0-9a-f]+)\n  bytes ([0-9a-f]+)  ", data, re.M)],
                           "same": len(re.findall(rb"  SAME as the update file$", data, re.M)),
                           "differs": len(re.findall(rb"  DIFFERS from the update file$", data, re.M)),
                           "released": data.count(b"\nbuffer released\n"),
                           "stopped": [m.decode() for m in re.findall(rb"^!! (?:buffer|transfer|mmap of the buffer|stopping level 3|/dev/mem open failed).*$", data, re.M)]}
        facts["level3"]["released"] = facts["level3"]["released"] or int(any("buffer address" in t for t in facts["level3"]["stopped"]))   # that path releases without the closing line
    if LEVEL == 2:
        facts["level2"] = {"regions": [m.decode() for m in re.findall(rb"^region (\S+) length \d+$", data, re.M)],
                           "same": len(re.findall(rb"  SAME as the update file$", data, re.M)),
                           "differs": len(re.findall(rb"  DIFFERS from the update file$", data, re.M)),
                           "stopped": [m.decode() for m in re.findall(rb"^!! (?:mmap failed|/dev/mem open failed).*$", data, re.M)]}
    return facts


def body_run(session, camera, lib):
    out = session.results["ct6"] = {"library_bytes": len(lib), "library_sha256": LIB_SHA256, "library_sent": False}
    known_answer(session, camera)
    there, data = read(camera, LIB_PATH)
    if there and c.sha256(data) in KNOWN_LIBS:      # left by an earlier session of this kit: delete it, then go on
        remove_leftover(session, camera, out, data)
        there = False
    if there:
        ours = c.sha256(data) == LIB_SHA256
        raise c.StopTest("a libJit.so is already on the service partition (%d bytes, %s). Nothing was written. %s"
                         % (len(data), "it is this script's library from an earlier run" if ours else "it is NOT this script's library",
                            "Use --remove-only." if ours else "It is left alone." if not KNOWN_LIBS else
                            "It is none of this kit's libraries (SHA-256 %s) and is left alone. To delete it, %s."
                            % (c.sha256(data), REMOVE_HINT)))
    there, old = read(camera, RESULT_PATH)
    if there and CLEAR_SHA and c.sha256(old) == CLEAR_SHA:          # --clear-result: it is a result already saved here; delete it and go on
        session.say("An earlier result is on the RAM disk and is the one already saved here (%d bytes). Deleting it." % len(old))
        GUARDS[-1].allow_result_delete = True
        select(camera, RESULT_PATH)
        out["clear_status"], _ = command(camera, FILE_DELETE2, b"\x00\xff")
        there = read(camera, RESULT_PATH)[0]
        session.say("Delete request: status %s; result file now %s" % (text(out["clear_status"]), "STILL THERE" if there else "gone"))
    if there:
        raise c.StopTest("a result file is already on the RAM disk; the helper would do nothing. Cold boot the camera first, or pass --clear-result "
                         "with the SHA-256 of that result if it is one already saved here. Nothing was written.")
    if read(camera, BUSY_PATH)[0]:
        raise c.StopTest("/tmp/jbusy exists; the camera would refuse the library. Nothing was written.")
    session.say("Checks passed: no library, no result, not busy")

    select(camera, LIB_PATH)                        # a failure here stops with nothing written
    session.say("Sending the library (%d bytes)" % len(lib))
    out["library_sent"] = True
    status = None
    try:
        status, _ = command(camera, SET_FILE2, b"\x00\xff\x00" + lib)
    except c.GuardRefusal:
        out["library_sent"] = False                 # refused on the PC: nothing left it
        raise
    except Exception as exc:
        out["write_error"] = "%s: %s" % (type(exc).__name__, exc)
        session.say("The write got no answer (%s)" % out["write_error"])
    out["write_status"] = status
    if "write_error" not in out:
        session.say("Write and load: status %s" % text(status))

    remove(session, camera, out)                    # always, once the library has been sent
    if "write_error" in out:
        raise c.StopTest("the write got no answer; the result is not read")

    there, result = read(camera, RESULT_PATH)
    out["result_found"] = there
    if not there:
        raise c.StopTest("no result file: the helper did not get as far as creating it (status of the write: %s)" % text(status))
    session.save_bytes("readcheck_result.txt", result)
    facts = out["result"] = check_result(result)
    klog = facts.pop("_klog", None)
    for name, blob in (facts.pop("_cp_logs", None) or {}).items():
        session.save_bytes("cp_%s.bin" % name, blob)              # the coprocessor's logs on their own, for reading offline
    for name, (addr, blob) in (facts.pop("_cp_ranges", None) or {}).items():
        session.save_bytes("dmm_%s_%08x.bin" % (name, addr), blob)  # level 12: each range on its own (build/dmm_dump.py <folder> decodes them)
    if "_dmm_decoded" in facts:
        import json
        session.save_bytes("dmm_decoded.json", json.dumps(facts.pop("_dmm_decoded"), indent=1).encode())
    for name, (addr, blob) in (facts.pop("_out_ranges", None) or {}).items():
        session.save_bytes("out_%s_%08x.bin" % (name, addr), blob)  # level 15: each range on its own (build/out_state.py <folder> decodes them)
    if "_out_decoded" in facts:
        import json
        session.save_bytes("out_decoded.json", json.dumps(facts.pop("_out_decoded"), indent=1).encode())
    for name, blob in (facts.pop("_spans", None) or {}).items():
        session.save_bytes(name + ".bin", blob)                     # level 31: each DRAM span on its own (cddump_layout.py reads them)
    if klog:
        session.save_bytes("klog.bin", klog)                        # the kernel log buffer on its own, for reading offline
    session.say("Result saved: %d bytes, header %s, effective user id %s, %d sections, %d problem lines, %s"
                % (facts["bytes"], "ok" if facts["header_ok"] else "NOT as expected", facts["euid"], len(facts["sections"]),
                   facts["problems"], "complete" if facts["complete"] else "NOT complete (the last line is missing or wrong)"))
    if LEVEL == 9:
        f = facts["level9"]
        session.say("Level 9: /log has %d entries%s; kernel log buffer: %d bytes, %d of them non-zero%s"
                    % (len(f["log_entries"]), " (" + "; ".join(f["log_folder_error"]) + ")" if f["log_folder_error"] else "", f["klog_bytes"], f["klog_nonzero"],
                       "; reported: " + "; ".join(f["klog_problems"]) if f["klog_problems"] else ""))
        session.say("  /log entries: %s" % ", ".join(f["log_entries"][:64]))
    if LEVEL == 40:
        f = facts["level40"]
        session.say("Level 40 (%s): %s" % (DESIGN, f["verdict"] or "MISSING"))
        for name, lk in f["looks"].items():
            session.say("  %-22s %s %s" % (name, lk["phys"], ("spare bits set in %d of %d samples, %d distinct values" % (lk["spare_set"], lk["samples"], lk["distinct"]))
                                           if "samples" in lk else "mmap failed"))
        session.say("  log head: %s" % f["log_head"])
        if f["task"]:
            st = f["state"] or {}
            session.say("  producer task %d (run %s): state %s after %s ms; base image %s us, first whole picture %s us, %s bytes written"
                        % (f["task"], f["run"], st.get("state"), st.get("waited_ms"), st.get("init_us"), st.get("first_write_us"), st.get("bytes")))
            session.say("  It now runs on its own: record in XAVC S-I HD; read its log any time with --level 31 --design cddump_prod_v1 (read-only).")
    if LEVEL == 32:
        f = facts["level32"]
        session.say("Level 32 (%s): %s" % (DESIGN, f["verdict"] or "MISSING"))
        for name, lk in f["looks"].items():
            session.say("  %-22s %s %s" % (name, lk["phys"], ("spare bits set in %d of %d samples, %d distinct values" % (lk["spare_set"], lk["samples"], lk["distinct"]))
                                           if "samples" in lk else "mmap failed"))
        for w in f["writes"]:
            session.say("  wrote %s plane at %s, %d bytes: %s" % (w["plane"], w["phys"], w["bytes"], ("sum %s as expected" % w["sum"]) if w["as_expected"]
                                                                   else ("sum %s DIFFERS" % w["sum"]) if w["sum"] else "NOT mapped"))
    if LEVEL == 31:
        f = facts["level31"]
        session.say("Level 31: %s; %d spans, %d bytes; spans holding anything but zeros: %d"
                    % (f["verdict"], len(f["spans"]), sum(s["bytes"] for s in f["spans"]), sum(1 for s in f["spans"] if s["nonzero_bytes"])))
        for s in f["spans"]:
            session.say("  span %2d %-22s %s %7d bytes, %7d non-zero, %5d distinct 16-bit words in the first 8 KB%s"
                        % (s["span"], s["what"], s["phys"], s["bytes"], s["nonzero_bytes"], s["distinct_u16"], "" if s["complete"] else " (NOT complete)"))
    if LEVEL == 10:
        f = facts["level10"]
        session.say("Level 10: %s; kprint log %d bytes, header %s, %s bytes used, %d lines, %s; boot-time log %d bytes (%d non-zero)%s"
                    % ("complete" if f["complete"] else "NOT complete", f["kprint_bytes"], "ok" if f["kprint_header_ok"] else "NOT found", f["kprint_used"], f["kprint_lines"],
                       "KEPT from before a restart" if f["kept_after_restart"] else "initialised at this start" if f["initialised"] else "start line not found",
                       f["boottime_bytes"], f["boottime_nonzero"], "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
    if LEVEL == 12:
        f = facts["level12"]
        session.say("Level 12: %s; %d ranges copied (%s)%s" % ("complete" if f["complete"] else "NOT complete", len(f["ranges"]),
                                                              ", ".join("%s %d bytes" % (n, r["bytes"]) for n, r in f["ranges"].items()),
                                                              "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        for line in f["report"]:
            session.say("  " + line)
    if LEVEL == 28:
        f = facts["level28"]
        session.say("Level 28: %s; %d ranges copied (%s)%s" % ("complete" if f["complete"] else "NOT complete", len(f["ranges"]),
                                                              ", ".join("%s %d bytes" % (n, r["bytes"]) for n, r in f["ranges"].items()),
                                                              "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        for line in f["report"]:
            session.say("  " + line)
    if LEVEL == 33:
        f = facts["level33"]
        session.say("Level 33: %s; %d ranges copied (%s)%s" % ("complete" if f["complete"] else "NOT complete", len(f["ranges"]),
                                                              ", ".join("%s %d bytes" % (n, r["bytes"]) for n, r in f["ranges"].items()),
                                                              "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        for line in f["report"]:
            session.say("  " + line)
    if LEVEL == 34:
        f = facts["level34"]
        session.say("Level 34: %s; %d ranges copied (%s)%s" % ("complete" if f["complete"] else "NOT complete", len(f["ranges"]),
                                                              ", ".join("%s %d bytes" % (n, r["bytes"]) for n, r in f["ranges"].items()),
                                                              "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        for line in f["report"]:
            session.say("  " + line)
    if LEVEL == 35:
        f = facts["level35"]
        session.say("Level 35: %s; %d ranges copied%s" % ("complete" if f["complete"] else "NOT complete", len(f["ranges"]),
                                                         "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        for line in f["report"]:
            session.say("  " + line)
    if LEVEL == 21:
        f = facts["level21"]
        session.say("Level 21: %s; %d ranges copied (%s)%s" % ("complete" if f["complete"] else "NOT complete", len(f["ranges"]),
                                                              ", ".join("%s %d bytes" % (n, r["bytes"]) for n, r in f["ranges"].items()),
                                                              "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        for line in f["report"]:
            session.say("  " + line)
    if LEVEL == 15:
        f = facts["level15"]
        session.say("Level 15: %s; %d ranges copied (%s)%s" % ("complete" if f["complete"] else "NOT complete", len(f["ranges"]),
                                                              ", ".join("%s %d bytes" % (n, r["bytes"]) for n, r in f["ranges"].items()),
                                                              "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        for line in f["report"]:
            session.say("  " + line)
    if LEVEL in (13, 14):
        f = facts["level1314"]
        state = ("DONE: all four words hold the target bytes" if f["done"] else "nothing to do: every word already held the target bytes" if f["nothing_to_do"]
                 else "NOT DONE, and everything touched was put back" if f["undone"] else "REFUSED before any write" if f["refused"] else "NOT DONE")
        session.say("Level %d (%s, %s): %s. Checks before writing: %s. Pass 1: %d as expected, %d already at target; written and read back: %d%s"
                    % (LEVEL, f["verb"], f["design"], state, "passed" if f["checks_passed"] else "NOT passed", f["as_expected"], f["already"], f["written"],
                       "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        if f["undo_incomplete"]:
            session.say("!! THE UNDO DID NOT COMPLETE: THE MEMORY MANAGER'S TABLES ARE PARTLY CHANGED. Cold boot the camera now (battery out for 10 seconds) before anything else.")
    if LEVEL in (16, 17):
        f = facts["level1617"]
        state = ("DONE: every word holds the target bytes" if f["done"] else "nothing to do: every word already held the target bytes" if f["nothing_to_do"]
                 else "NOT DONE, and everything touched was put back" if f["undone"] else "REFUSED before any write" if f["refused"] else "NOT DONE")
        session.say("Level %d (%s, %s): %s. Checks before writing: %s. Pass 1: %d as expected, %d already at target; written and read back: %d%s"
                    % (LEVEL, f["verb"], f["design"], state, "passed" if f["checks_passed"] else "NOT passed", f["as_expected"], f["already"], f["written"],
                       "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        if f["undo_incomplete"]:
            session.say("!! THE UNDO DID NOT COMPLETE: THE TABLE MAY BE PARTLY CHANGED. Cold boot the camera now (battery out for 10 seconds) before anything else.")
    if LEVEL == 23:
        f = facts["level23"]
        session.say("Level 23 (%s): verdict %s. Copies at %s; guards %d as in the file, %d not; sites %d stock, %d target, %d other%s"
                    % (f["design"], f["verdict"] or "MISSING", ", ".join(f["copies_at"]) or "none", f["guards"]["same"], f["guards"]["differs"],
                       f["sites"]["stock"], f["sites"]["target"], f["sites"]["other"], "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
    if LEVEL in (24, 25):
        f = facts["level2425"]
        state = ("DONE: every site of every copy holds the target bytes" if f["done"] else "nothing to do: every site already held the target bytes" if f["nothing_to_do"]
                 else "NOT DONE, and everything touched was put back" if f["undone"] else "REFUSED before any write" if f["refused"] else "NOT DONE")
        session.say("Level %d (%s, %s): %s. Copies at %s. Checks before writing: %s. %d as expected, %d already at target, %d written and read back%s"
                    % (LEVEL, f["verb"], f["design"], state, ", ".join(f["copies_at"]) or "none", "passed" if f["checks_passed"] else "NOT passed",
                       f["as_expected"], f["already"], f["written"], "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        if f["undo_incomplete"]:
            session.say("!! THE UNDO DID NOT COMPLETE: THE CODEC FIRMWARE COPY MAY BE PARTLY CHANGED. Cold boot the camera now (battery out for 10 seconds) before anything else.")
    if LEVEL in (36, 37, 38):
        f = facts["level3638"]
        s_, g_, p_, w = f["sites"], f["guards"], f["pointers"], f["mapping"]
        if LEVEL == 36:
            state = "verdict %s" % (f["verdict"] or "MISSING")
        else:
            state = ("DONE: every site holds the target bytes" if f["done"] else "nothing to do: every site already held the target bytes" if f["nothing_to_do"]
                     else "NOT DONE, and everything touched was put back" if f["undone"] else "REFUSED before any write" if f["refused"] else "NOT DONE")
        session.say("Level %d (%s, %s in %s%s): %s. Guards %d as in the file, %d not; sites %d stock, %d target, %d other%s%s%s"
                    % (LEVEL, f["verb"], f["design"], f["library"], " at %s-%s %s" % (w["start"], w["end"], w["permissions"]) if w else " (NOT MAPPED)", state,
                       g_["same"], g_["differs"], s_["stock"], s_["target"], s_["other"],
                       "; pointers %d stock, %d to the block, %d other" % (p_["stock"], p_["target"], p_["other"]) if sum(p_.values()) else "",
                       "; tree values %s" % ", ".join("%d (%s)" % (x["value"], x["state"]) for x in f["trees"]) if f["trees"] else "",
                       "; %d written and read back" % f["written"] if LEVEL != 36 else ""))
        if f["block"]:
            b = f["block"]
            session.say("  code block %s at %s%s%s" % ("made" if f["block_made"] else "in place", b["at"],
                        ", data %s: staged %d, menu reads %d, commits %d, last state %d" % (b["data"], *b["counters"]) if b["counters"] else "",
                        "; label %s%s" % ({0: "not made yet (the menu has not called the block)", 1: "made", 2: "not made: libObj not found or not the 6.02 code",
                                           3: "not made: libObj made no record", 4: "not made: row 3275 not as expected", 5: "not written: /proc/self/mem",
                                           9: "being made"}.get(b["label"], "code %d" % b["label"]),
                                          " (text id %s)" % b["label_id"] if b["label"] == 1 else "") if b.get("label") is not None else ""))
        if sum(f["labels"].values()):
            session.say("  label slots: %d with the file's text, %d with a runtime text id, %d other" % (f["labels"]["file"], f["labels"]["runtime"], f["labels"]["other"]))
        for line in f["not_stock"][:24]:
            session.say(("  not stock: " if LEVEL == 36 else "  not stock before the writes: ") + line)
        if f["problems"]:
            session.say("  reported: " + "; ".join(f["problems"][:8]))
        if f["undo_incomplete"]:
            session.say("!! THE UNDO DID NOT COMPLETE: MAIN-PROCESSOR MEMORY MAY BE PARTLY CHANGED. Cold boot the camera now (battery out for 10 seconds) before anything else.")
    if LEVEL in (19, 20):
        f = facts["level1920"]
        state = ("DONE: every site holds the target bytes" if f["done"] else "nothing to do: every site already held the target bytes" if f["nothing_to_do"]
                 else "NOT DONE, and everything touched was put back" if f["undone"] else "REFUSED before any write" if f["refused"] else "NOT DONE")
        w = f["libmpr_mapping"]
        session.say("Level %d (%s, %s): %s. Checks before writing: %s. av-cam.bin: %d as expected, %d already at target, %d written and read back. libmpr.so%s: "
                    "%d as expected, %d already at target, %d written and read back%s"
                    % (LEVEL, f["verb"], f["design"], state, "passed" if f["checks_passed"] else "NOT passed", f["as_expected"]["av_cam"], f["already"]["av_cam"],
                       f["written"]["av_cam"], " at %s-%s %s" % (w["start"], w["end"], w["permissions"]) if w else "", f["as_expected"]["libmpr"], f["already"]["libmpr"],
                       f["written"]["libmpr"], "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        if any(f["data_segment"].values()):
            d = f["data_segment"]
            session.say("  appFw.so data segment: %d as expected, %d already at target, %d written and read back" % (d["as_expected"], d["already"], d["written"]))
        if f["undo_incomplete"]:
            session.say("!! THE UNDO DID NOT COMPLETE: MAIN-PROCESSOR MEMORY MAY BE PARTLY CHANGED. Cold boot the camera now (battery out for 10 seconds) before anything else.")
    if LEVEL == 8:
        f = facts["level8"]
        session.say("Level 8: %s. Stored record: %s. The 13 table sites: %d stock, %d changed, %d other"
                    % ("complete" if f["complete"] else "NOT complete", f["record"], f["sites"]["stock"], f["sites"]["changed"], f["sites"]["OTHER"]))
        if f["window"]:
            session.say("  working state: drive mode id %s; read-out %s, crop %s, front end %s; size source %s"
                        % (f["drive_mode_id"], list(f["window"]["readout"]), list(f["window"]["crop"]), list(f["window"]["front_end"]), f["size_source"]))
            if DESIGN == "og4k_data_v1":
                session.say("  for comparison, emulated: stock read-out [7032, 3958] front end [4336, 2438]; with the change read-out [7032, 4688] front end [3840, 2560]")
            elif DESIGN == "ogsq_v1":
                session.say("  for comparison, emulated: stock read-out [7032, 3958] crop [7008, 3942]; with ogsq_v1 read-out [7032, 4688] crop [7008, 4672]; "
                            "front end [4336, 2438] in both")
            elif DESIGN == "fhband_v1":
                session.say("  for comparison, emulated: stock and %s alike read-out [7032, 3958] front end [4336, 2438] (this window is the stage after "
                            "the first crop; the band test changes the frame around it)" % DESIGN)
            else:
                import json
                exp = json.loads((HERE.parent.parent / "modding" / "designs" / (DESIGN + ".json")).read_text(encoding="utf8"))["summary"].get("expected_working_state", {})
                session.say("  for comparison, emulated: stock read-out [7032, 3958] crop [7008, 3942]; with %s read-out %s crop %s front end %s"
                            % (DESIGN, exp.get("readout"), exp.get("crop"), exp.get("front_end")))
        if "second_scaler" in f:
            s = f["second_scaler"]
            session.say("  second scaler: takes %s by %s of the %s by %s picture, from (%s, %s): %s"
                        % (s["size"][0], s["size"][1], s["input"][0], s["input"][1], s["start"][0], s["start"][1],
                           "every row (no aspect cut)" if s["takes_every_row"] else "NOT every row: an aspect cut is in force"))
        if "sensor_mode" in f:
            session.say("  sensor register shadow: %s; registers %s" % (f["sensor_mode"], f["sensor_shadow"]))
    if LEVEL in (5, 6):
        f = facts["level56"]
        state = ("DONE: all 14 sites hold the target bytes" if f["done"] else "nothing to do: every site already held the target bytes" if f["nothing_to_do"]
                 else "NOT DONE, and everything touched was put back" if f["undone"] else "NOT DONE")
        session.say("Level %d (%s): %s. Pass 1: %d as expected, %d already at target; written and read back: %d; stored record at %s%s"
                    % (LEVEL, "apply" if LEVEL == 5 else "put back", state, f["as_expected"], f["already"], f["written"],
                       "0x" + f["record_at"][0] if f["record_at"] else "not found", "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        if f["undo_incomplete"]:
            session.say("!! THE UNDO DID NOT COMPLETE: COPROCESSOR MEMORY IS PARTLY CHANGED. Cold boot the camera now (battery out for 10 seconds) before anything else.")
    if LEVEL == 7:
        l7 = facts["level7"]
        r8 = l7["records"].get("0x8c0")
        session.say("Level 7: %s; objects %s, %s; %s modes; records at %s%s"
                    % ("complete" if l7["complete"] else "NOT complete", l7["control_object"], l7["drvparam_object"], l7["modes"], l7["records_at"],
                       "; reported: " + "; ".join(l7["problems"]) if l7["problems"] else ""))
        if r8:
            session.say("  record of mode 0x8c0 (index %d, at %s): %d bytes different from the emulated stock record, %d from the emulated design record"
                        % (r8["index"], r8["address"], r8["bytes_different_from_emulated_stock"], r8["bytes_different_from_emulated_design"]))
    if LEVEL == 4:
        l4 = facts["level4"]
        wrote = 2 in l4["steps"]
        session.say("Level 4: padding zero before: %s; write %s; page %s%s"
                    % ("yes" if l4["page_zero_before"] else "NO", "seen on read-back" if l4["write_seen"] else ("NOT seen" if wrote else "not attempted"),
                       "restored and confirmed" if l4["restored"] else ("NOT CONFIRMED AS RESTORED" if wrote else "untouched"),
                       "; reported: " + "; ".join(l4["problems"]) if l4["problems"] else ""))
        if wrote and not l4["restored"]:
            session.say("!! THE TEST PAGE WAS WRITTEN AND IS NOT CONFIRMED AS RESTORED. Cold boot the camera now (battery out for 10 seconds): that reloads the coprocessor image.")
    if LEVEL == 3:
        l3 = facts["level3"]
        session.say("Level 3: %d page(s) and cell(s) equal to the update file, %d different, buffer %s%s"
                    % (l3["same"], l3["differs"], "released" if l3["released"] else "NOT reported as released",
                       "; stopped: " + "; ".join(l3["stopped"]) if l3["stopped"] else ""))
    if LEVEL == 2:
        l2 = facts["level2"]
        session.say("Level 2: %d range(s) equal to the update file, %d different%s"
                    % (l2["same"], l2["differs"], "; stopped: " + "; ".join(l2["stopped"]) if l2["stopped"] else ""))
    if LEVEL == 27:
        f = facts["level27"]
        session.say("Level 27: verdict %s; av-cam word %s; %d control stores; +0x80 %s before release, %s at the end; ran %s ms; restored: %s%s"
                    % (f["verdict"] or "MISSING", f["avcam_word"], f["stores"], f["plus_0x80_before_release"], f["plus_0x80_at_the_end"], f["ran_ms"],
                       "yes" if f["restored"] else "NO", "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        session.say("  before: %s; after: %s" % (f["before"], f["after"]))
        for tag in ("a", "b"):
            for cpu, r in sorted(f["records"].get(tag, {}).items()):
                session.say("  record %s cpu %d: %s" % (tag, cpu, ", ".join("%s %s" % (k, v) for k, v in r.items() if k not in ("version", "cpu"))))
        if f["rate"]:
            session.say("  rates: %s" % f["rate"])
    if LEVEL == 26:
        f = facts["level26"]
        session.say("Level 26: verdict %s; av-cam word %s; SCU 0x70 %s%s" % (f["verdict"] or "MISSING", f["avcam_word"], f["scu_0x70"],
                    "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        if f["program_area_physical"]:
            st = lambda v: "STOCK" if v else ("NOT stock" if v is not None else "not read")
            session.say("  program area at %s: SPU stub %s, SPU code %s, MBP0 stub %s, MBP1 stub %s; hello_v1 record area %s"
                        % (f["program_area_physical"], st(f["spu_stub_is_stock"]), st(f["spu_code_is_stock"]), st(f["mbp0_stub_is_stock"]), st(f["mbp1_stub_is_stock"]),
                           "all zero" if f["record_area_all_zero"] else "not read" if f["record_area_all_zero"] is None else "%d non-zero bytes" % f["record_area_nonzero_bytes"]))
    if LEVEL == 22:
        f = facts["level22"]
        session.say("Level 22: verdict %s; SCU 0x70 %s%s; clock/reset %s%s" % (f["verdict"] or "MISSING", f["scu_0x70"], " (after: %s)" % f["scu_after"] if f["scu_after"] else "",
                    ", ".join("%s %s" % kv for kv in f["pbl"].items()), "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        if f["vcd"]:
            session.say("  codec window: " + ", ".join("%s %s" % kv for kv in f["vcd"].items()))
        if f["program_area_physical"]:
            session.say("  program area at %s: head %s, SPU code %s, hello_v1 record area %s" % (f["program_area_physical"],
                        "STOCK" if f["program_head_is_stock"] else "NOT stock", "STOCK" if f["spu_code_is_stock"] else "NOT stock",
                        "all zero" if f["record_area_all_zero"] else "NOT ZERO: hello_v1 must use another place"))
        session.say("  av-cam: " + ", ".join("%s %s" % kv for kv in f["avcam"].items()))
    if LEVEL == 18:
        f = facts["level18"]
        a, m, w = f["av_cam"], f["libmpr"], f["libmpr_mapping"]
        session.say("Level 18 (%s): verdict %s. av-cam.bin: guards %d as in the file, %d not; sites %d stock, %d target, %d other. libmpr.so%s: guards %d as in "
                    "the file, %d not; sites %d stock, %d target, %d other%s"
                    % (f["design"], f["verdict"] or "MISSING", a["same"], a["differs"], a["stock"], a["target"], a["other"],
                       " at %s-%s %s" % (w["start"], w["end"], w["permissions"]) if w else " (not found)", m["same"], m["differs"], m["stock"], m["target"], m["other"],
                       "; reported: " + "; ".join(f["problems"]) if f["problems"] else ""))
        if f.get("data_segment"):
            d = f["data_segment"]
            session.say("  appFw.so data segment: guards %d as in the file, %d not; sites %d stock, %d target, %d other" % (d["same"], d["differs"], d["stock"], d["target"], d["other"]))
        for line in f["not_stock"][:24]:
            session.say("  not stock: " + line)


CLEAR_SHA = None                                   # --clear-result: the SHA-256 the result file on the camera must have to be deleted


def body_clear_result(session, camera, lib):
    """Delete the helper's own result file from the RAM disk, so that another run can follow without a cold boot.
    Only if its content is the result this PC already saved (same SHA-256). Sends no library and writes nothing else."""
    out = session.results["ct6"] = {"library_sent": False, "clear_result": True, "expected_sha256": CLEAR_SHA}
    known_answer(session, camera)
    there, data = read(camera, RESULT_PATH)
    if not there:
        out["result_on_camera_after"] = False
        session.say("There is no result file on the RAM disk. Nothing to clear.")
        return
    out["found_sha256"] = c.sha256(data)
    if c.sha256(data) != CLEAR_SHA:
        raise c.StopTest("the result file on the camera (%d bytes) is not the one named with --clear-result. It is left alone." % len(data))
    session.say("The result file on the camera is the one already saved here (%d bytes). Deleting it." % len(data))
    GUARDS[-1].allow_result_delete = True
    select(camera, RESULT_PATH)
    out["delete_status"], _ = command(camera, FILE_DELETE2, b"\x00\xff")
    session.say("Delete request: status %s" % text(out["delete_status"]))
    out["result_on_camera_after"] = read(camera, RESULT_PATH)[0]
    session.say("Confirmed: no result file on the RAM disk" if out["result_on_camera_after"] is False else "!! the result file is still there")


def body_remove_only(session, camera, lib):
    out = session.results["ct6"] = {"library_sha256": LIB_SHA256, "library_sent": False, "remove_only": True}
    known_answer(session, camera)
    there, data = read(camera, LIB_PATH)
    if not there:
        out["library_on_camera_after"] = False
        session.say("There is no /tmp/jiritsu/libJit.so on the camera. Nothing to remove.")
        return
    if c.sha256(data) in KNOWN_LIBS:               # any library of the calling kit, not only this step's
        remove_leftover(session, camera, out, data)
        out["library_on_camera_after"] = False
        return
    if c.sha256(data) != LIB_SHA256:
        raise c.StopTest("the libJit.so on the camera (%d bytes) is not this script's library. It is left alone." % len(data))
    remove(session, camera, out)


# ------------------------------------------------------------ simulated camera

def canned_result():
    """A result in the helper's format, for a simulated camera without the emulator."""
    out = b"readcheck 1 level %d\neuid 0\n== file /proc/version\nLinux (simulated)\n\n== end 18 bytes\n" % LEVEL
    lead = b"== done, bytes written before this line: "
    return out + lead + b"%d\n" % (len(out) + len(lead))


EMU40 = {}                                                  # level 40's emulated result by library hash (the producer's base image takes a while)


def run_helper(data):
    """What loading the uploaded bytes produces: the real AArch64 code in Unicorn if it is installed, else a canned text."""
    try:
        import emu_built
    except ImportError:
        return canned_result(), "canned"
    dirs = {"/tmp_wbshd", "/sys/module/liro/parameters", "/proc/driver/pcie"}
    files, phys = emu_built.tree(), None
    if LEVEL == 2:
        files["/dev/mem"] = b""
        phys = {emu_built.AVCAM_PHYS: (c.EXTRACTED / AV_FILE).read_bytes()}
    cp = None
    if LEVEL in (3, 4):
        files["/dev/mem"] = b""
        cp = (c.EXTRACTED / CP_FILE).read_bytes()
    if LEVEL == 10:
        files["/dev/mem"] = b""
        cp = emu_built.log_memory()
    if LEVEL == 12:
        files["/dev/mem"] = b""
        cp = emu_built.dmm_model()[1]                      # the firmware's own memory-manager state after four opens and a free, as pages
    if LEVEL in (13, 14):
        files["/dev/mem"] = b""
        cp = emu_built.dmm_state_pages()                   # the firmware's own memory-manager state with nothing opened: a stock camera on stills (F677)
    if LEVEL == 28:
        files["/dev/mem"] = b""
        cp = emu_built.frame_model()[1]                    # the four model rings with one entry of each filled in, and the file's tables
    if LEVEL == 35:
        files["/dev/mem"] = b""
        cp = emu_built.disp_model()[1]                     # an address pattern, with the camera core's drive mode in the context
    if LEVEL == 34:
        files["/dev/mem"] = b""
        cp = emu_built.nrs_model()[1]                      # the spatial stage's state with known flags, aux, buffers, setters and one table
    if LEVEL == 33:
        files["/dev/mem"] = b""
        cp = emu_built.tone_model()[1]                     # S-Log3 variant 6 computed in contexts 0 and CAM, S-Log2 in LV, and the file's tables
    if LEVEL == 21:
        files["/dev/mem"] = b""
        cp = emu_built.rdc_model()[1]                      # the 25 RDC objects with made-up types in an address pattern
    if LEVEL == 15:
        files["/dev/mem"] = b""
        cp = emu_built.out_model()[1]                      # the baseline's output state, with the firmware's own id table
    if LEVEL in (16, 17):
        files["/dev/mem"] = b""
        cp = emu_built.words_model()                       # the page of the movie size table as the camera held it (request 25)
    if LEVEL == 9:
        files["/dev/mem"] = b""
        files["/log/errlog.bin"] = b"E" * 3000
        dirs = dirs | {"/log"}
        phys = {0x400040000: bytes((k * 31 + 7) & 0xFF for k in range(0x40000))}
    if LEVEL in (5, 6):
        files["/dev/mem"] = b""
        cp = emu_built.level7_memory((c.EXTRACTED / CP_FILE).read_bytes(), emu_built.stock_record())      # a stock camera
    if LEVEL in (7, 8):
        import json
        files["/dev/mem"] = b""
        stock10 = bytes.fromhex(json.loads(RECORDS.read_text(encoding="utf8"))["stock_record_10"])
        cp = emu_built.level7_memory((c.EXTRACTED / CP_FILE).read_bytes(), stock10)
    if LEVEL == 26:
        files["/dev/mem"] = b""
        phys = emu_built.w_model(stock=(c.EXTRACTED / VCD_FILE).read_bytes())       # after a boot: the area at 0x43c000000 with the stock image, an empty record area
    if LEVEL == 32:
        files["/dev/mem"] = b""
        phys = emu_built.x32_phys()                         # slot 1 heads hold a front-end picture, slot 0 DRAM never written
    if LEVEL == 31:
        files["/dev/mem"] = b""
        rows = emu_built.d31_rows(DESIGN)
        phys = {a & ~0xFFF: emu_built.d31_pattern(a & ~0xFFF, ((a & 0xFFF) + n + 0xFFF) & ~0xFFF) for a, n, _, _ in rows}
    if LEVEL == 22:
        files["/dev/mem"] = b""
        phys = emu_built.v_model(stock=(c.EXTRACTED / VCD_FILE).read_bytes())       # the codec clocked and running with the stock image
    own = None
    if LEVEL in (23, 24, 25):
        files["/dev/mem"] = b""
        phys = {emu_built.VC_SHADOW: (c.EXTRACTED / VCD_FILE).read_bytes()}       # a stock camera: one copy (the shadow) in DMM region 0x22
    if LEVEL in (19, 20):
        files["/proc/self/mem"] = b""
    if LEVEL in (18, 19, 20):
        files["/dev/mem"] = b""
        lname, lbase = emu_built.mp_lib(DESIGN)[:2]          # the library the design's mp_lm table is in: libmpr.so, or appFw.so (lcdcycle_v1)
        files["/proc/self/maps"] = emu_built.mp_maps(name=lname)     # a list of mappings like im.elf's, with that library in it
        lfile = LM_FILE if lname == "libmpr.so" else APPFW_FILE
        av_mem, lm_mem = emu_built.mp_memory((c.EXTRACTED / AV_FILE).read_bytes(), (c.EXTRACTED / lfile).read_bytes(), DESIGN)     # a stock camera
        phys, own = {emu_built.AVCAM_PHYS: av_mem}, {lbase: lm_mem}
        t_ld = emu_built.mp_ld_table(DESIGN)
        if t_ld:                                           # MP_LD (dsqmenu_v1): the process also holds appFw.so's r--p mapping, as the camera's im.elf does
            own[lbase + emu_built.LD_VA] = emu_built.ld_memory((c.EXTRACTED / lfile).read_bytes(), t_ld)
    if LEVEL == 40:                                        # the constructor and the producer task it starts, in one model (helper/emu_prod.py)
        import emu_prod
        key = c.sha256(data)
        if key not in EMU40:
            m = emu_prod.Machine(data, emu_prod.Camera(rec=())).go(until_s=504)
            if m.bad:
                raise AssertionError("emulated helper: " + m.bad)
            EMU40[key] = m.result().encode("latin1")
        return EMU40[key], "emulated"
    if LEVEL in (36, 37, 38):                              # im.elf's memory as the camera showed it, stock (helper/emu_pb.py)
        import emu_pb
        files["/proc/self/mem"] = b""
        run = emu_pb.PbRun(data, LEVEL, files, dirs, emu_pb.camera(DESIGN)).go()
        if run.bad:
            raise AssertionError("emulated helper: " + run.bad)
        return run.writes[emu_built.RESULT], "emulated"
    if LEVEL == 27:                                        # the joint model: the helper drives the codec model, the real MIPS stubs run in it
        files["/dev/mem"] = b""
        model = (emu_built.CodecModel(scratch=True, steps_per_ms=200000) if DESIGN == "hello_v4" else emu_built.CodecModel(regs=True) if DESIGN == "hello_v5"
                 else emu_built.CodecModel(job="copy") if DESIGN == "hello_v6" else emu_built.CodecModel())
        run = emu_built.Run27(data, files, dirs, emu_built.k_phys((c.EXTRACTED / VCD_FILE).read_bytes()), model).go()
    else:
        run = emu_built.Run(data, LEVEL, files, dirs, phys, cp=cp, own=own)
        if LEVEL == 32:
            run.fix_windows = emu_built.x32_windows()
        run = run.go()
    if run.bad:
        raise AssertionError("emulated helper: " + run.bad)
    return run.writes[emu_built.RESULT], "emulated"


def make_sim(lib, files=None, fault=None):
    import ct1_sim

    class Sim(ct1_sim.SimDriver):
        def __init__(self):
            super().__init__("senser", rules=rules(lib))
            self.fs = {"/usr/share/pmbp/DeviceInfo.xml": (c.EXTRACTED / KNOWN_FILE).read_bytes()}
            self.fs.update(files or {})
            self.loads, self.how, self.dead = 0, None, False
            self.mounted = fault not in ("nomount", "mountfail", "mountdead")
            self.mount_log = []

        def write(self, data, ep=0):
            if self.dead:
                raise ct1_sim.SimUsbError("the simulated camera no longer answers")
            return super().write(data, ep)

        def _handle(self, pfunc, body):
            try:
                name = c.classify_service_packet(pfunc, body, self.rules)
            except c.GuardRefusal as exc:
                self.unexpected.append(("service packet", pfunc, body[:16].hex(), str(exc)))
                return 0xEE, b""
            st = lambda v: struct.pack("<I", v)
            if name == "JIRITSU_MOUNT":
                form = bytes(body[4:])
                self.mount_log.append(form.hex())
                if form == MOUNT_FORM:
                    if fault == "mountfail":
                        return 0, st(0x10000002)
                    if fault == "mountdead":
                        self.dead = True
                        raise ct1_sim.SimUsbError("the simulated camera died during JIRITSU_MOUNT")
                    self.mounted = True
                else:
                    self.mounted = False
                return 0, st(ST_OK)
            if name in ("GET_FILE2", "SET_FILE2", "FILE_DELETE2") and not self.mounted:
                self._path = None
                return 0, st(ST_NO_MOUNT)
            if name == "SET_FILE_PATH":
                p = body[5:].decode()
                self._path = p if p.startswith("/tmp/jiritsu") else posixpath.normpath("/tmp/jiritsu/" + p)
                return 0, st(ST_OK)
            path, self._path = self._path, None                         # the camera forgets the path after one use
            if path is None:
                return 0, st(0x10000201)
            if name == "GET_FILE2":
                return (0, st(ST_OK) + self.fs[path]) if path in self.fs else (0, st(ST_NO_FILE))
            if name == "SET_FILE2":
                if body[4:7] != b"\x00\xff\x00":
                    return 0, st(0x10000201)
                if path == LIB_PATH.decode() and "/tmp/jbusy" in self.fs:
                    return 0, st(ST_BUSY)
                if fault == "dead":
                    self.dead = True
                    self.fs[path] = body[7:]                            # written, then the service process is gone
                    raise ct1_sim.SimUsbError("the simulated camera died during the write")
                self.fs[path] = body[7:]
                if path != LIB_PATH.decode():
                    return 0, st(ST_OK)
                if fault == "load":
                    return 0, st(ST_LOAD_FAILED)
                self.loads += 1
                if "/tmp_wbshd/readcheck_result.txt" not in self.fs:
                    self.fs["/tmp_wbshd/readcheck_result.txt"], self.how = run_helper(body[7:])
                return 0, st(ST_OK)
            if name == "FILE_DELETE2":
                if fault == "sticky" or path not in self.fs:
                    return 0, st(ST_REMOVE_FAILED)
                del self.fs[path]
                return 0, st(ST_OK)
            raise AssertionError(name)

    return Sim()


def simulate(lib, body, files=None, fault=None):
    import contextlib
    import io
    c.use_pmca()
    session = c.Session("simulated", write=False, test="CT6")
    sim = make_sim(lib, files, fault)
    stopped = None
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            service_session(session, sim, lambda cam: body(session, cam, lib), lib)
        except c.StopTest as exc:
            stopped = str(exc)
    return session, sim, stopped


def sent(session):
    return [e["name"] for e in session.events if e["kind"] == "service_out"]


def dry_run_lines(lib):
    session, sim, stopped = simulate(lib, body_run)
    if sim.unexpected or stopped:
        raise AssertionError("simulated run did not go through: %r %r" % (sim.unexpected, stopped))
    lines = ["To the service device 054C:0336, after the switch and authentication of CT1:"]
    for e in session.events:
        if e["kind"] != "service_out":
            continue
        data = bytes.fromhex(e["hex"])
        if e["name"] == "SET_FILE2":
            shown = data[:7].hex(" ") + " + the %d bytes of %s (SHA-256 %s)" % (len(data) - 7, LIB.name, LIB_SHA256)
        else:
            shown = data.hex(" ")
        note = ": " + data[5:].decode() if e["name"] == "SET_FILE_PATH" else ""
        lines.append("  service packet type 0x%02x, body %s  (%s%s)" % (e["pfunc"], shown, e["name"], note))
    lines.append("  vendor request out: request 1, value 0xc800, index 0x2855, no data  (STOP_SENSER)")
    lines.append("In the simulated camera the library was loaded %d time(s) (%s helper) and was gone afterwards: %s"
                 % (sim.loads, sim.how, LIB_PATH.decode() not in sim.fs))
    lines.append("Refused by the guard (checked now): " + ", ".join(refusals(lib)))
    return lines


def refusals(lib):
    """Packets the rule list must refuse; raises if one is allowed."""
    other = bytearray(lib)
    other[len(other) // 2] ^= 1
    out = []
    for name, pfunc, cat, code, payload in (
            ("the library with one bit changed", c.PFUNC_ADJUST, 0x1001, SET_FILE2, b"\x00\xff\x00" + bytes(other)),
            ("any other file content", c.PFUNC_ADJUST, 0x1001, SET_FILE2, b"\x00\xff\x00hello"),
            ("a write with the code in its short form", c.PFUNC_ADJUST, 0x1001, 0x0010, b"\x00\xff\x00" + lib),
            ("a write to the memory card", c.PFUNC_ADJUST, 0x1001, SET_FILE2, b"\x01\xff\x00" + lib),
            ("a path off the list", c.PFUNC_ADJUST, 0x1001, SET_FILE_PATH, b"\x00../../etc/passwd"),
            ("delete with another selector", c.PFUNC_ADJUST, 0x1001, FILE_DELETE2, b"\x00\x04"),
            ("the older delete command", c.PFUNC_ADJUST, 0x1001, 0x4009, b"\x00\x02"),
            ("JIRITSU_MOUNT on the memory card", c.PFUNC_ADJUST, 0x1001, JIRITSU_MOUNT, b"\x01\x00"),
            ("JIRITSU_MOUNT with an empty payload", c.PFUNC_ADJUST, 0x1001, JIRITSU_MOUNT, b""),
            ("JIRITSU_MOUNT with a 1-byte payload", c.PFUNC_ADJUST, 0x1001, JIRITSU_MOUNT, b"\x00"),
            ("JIRITSU_MOUNT with a 3-byte payload", c.PFUNC_ADJUST, 0x1001, JIRITSU_MOUNT, b"\x00\x00\x00"),
            ("format of the service partition", c.PFUNC_ADJUST, 0x1001, 0x4003, b"\x00"),
            ("the mode command", c.PFUNC_ADJUST, 0x1001, 0x4001, b"\x01\x01"),
            ("the start command", c.PFUNC_ADJUST, 0x1001, 0x4004, b"\x00"),
            ("firmware through the service route", c.PFUNC_ADJUST, 0x1001, 0x4006, b"\x00"),
            ("backup write", c.PFUNC_ADJUST, 0x0603, 2, b"\xf2\x1b\xcf\x02\x02"),
            ("coprocessor flash write", c.PFUNC_ADJUST, 0x060B, 2, b"\x00" * 8),
            ("coprocessor debug write", c.PFUNC_ADJUST, 0x060B, 0x82, b"\x00" * 8),
            ("firmware update", 0x20, 0, 0, b"")):
        try:
            c.classify_service_packet(pfunc, struct.pack("<HH", cat, code) + payload, rules(lib))
        except c.GuardRefusal:
            out.append(name)
            continue
        raise AssertionError("the guard would allow: %s" % name)
    return out


def selftest(lib):
    done = []

    def check(cond, what):
        if not cond:
            raise AssertionError("self-test failed: " + what)
        done.append(what)

    W, D = "SET_FILE2", "FILE_DELETE2"
    s, sim, stopped = simulate(lib, body_run)
    r = s.results["ct6"]
    check(not stopped and not sim.unexpected and sent(s).count(W) == 1 and sent(s).count(D) == 1, "normal run: one write, one delete, nothing off the list")
    check(sent(s).index(D) < len(sent(s)) - 2 and sent(s)[-1] == "GET_FILE2", "normal run: the delete comes before the result is read")
    check(LIB_PATH.decode() not in sim.fs and r["library_on_camera_after"] is False and sim.loads == 1, "normal run: loaded once, library gone and confirmed gone")
    check(r["result"]["header_ok"] and r["result"]["complete"] and r["result"]["euid"] == 0, "normal run: result fetched and well-formed (%s helper)" % sim.how)
    if LEVEL == 5 and sim.how == "emulated":
        f = r["result"]["level56"]
        check(f["done"] and f["as_expected"] == 14 and f["written"] == 14 and not f["problems"] and f["released"] == 1, "normal run, level 5: 14 sites as expected, 14 written and read back, done")
    if LEVEL == 6 and sim.how == "emulated":
        f = r["result"]["level56"]
        check(f["nothing_to_do"] and f["already"] == 14 and not f["written"] and not f["problems"], "normal run, level 6 on a stock camera: nothing to do, nothing written")
    if LEVEL == 10 and sim.how == "emulated":
        f = r["result"]["level10"]
        check(f["complete"] and f["kprint_bytes"] == 0x20000 and f["kprint_header_ok"] and f["initialised"] and f["boottime_bytes"] == 0x20000 and not f["problems"] and f["released"] == 1,
              "normal run, level 10: both coprocessor logs copied out whole, the kprint header and its first line found")
    if LEVEL == 13 and sim.how == "emulated":
        f = r["result"]["level1314"]
        check(f["done"] and f["checks_passed"] and f["as_expected"] == 4 and f["written"] == 4 and not f["problems"] and f["released"] == 1 and f["design"] == DESIGN and f["verb"] == "apply",
              "normal run, level 13 (%s): the checks pass, 4 words as expected, 4 written and read back, done" % DESIGN)
    if LEVEL == 14 and sim.how == "emulated":
        f = r["result"]["level1314"]
        check(f["nothing_to_do"] and f["checks_passed"] and f["already"] == 4 and not f["written"] and not f["problems"] and f["verb"] == "put back",
              "normal run, level 14 on a stock camera (%s): nothing to do, nothing written" % DESIGN)
    if LEVEL in (16, 17):
        import json
        n = len(json.loads((HERE.parent.parent / "modding" / "designs" / (DESIGN + ".json")).read_text(encoding="utf8"))["sites"])
    if LEVEL == 16 and sim.how == "emulated":
        f = r["result"]["level1617"]
        check(f["done"] and f["checks_passed"] and f["as_expected"] == n and f["written"] == n and not f["problems"] and f["released"] == 1 and f["design"] == DESIGN and f["verb"] == "apply",
              "normal run, level 16 (%s): the checks pass, %d word(s) as expected, written and read back, done" % (DESIGN, n))
    if LEVEL == 17 and sim.how == "emulated":
        f = r["result"]["level1617"]
        check(f["nothing_to_do"] and f["checks_passed"] and f["already"] == n and not f["written"] and not f["problems"] and f["verb"] == "put back",
              "normal run, level 17 on a stock camera (%s): nothing to do, nothing written" % DESIGN)
    if LEVEL == 12 and sim.how == "emulated":
        f = r["result"]["level12"]
        check(f["complete"] and not f["problems"] and f["released"] == 1 and sorted(f["ranges"]) == ["command_log", "globals", "group_records", "movie_tables", "unit_records", "workspace", "write_buffers"]
              and f["unit_records_equal_to_the_file"] and f["in_use_by_memory_id"] == {"0x43e": 1, "0x4b8": 1, "0x4af": 1} and f["write_buffer_change_would_take_effect"] is False
              and f["command_log"]["opens_by_memory_id"] == {"0x43e": 2, "0x4b8": 1, "0x4af": 1},
              "normal run, level 12: seven ranges copied out and decoded; the model's open units, its 0x89 division and its command log are reported")
    if LEVEL == 28 and sim.how == "emulated":
        f = r["result"]["level28"]
        check(f["complete"] and not f["problems"] and not f["decode_problems"] and len(f["ranges"]) == 3 and f["released"] == 1
              and f["index"] == {"layout": 3, "tracking": 5, "frames": 7, "afwindow": 9} and f["layout_now"]["kinds"][0]["rect_in_640x480"] == [0, 45, 640, 404]
              and f["tracking_now"]["aspect"] == 4 and f["tracking_now"]["kind_selector"] == 1 and f["frames_now"]["count"] == 1
              and f["frames_now"]["frames"][0]["rect"] == [100, 50, 80, 60] and f["afwindow_now"]["kind_selector_0x244"] == 1
              and f["tables_16x9_rear_panel"] == {"af_window": [0, 38, 640, 404], "remote_send": [0, 38, 640, 404], "tracking": [0, 38, 640, 404]}
              and f["tracking_check_now"]["expected"] == [0, 38, 640, 404] and f["tracking_check_now"]["result"].startswith("FAIL"),
              "normal run, level 28: three ranges copied out and decoded: the ring entries the model filled in, the stock tables, and the tracking "
              "check repeated (a rectangle 7 units off is reported as failing)")
    if LEVEL == 33 and sim.how == "emulated":
        f = r["result"]["level33"]
        check(f["complete"] and not f["problems"] and not f["decode_problems"] and len(f["ranges"]) == 6 and f["released"] == 1
              and f["memory_equals_file"] is True and f["inputs"]["0"]["table_number"] == 31 and f["inputs"]["0"]["variant"] == 6
              and f["contexts"]["0"]["equals"] == "S-Log3 variant 6" and f["contexts"]["CAM"]["equals"] == "S-Log3 variant 6"
              and f["contexts"]["LV"]["equals"] == "S-Log2 variant 2" and f["contexts"]["1"]["equals"] == "all zero (not computed)"
              and f["drive_mode_id"] == "0x8c0" and "outputs" not in f["contexts"]["0"],
              "normal run, level 33: six ranges copied out and decoded: the model's inputs (S-Log3 variant 6), its three computed curves named "
              "by source table, and the tables in memory equal to the firmware file")
    if LEVEL == 34 and sim.how == "emulated":
        f = r["result"]["level34"]
        check(f["complete"] and not f["problems"] and not f["decode_problems"] and len(f["ranges"]) == 8 and f["released"] == 1
              and f["spatial_switch"] == "on (CamNrOnOff 0)" and f["aux"]["row"] == 3 and f["apply_uses_buffer"] == 1 and f["tables_loaded"] is True
              and f["drive_mode_id"] == "0x8c0" and f["temporal_override_0x143ca55"] == 1,
              "normal run, level 34: eight ranges copied out and decoded: the switch, the job's gain and row, the buffer in use and the tables")
    if LEVEL == 35 and sim.how == "emulated":
        f = r["result"]["level35"]
        check(f["complete"] and not f["problems"] and not f["decode_problems"] and len(f["ranges"]) == 21 and f["released"] == 1
              and f["bytes"] == 491520 and f["drive_mode_id"] == "0x8c0" and not f["all_zero_ranges"],
              "normal run, level 35: 21 ranges of display state copied out (491,520 bytes), with the camera core's drive mode")
    if LEVEL == 21 and sim.how == "emulated":
        f = r["result"]["level21"]
        check(f["complete"] and not f["problems"] and not f["decode_problems"] and len(f["ranges"]) == 2 and len(f["ports"]) == 25
              and [x["encoding_type"] for x in f["ports"]] == [(k % 16) + 1 for k in range(25)] and f["released"] == 1,
              "normal run, level 21: two ranges copied out; all 25 RDC objects found with their vtable and port, and their types decoded")
    if LEVEL == 15 and sim.how == "emulated":
        f = r["result"]["level15"]
        check(f["complete"] and not f["problems"] and not f["decode_problems"] and len(f["ranges"]) == 7 and f["window"]["readout"] == [7032, 4688]
              and [x["format_code"] for x in f["output_records"]] == [2, 2, 2, 2] and f["output_records"][0]["buffer_id_by_size"] == "0x2d9" and f["saved_copy_equal"]
              and f["for_a_3840x2560_picture"] == [{"format_code": 2, "bytes": 12288000, "buffer_id": "0x2d9", "fits_the_stock_buffers": True}]
              and f["resize_result"]["takes_every_row"] and f["resize_settings"]["as_emu_rc_fit_assumes"] and f["resize_working_values"]["pixel_aspect_q12"] == 0xD80
              and f["id_table"]["rows"] == 339 and f["id_table"]["end_row_at"] == "0x1faee18" and f["id_table"]["equal_to_the_file"] and not f["id_table"]["has_id_0x43f"],
              "normal run, level 15: seven ranges copied out and decoded: the output records with their format code, the verdict for a 3840x2560 picture, "
              "the resize result and settings, and the id table equal to the camera's DmmCfg.bin")
    if LEVEL == 9 and sim.how == "emulated":
        f = r["result"]["level9"]
        check(f["log_entries"] == ["errlog.bin"] and f["klog_bytes"] == 0x40000 and f["klog_sha256"] == c.sha256(bytes((k * 31 + 7) & 0xFF for k in range(0x40000))) and not f["klog_problems"],
              "normal run, level 9: /log listed and the kernel log buffer extracted byte for byte")
    if LEVEL == 8 and sim.how == "emulated":
        f = r["result"]["level8"]
        n_state = 5 if DESIGN == "og4k_data_v1" else 6
        check(f["complete"] and f["record"] == "stock" and f["sites"] == {"stock": 13, "changed": 0, "OTHER": 0} and len(f["state"]) == n_state,
              "normal run, level 8 (%s): the record and the 13 sites reported, %d pieces of state copied out" % (DESIGN, n_state))
        if n_state == 6:
            check(f.get("sensor_shadow", {}).get("0x01") == 11, "normal run, level 8: the sensor register shadow is parsed (the model holds the file's start value, mode 11)")
    if LEVEL == 7 and sim.how == "emulated":
        l7 = r["result"]["level7"]
        r8 = l7["records"].get("0x8c0", {})
        check(l7["complete"] and not l7["problems"] and l7["modes"] == "30" and r8.get("index") == 10 and r8.get("bytes_different_from_emulated_stock") == 0
              and r8.get("bytes_different_from_emulated_design") == 24 and "0xa100" in l7["records"],
              "normal run, level 7: chain followed; the record of mode 0x8c0 comes back and is compared with the emulated stock and design records")
    if LEVEL == 4 and sim.how == "emulated":
        l4 = r["result"]["level4"]
        check(l4["page_zero_before"] and l4["write_seen"] and l4["restored"] and l4["steps"] == [1, 2, 3, 4, 5] and l4["released"] == 1 and not l4["problems"],
              "normal run, level 4: page zero, write seen, page restored, buffer released")
    if LEVEL == 3 and sim.how == "emulated":
        l3 = r["result"]["level3"]
        check(l3["same"] == 12 and not l3["differs"] and l3["released"] == 1 and not l3["stopped"], "normal run, level 3: eleven pages and one cell reported equal, buffer released")
    if LEVEL == 23 and sim.how == "emulated":
        f = r["result"]["level23"]
        check(f["verdict"] == "READY" and f["design"] == DESIGN and len(f["copies_at"]) == 1 and f["sites"]["stock"] >= 1 and not f["sites"]["target"]
              and not f["guards"]["differs"] and not f["problems"], "normal run, level 23 (%s): one copy found, every guard as in the file, every site stock, READY" % DESIGN)
    if LEVEL == 40 and sim.how == "emulated":
        f = r["result"]["level40"]
        lk = f["looks"]
        check(f["started"] and f["mapped"] and f["code_ok"] and f["task"] and (f["state"] or {}).get("state") in ("RUNNING", "IDLE")
              and lk["guard: slot 1 Y head"]["spare_set"] == 0 and lk["guard: slot 1 C head"]["spare_set"] == 0 and len(lk) == 4,
              "normal run, level 40 (%s): both guards pass, everything mapped, the code image as built, the producer task started and IDLE/RUNNING, "
              "verdict STARTED" % DESIGN)
    if LEVEL == 32 and sim.how == "emulated":
        f = r["result"]["level32"]
        lk = f["looks"]
        check((f["verdict"] or "").startswith("WRITTEN: picture slot 0 holds the fixture") and len(f["writes"]) == 2 and all(w["as_expected"] for w in f["writes"])
              and lk["guard: slot 1 Y head"]["spare_set"] == 0 and lk["guard: slot 1 C head"]["spare_set"] == 0 and lk["after: slot 0 Y head"]["spare_set"] == 0
              and len(lk) == 6, "normal run, level 32 (%s): both guards pass, both planes written with their sums as expected, verdict WRITTEN" % DESIGN)
    if LEVEL == 24 and sim.how == "emulated":
        f = r["result"]["level2425"]
        check(f["done"] and f["checks_passed"] and f["as_expected"] == f["written"] >= 1 and len(f["copies_at"]) == 1 and not f["problems"] and f["verb"] == "apply",
              "normal run, level 24 (%s): the checks pass, every site as expected, written and read back, done" % DESIGN)
    if LEVEL == 25 and sim.how == "emulated":
        f = r["result"]["level2425"]
        check(f["nothing_to_do"] and f["checks_passed"] and f["already"] >= 1 and not f["written"] and not f["problems"] and f["verb"] == "put back",
              "normal run, level 25 on a stock camera (%s): nothing to do, nothing written" % DESIGN)
    if LEVEL in (19, 20) and sim.how == "emulated":
        import json
        ps = json.loads((HERE.parent.parent / "modding" / "designs" / (DESIGN + ".json")).read_text(encoding="utf8"))["patches"]
        n_av, n_lm = sum(1 for x in ps if x["binary"] == "av-cam.bin"), sum(1 for x in ps if x["binary"] != "av-cam.bin")
        n_ld = sum(1 for x in ps if x.get("kind") == "M-leaf-data")          # MP_LD: appFw.so data-segment sites (dsqmenu_v1); 0 for every other design
        n_lm -= n_ld
        f = r["result"]["level1920"]
    if LEVEL == 19 and sim.how == "emulated":
        check(f["done"] and f["checks_passed"] and f["as_expected"] == {"av_cam": n_av, "libmpr": n_lm} and f["written"] == {"av_cam": n_av, "libmpr": n_lm}
              and f["data_segment"]["as_expected"] == n_ld and f["data_segment"]["written"] == n_ld
              and not f["problems"] and f["design"] == DESIGN and f["verb"] == "apply" and f["libmpr_mapping"]["permissions"] == "r-xp",
              "normal run, level 19 (%s): the checks pass, %d + %d + %d sites as expected, written and read back, done" % (DESIGN, n_av, n_lm, n_ld))
    if LEVEL == 20 and sim.how == "emulated":
        check(f["nothing_to_do"] and f["checks_passed"] and f["already"] == {"av_cam": n_av, "libmpr": n_lm} and f["data_segment"]["already"] == n_ld
              and not sum(f["written"].values()) and not f["data_segment"]["written"] and not f["problems"]
              and f["verb"] == "put back", "normal run, level 20 on a stock camera (%s): nothing to do, nothing written" % DESIGN)
    if LEVEL == 27 and sim.how == "emulated":
        f = r["result"]["level27"]
        # each design's result in the joint model, which matches the camera: v1 RAN: SPU (F783), v2 stalls (F786), v3 all three
        want = {"hello_v3": "RAN: SPU+MBP0+MBP1", "hello_v4": "RAN: SPU+MBP0+MBP1", "hello_v2": "NO SIGN OF LIFE"}.get(DESIGN, "RAN: SPU")
        mags = ["HELO", "MBP0", "MBP1"] if DESIGN in ("hello_v3", "hello_v4") else ["HELO", "\x00" * 4, "\x00" * 4]
        check(f["verdict"] == want and f["stores"] == 56 and f["restored"] and f["after"] and f["after"][3] == "as before"
              and [f["records"]["b"][k]["magic"] for k in range(3)] == mags and not f["problems"],
              "normal run, level 27 (%s, joint model): 56 control stores, verdict %s, the codec off again as before, every byte put back" % (DESIGN if DESIGN.startswith("hello_") else "hello_v1", want))
        if DESIGN == "hello_v6":
            j, s0 = f["job"] or {}, f["records"]["b"][0]
            check(j.get("magic_ok") and j.get("guards") == 1 and j.get("tries") == 3 and [t["outcome"] for t in j.get("per_try", [])] == [3, 3, 3]
                  and all(t["y_copy"] and t["c_copy"] and t["canary_words_changed"] == 0 for t in j["per_try"]) and s0.get("flags") == "0x444f000f",
                  "normal run, level 27 (hello_v6, engine model 'copy'): three tries decoded, each done, output equal to the source, canaries intact")
        if DESIGN == "hello_v5":
            g, s0 = f["registers"] or {}, f["records"]["b"][0]
            check(g.get("header_ok") and g.get("passes") == 2 and len(g.get("pass1", {})) == 224 and g.get("fmc_idle") == {0: True, 1: True}
                  and sorted(g.get("changed_between_passes", {})) == ["core0+0x028 (core_global, 0xbf068028)", "core1+0x028 (core_global, 0xbf078028)"]
                  and s0.get("done") == {"block_setup": True, "pass1": True, "pass2": True, "compare": True} and s0.get("words_differing_pass1_pass2") == 2,
                  "normal run, level 27 (hello_v5): the dump decodes: 224 named registers, two passes, the two live words found, both FMCs idle")
    if LEVEL == 26 and sim.how == "emulated":
        f = r["result"]["level26"]
        check(f["verdict"] == "PROGRAM AREA READ" and f["program_area_physical"] == "0x000000043c000000" and f["spu_stub_is_stock"] and f["spu_code_is_stock"]
              and f["mbp0_stub_is_stock"] and f["mbp1_stub_is_stock"] and f["record_area_all_zero"] and not f["problems"],
              "normal run, level 26: the area at 0x43c000000 read; all three stubs and the SPU code stock; the record area empty")
    if LEVEL == 22 and sim.how == "emulated":
        f = r["result"]["level22"]
        check(f["verdict"] == "CODEC ON, RUNNING (+0x80 = 0)" and f["clocked"] and f["program_head_is_stock"] and f["spu_code_is_stock"] and f["record_area_all_zero"]
              and len(f["vcd"]) == 6 and len(f["pbl"]) == 4 and len(f["avcam"]) == 9 and not f["problems"],
              "normal run, level 22: codec clocked and running; six window registers, the stock program head and SPU code, an empty record area")
    if LEVEL == 18 and sim.how == "emulated":
        import json
        ps18 = json.loads((HERE.parent.parent / "modding" / "designs" / (DESIGN + ".json")).read_text(encoding="utf8"))["patches"]
        n = len(ps18)
        import emu_built
        lm_guards = sum(1 for e in emu_built.mp_tables(DESIGN)[3] if not e[2])       # the guards of the mp_lm table, as its header lists them
        f = r["result"]["level18"]
        check(f["verdict"] == "READY" and f["design"] == DESIGN and f["av_cam"]["stock"] + f["libmpr"]["stock"] + (f.get("data_segment") or {}).get("stock", 0) == n
              and not f["problems"] and not f["not_stock"]
              and f["av_cam"]["same"] and f["libmpr"]["same"] == lm_guards and f["libmpr_mapping"]["permissions"] == "r-xp",
              "normal run, level 18 (%s): %d sites reported stock, every guard as in the file, the verdict is READY" % (DESIGN, n))
    if LEVEL in (36, 37, 38) and sim.how == "emulated":
        import json
        dj = json.loads((HERE.parent.parent / "modding" / "designs" / (DESIGN + ".json")).read_text(encoding="utf8"))
        n_s = sum(1 for x in dj["patches"] if x.get("kind") != "M-label")
        n_p, n_t = len(dj.get("pointers", [])), len(dj.get("trees") or ([dj["tree"]] if dj.get("tree") else []))
        f = r["result"]["level3638"]
        if LEVEL == 36:
            check(f["verdict"] == "READY" and f["design"] == DESIGN and f["sites"] == {"stock": n_s, "target": 0, "other": 0} and not f["guards"]["differs"]
                  and f["pointers"]["stock"] == n_p and len(f["trees"]) == n_t and all(x["state"] == "STOCK" for x in f["trees"]) and not f["problems"] and not f["block"]
                  and f["labels"]["runtime"] == f["labels"]["other"] == 0,
                  "normal run, level 36 (%s): %d sites and %d pointers stock, every guard as in the file, no block, the verdict is READY" % (DESIGN, n_s, n_p))
        if LEVEL == 37:
            check(f["done"] and f["checks_passed"] and f["written"] == n_s + n_p + n_t and f["block_made"] == bool(n_p) and not f["problems"] and f["verb"] == "apply",
                  "normal run, level 37 (%s): the checks pass, %d sites, %d pointers and %d tree values written and read back%s, done"
                  % (DESIGN, n_s, n_p, n_t, ", the code block made" if n_p else ""))
        if LEVEL == 38:
            check(f["nothing_to_do"] and f["checks_passed"] is False and not f["written"] and not f["problems"] and f["verb"] == "put back",
                  "normal run, level 38 on a stock camera (%s): nothing to do, nothing written" % DESIGN)
    if LEVEL == 2 and sim.how == "emulated":
        check(r["result"]["level2"]["same"] == 3 and not r["result"]["level2"]["differs"], "normal run, level 2: three ranges reported equal to the update file")
    check(sim.service_writes[sent(s).index(W)][12 + 7:] == lib, "normal run: the bytes that left are the pinned library")
    check(sim.vendor_requests[-1][:3] == (1, 0xC800, 0x2855), "normal run: the stop request was sent")

    for label, files in (("a library already there", {"/tmp/jiritsu/libJit.so": b"someone else's"}),
                         ("this library already there", {"/tmp/jiritsu/libJit.so": lib}),
                         ("a result already there", {"/tmp_wbshd/readcheck_result.txt": b"old"}),
                         ("/tmp/jbusy there", {"/tmp/jbusy": b""})):
        s, sim, stopped = simulate(lib, body_run, files)
        check(stopped and W not in sent(s) and D not in sent(s) and all(sim.fs[k] == v for k, v in files.items()),
              "%s: stops, nothing written, nothing deleted" % label)
    s, sim, stopped = simulate(lib, body_run, {"/usr/share/pmbp/DeviceInfo.xml": b"<other/>"})
    check(stopped and sent(s) == ["SET_FILE_PATH", "GET_FILE2"], "known answer wrong: stops after the first read")

    s, sim, stopped = simulate(lib, body_run, fault="load")
    check(stopped and sent(s).count(D) == 1 and LIB_PATH.decode() not in sim.fs and s.results["ct6"]["write_status"] == ST_LOAD_FAILED,
          "camera cannot load the library: it is still removed, and the run reports no result")
    s, sim, stopped = simulate(lib, body_run, fault="sticky")
    check(s.results["ct6"]["library_on_camera_after"] is True and any("MAY STILL BE" in e.get("text", "") for e in s.events),
          "remove fails: said aloud, recorded")
    s, sim, stopped = simulate(lib, body_run, fault="dead")
    check(stopped and s.results["ct6"]["library_on_camera_after"] is None and "write_error" in s.results["ct6"]
          and sim.vendor_requests[-1][:3] == (1, 0xC800, 0x2855), "camera stops answering during the write: recorded as unknown, stop request still sent")

    s, sim, stopped = simulate(lib, body_run)
    check("JIRITSU_MOUNT" not in sent(s) and sim.mount_log == [], "pre-mounted camera: zero JIRITSU_MOUNT packets sent")
    s, sim, stopped = simulate(lib, body_run, fault="nomount")
    check(not stopped and not sim.unexpected and sent(s).count("JIRITSU_MOUNT") == 2 and sim.mount_log == ["0000", "0001"]
          and not sim.mounted and sent(s).index("JIRITSU_MOUNT") < sent(s).index(W) and sent(s)[-1] == "JIRITSU_MOUNT"
          and LIB_PATH.decode() not in sim.fs,
          "unmounted camera (0x10000004): mounts once, completes run, unmounts in finally")
    s, sim, stopped = simulate(lib, body_run, files={"/tmp/jbusy": b""}, fault="nomount")
    check(stopped and W not in sent(s) and sim.mount_log == ["0000", "0001"] and not sim.mounted,
          "unmounted camera failing mid-session: still unmounts in finally")
    s, sim, stopped = simulate(lib, body_run, fault="mountfail")
    check(stopped and "JIRITSU_MOUNT" in stopped and sim.mount_log == ["0000"] and W not in sent(s) and not sim.mounted,
          "mount failure: stops cleanly with status, writes nothing, sends no unmount")
    s, sim, stopped = simulate(lib, body_run, fault="mountdead")
    check(stopped and "JIRITSU_MOUNT" in stopped and sim.mount_log == ["0000"] and W not in sent(s) and not sim.mounted,
          "mount transport error: stops cleanly, writes nothing, sends no unmount")

    s, sim, stopped = simulate(lib, body_remove_only, {"/tmp/jiritsu/libJit.so": lib})
    check(not stopped and W not in sent(s) and LIB_PATH.decode() not in sim.fs, "--remove-only: removes this script's library, writes nothing")
    s, sim, stopped = simulate(lib, body_remove_only, {"/tmp/jiritsu/libJit.so": b"someone else's"})
    check(stopped and D not in sent(s) and "/tmp/jiritsu/libJit.so" in sim.fs, "--remove-only: leaves a library that is not ours")
    s, sim, stopped = simulate(lib, body_remove_only)
    check(not stopped and D not in sent(s), "--remove-only: nothing there, nothing sent but two reads")

    def stateful(body):                              # guard rules that depend on what was sent before
        s, sim, stopped = simulate(lib, lambda session, cam, _lib: body(cam))
        return stopped, sim, s
    stopped, sim, s = stateful(lambda cam: (select(cam, RESULT_PATH), command(cam, SET_FILE2, b"\x00\xff\x00" + lib)))
    check(stopped and "path selected" in stopped and W not in sent(s), "guard: a write when another path is selected is refused")
    stopped, sim, s = stateful(lambda cam: command(cam, SET_FILE2, b"\x00\xff\x00" + lib))
    check(stopped and W not in sent(s), "guard: a write with no path selected is refused")
    stopped, sim, s = stateful(lambda cam: (select(cam, BUSY_PATH), command(cam, FILE_DELETE2, b"\x00\xff")))
    check(stopped and D not in sent(s), "guard: a delete when another path is selected is refused")
    stopped, sim, s = stateful(lambda cam: (select(cam, LIB_PATH), command(cam, SET_FILE2, b"\x00\xff\x00" + lib),
                                            select(cam, LIB_PATH), command(cam, SET_FILE2, b"\x00\xff\x00" + lib)))
    check(stopped and "second file write" in stopped and sent(s).count(W) == 1, "guard: a second write in one session is refused")
    stopped, sim, s = stateful(lambda cam: command(cam, JIRITSU_MOUNT, UNMOUNT_FORM))
    check(stopped and "JIRITSU_MOUNT" not in sent(s), "guard: unmount without a prior mount in this session is refused")
    stopped, sim, s = stateful(lambda cam: (command(cam, JIRITSU_MOUNT, MOUNT_FORM), command(cam, JIRITSU_MOUNT, MOUNT_FORM)))
    check(stopped and "second JIRITSU_MOUNT" in stopped and sim.mount_log == ["0000", "0001"], "guard: a second JIRITSU_MOUNT in one session is refused")
    check(len(refusals(lib)) == 19, "guard: 19 packets that must never leave are refused")
    global CLEAR_SHA
    saved, CLEAR_SHA = CLEAR_SHA, c.sha256(b"an earlier result")
    R = "/tmp_wbshd/readcheck_result.txt"
    s, sim, stopped = simulate(lib, body_clear_result, {R: b"an earlier result"})
    check(not stopped and R not in sim.fs and W not in sent(s) and sent(s).count(D) == 1, "--clear-result: deletes the result file whose content matches, sends no library")
    s, sim, stopped = simulate(lib, body_clear_result, {R: b"some other content"})
    check(stopped and sim.fs.get(R) == b"some other content" and D not in sent(s), "--clear-result: leaves a result file with other content")
    s, sim, stopped = simulate(lib, body_clear_result)
    check(not stopped and D not in sent(s), "--clear-result: nothing there, nothing deleted")
    stopped, sim, s = stateful(lambda cam: (select(cam, RESULT_PATH), command(cam, FILE_DELETE2, b"\x00\xff")))
    check(stopped and D not in sent(s), "guard: a delete of the result file without the content check is refused")
    s, sim, stopped = simulate(lib, body_run, {R: b"an earlier result"})
    check(not stopped and sent(s).count(D) == 2 and sent(s).count(W) == 1 and s.results["ct6"]["result"]["header_ok"] and sim.fs[R] != b"an earlier result",
          "--clear-result with a run: the earlier result is deleted, then the run goes through and a new result is fetched")
    s, sim, stopped = simulate(lib, body_run, {R: b"some other content"})
    check(stopped and W not in sent(s) and D not in sent(s) and sim.fs[R] == b"some other content", "--clear-result with a run: a result with other content stops the run, nothing written")
    CLEAR_SHA = saved
    check(check_result(canned_result())["complete"] and not check_result(canned_result()[:-3])["complete"], "result check: a cut-off result is reported as not complete")
    return done


# ------------------------------------------------------------ live

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--go", action="store_true")
    parser.add_argument("--remove-only", action="store_true")
    parser.add_argument("--clear-result", metavar="SHA256", help="before the run, delete the helper's result file from the RAM disk, only if its SHA-256 is this (a result already saved here)")
    parser.add_argument("--clear-only", action="store_true", help="with --clear-result: only delete that file; send no library")
    parser.add_argument("--level", type=int, choices=sorted(set(LIBS) | {13, 14, 16, 17, 18, 19, 20, 23, 24, 25, 31, 32, 36, 37, 38, 40}), default=1, help="which pinned build to use (default 1)")
    parser.add_argument("--design", choices=["og4k_data_v1"] + sorted(DESIGN_LIBS), default="og4k_data_v1",
                        help="for levels 5, 6 and 8: whose site table (default og4k_data_v1); for levels 13 and 14: dmmwb4080_v1 or dmmwb4688_v1; "
                             "for levels 16 and 17: outsz2560_v1, og2560e4_v1, og57cp_v1, og57cp_v2, og57cp_v3, dmmslot8_v1, dmmslot8_v2 or lcdfill_v1; for level 18: ogfile2560_hs_v1, ogfile2560_s_v1, ogfile2560_hs_s_v1, ogfile2560_hs_s_v2, ogfile57_v1, ogfile57r300_v1, ogfile57r300m1_v1, ogfile57r300m1_v2, ogfile57r300m1_v3, ogfile57r300m1_v4, ogfilesi2560_v1, ogfilesi57_v1, ogfilesih57_v1, ogfilesih57p1_v1, ogfilesih57p2_v1, ogfilesih57p3_v1 or ogfilesih2560p1_v1; "
                             "for levels 19 and 20: ogfile2560_hs_v1, ogfile2560_hs_s_v1, ogfile2560_hs_s_v2, ogfile57_v1, ogfile57r300_v1, ogfile57r300m1_v1, ogfile57r300m1_v2, ogfile57r300m1_v3, ogfile57r300m1_v4, "
                             "ogfilesi2560_v1, ogfilesi57_v1, ogfilesih57_v1, ogfilesih57p1_v1, ogfilesih57p2_v1, ogfilesih57p3_v1 or ogfilesih2560p1_v1 (the XAVC S-I 4K step, after the state's own), ogfilesh25_v1 (XAVC S 4K 4:2:2 as HEVC, after the state's own); "
                             "for levels 36, 37 and 38: big6_v1 (Sony's HOME custom-key function on movie keys: the Big 6 Home Screen), "
                             "dsqmenu_v7 (the De-Squeeze Display menu item, nine choices, in movie and on stills), "
                             "dsqmenu_v6 (nine choices, movie only: v5 plus 2.55:1 and 1.7V for a 1.7x lens), "
                             "dsqmenu_v5 (seven choices incl. turned-lens pillarbox, labels, a movie custom key; v4 with shorter labels), dsqmenu_v4, dsqmenu_v3, or the earlier dsqmenu_v2 / dsqlabel_v1")
    parser.add_argument("--firmware-shown")
    parser.add_argument("--library-sha256", help="the SHA-256 of the library you reviewed; must equal the pinned one")
    args = parser.parse_args()
    global LEVEL, LIB, LIB_SHA256, DESIGN
    LEVEL, DESIGN = args.level, args.design
    if DESIGN == "og4k_data_v1":
        if args.level not in LIBS:
            raise SystemExit("--level %d needs --design with one of: %s. Nothing was sent."
                             % (args.level, ", ".join(sorted(d for d in DESIGN_LIBS if args.level in DESIGN_LIBS[d]))))
        LIB, LIB_SHA256 = HERE / "helper" / LIBS[args.level][0], LIBS[args.level][1]
    elif LEVEL in DESIGN_LIBS[DESIGN]:
        LIB, LIB_SHA256 = HERE / "helper" / DESIGN_LIBS[DESIGN][LEVEL][0], DESIGN_LIBS[DESIGN][LEVEL][1]
    else:
        raise SystemExit("--design %s has builds of levels %s only. Nothing was sent." % (DESIGN, sorted(DESIGN_LIBS[DESIGN])))
    import os
    os.environ["CT6_DESIGN"] = DESIGN                 # for the emulated helper of the self-test (helper/emu_built.py)
    lib = library()
    if args.dry_run or args.selftest:
        if args.go:
            raise SystemExit("--go cannot be combined with --dry-run or --selftest")
        if args.selftest:
            for line in selftest(lib):
                print("PASS  " + line)
            print("all checks passed; nothing was sent to any device")
        else:
            print("\n".join(dry_run_lines(lib)))
        return
    if not args.go or args.firmware_shown != c.EXPECTED_FIRMWARE or args.library_sha256 != LIB_SHA256:
        raise SystemExit("A live run needs --go, --firmware-shown %s and --library-sha256 with the hash in README.md. Nothing was sent."
                         % c.EXPECTED_FIRMWARE)
    refusals(lib)
    selftest(lib)                                   # the flow must pass on the simulated camera on the day, before the real one
    import ct1_stage2_service as service
    global CLEAR_SHA
    CLEAR_SHA = args.clear_result
    body = body_clear_result if (args.clear_result and args.clear_only) else body_remove_only if args.remove_only else body_run
    run_name = "level%d_run" % LEVEL + ("" if DESIGN == "og4k_data_v1" else "_" + DESIGN)
    with c.Session("clear_result" if (args.clear_result and args.clear_only) else "remove_only" if args.remove_only else run_name, test="CT6") as session:
        session.results.update(firmware_shown_on_camera=args.firmware_shown, level=LEVEL, design=DESIGN)
        inner = service.connect(session)
        try:
            service_session(session, inner, lambda cam: body(session, cam, lib), lib)
        finally:
            time.sleep(3)
            c.print_pnp(session, "after the stop request")
            out = session.results.get("ct6", {})
            print("Library sent: %s. On the camera now: %s." % (
                "yes" if out.get("library_sent") else "no",
                {False: "no (confirmed)", True: "YES", None: "not sent" if not out.get("library_sent") and not args.remove_only else "UNKNOWN"}[out.get("library_on_camera_after")]))
            print("When this test sequence is over, cold boot the camera (battery out for 10 seconds). A cold boot, or a restart, also undoes "
                  "whatever levels 5, 13, 16, 19 and 37 wrote, and ends a level 40 producer: do not cold boot between the steps of one test.")


if __name__ == "__main__":
    main()
