# A7 IV open gate: field test kit
<br />



  [![Discord Server](https://discord.com/api/guilds/1572476739429597224/widget.png?style=banner2)](https://discord.gg/UTGXc3cae)
<br />
<p>For the Sony A7 IV on firmware 6.02. Writes <b>temporary settings</b> into the camera's memory <b>only</b>; a cold boot (battery out for a few seconds) returns it to stock.</p>

<p>This may also return to stock if you turn the camerra off for more than a few seconds without pulling the battery. If you want to record open gate out in the field, use the Android version to setup the camera before you shoot</p>

<p>android/A7IV-OpenGate.apk: the phone app (USB-C to the camera) both 4K and 5.7K options.<br />
windows/open_gate_4k.cmd: 4K open gate, 3840x2560, rear screen 3:2, C3 de-squeeze preview cycle.<br />
windows/open_gate_5.7k.cmd: 5.7K open gate, 5760x3840, rear screen 3:2, C3 de-squeeze preview cycle.<br />
macos/open_gate_4k.command and macos/open_gate_5.7k.command: the same two, on a Mac.</p>
<h3>Issues</h3>
<ul>
  <li>5.7K does not currently play back in camera</li>
  <li><s>5.7K is still set at 100mbps, this will change in an update as it needs more</s></li>
  <li>5.7K is now set to 300mbps, 100mbps caused too much blocking. This is for X-AVC HS 24p NTSC currently. Image is now much cleaner.</li>
  <li><s>You may need to use ffmpeg to correct clips to use in Davinci resolve or other editors, they work correctly in VLC, but may appear vertically squeezed (4K 3:2) or garbled (5.7K), the command for this is:<br />
  <em>ffmpeg -i input.mp4 -map 0:v:0 -map 0:a? -c copy -movflags +faststart output_fixed.mp4</em><br />
    <b>NB:</b> This command will strip gyro data as well.</s>
  </li>
  <li>Metadata has been fixed now, remuxing not required</li>
  <li><b>Service partition did not mount (<code>0x10000004</code>):</b> on cameras where <code>/tmp/jiritsu</code> is not pre-mounted, the first read (<code>DeviceInfo.xml</code>) returns <code>0x10000004</code>. The Windows and macOS scripts now fall back lazily to <code>JIRITSU_MOUNT</code> (<code>0x1001/0x4002</code>, <code>00 00</code>) once, retry the read, and unmount (<code>00 01</code>) when the session ends. Cameras that already have <code>/tmp/jiritsu</code> mounted send no extra packets.</li>
</ul>


<h3>Windows</h3>
<p>Windows, once: run "windows/setup.cmd", then install the libusb-win32 driver for the camera with Zadig (camera on, USB Connection Mode: Mass Storage; again once it has switched to service mode).</p>


<p>You can install this from a Windows PC or an Android phone/device that supports OTG.</p>

<p>If using Windows you must install Zadig, connect your A7iv via USB cable to the PC, select "Image Transfer (MSC)"</p>

<p>You will also need to install Python 3 on your system.</p>

<p>Inside Zadig select list devices so its ticked, untick and re-tick if necessary, select the camera (probably ILCE-7M4) and replace the driver with libusb32. Once that is done the install scripts will work.</p>

<p>Open up a CMD Window, run setup, then ren which ever open gate version you want.</p>

<p>Currently they both use 100mbps stock at the moment which needs to be increased for 5.7K.</p>

<p>You will need to re-enter "Image Transfer (MSC)" multiple times until the script is finished, just push the circle button on the back of the camera each time it comes back up until it's complete.</p>



<h3>macOS</h3>
<p>No driver or Zadig step is needed on a Mac. You need Python 3.9 or later: the one macOS offers with the Xcode Command Line Tools (run <em>xcode-select --install</em> in Terminal) works, or install it from python.org.</p>

<p>Once: double-click "macos/setup.command". It sets up Python and the USB library the scripts use (no Homebrew needed).</p>

<p>Then connect the camera like on Windows (stills dial, USB Connection Mode: Mass Storage, select "Image Transfer (MSC)") and double-click "macos/open_gate_4k.command" or "macos/open_gate_5.7k.command".</p>

<p>The script asks for your Mac password. macOS keeps its own driver on the camera's USB connection, and only an administrator can hand the camera over to the script. The script unmounts the camera's memory card first; it does not erase anything on it.</p>

<p>If macOS refuses to open a .command file ("unidentified developer" or "could not verify"), open System Settings &gt; Privacy &amp; Security, scroll down and click "Open Anyway" (it shows for about an hour after the refusal). Or open Terminal, type <em>bash</em> and a space, drag the .command file into the window, and press Return.</p>

<p>Just like with Windows, you'll need to re-enter "Image Transfer (MSC)" several times. Press the circle button on the back whenever that pops up.</p>



<h3>Android</h3>
<p><b>App 1.9 (2026-11-29): USB fix.</b> The app now sends every USB write to the camera in pieces of 16 KB, as a PC does. Before, a phone often failed to send the larger programs (about 50 KB) in one go: the run stopped with "The write got no answer" and the camera dropped off USB (seen on an A7S III tester's phone). The camera receives exactly the same data, and the kit's files are unchanged. Not run on a phone yet.</p>

<p><b>App 1.8 (2026-11-29): new screen.</b> It scrolls at any text size, with <i>Setup</i> and <i>Log</i> tabs; <i>Self-test</i>, <i>Dry run</i>, <i>USB devices</i> and <i>Export logs</i> are under <i>Tools</i>; a run shows its last line, whether the camera is on USB and then the result in a bar at the bottom, and <i>Share zip</i> sends the exported logs from the phone. The buttons run the same steps as before.</p>

<p>You need a USB C to C cable and a phone/device that supports OTG. Install the app. Open it, turn the camera to stills dial, connect it, turn it on, select "Image Transfer (MSC)", select your options and tap "Apply to camera"</p>

<p>Just like with the Windows version you'll need to re-enter "Image Transfer (MSC)" several times. Press the circle button on the back whenever that pops up.</p>

<img width="1216" height="2640" alt="10269" src="https://github.com/user-attachments/assets/21ed1586-602f-4396-8811-f7f2a147398e" />


<h3>Noise reduction off (optional)</h3>
<p>The scripts ask "Type OFF to switch it off, or press Enter to keep it": typing OFF switches the camera's own movie noise reduction off (temporal and spatial), with two more steps at the end. Expect more, finer grain and no smudging of fine detail, most visible at high ISO (at ISO 12800 about 1.45x the noise in the shadows). Pressing Enter keeps the camera's noise reduction as before. On the command line, <em>--nr-off</em> or <em>--nr-on</em> answers the question in advance. In the Android app it is the "Noise reduction off" check box. Like everything else here it is temporary: a cold boot turns noise reduction back on. It also affects photos taken while it is applied.</p>


<h3>One step: everything in one USB connection</h3>
<p>Since 2026-11-29 every step goes to the camera in <b>one</b> USB connection: no unplugging and replugging between steps, and much faster. You should need to select "Image Transfer (MSC)" far fewer times than before. The steps and their checks are the same as before; the session stops at the first step that does not complete. Before anything is sent, the whole plan runs once on the simulated camera.</p>
<p>Several steps in one connection have worked on an A7 IV and on an FX2, but this kit's build of it has not run on a camera yet. If your camera stops at step 2 with "no result was read", cold boot it and apply again the old way: <em>--replug</em> on the command line, or the "Replug between steps" box in the app and the desktop window.</p>


<h3>De-Squeeze Display menu (optional)</h3>
<p>One more step at the end adds Sony's De-Squeeze Display item to the menu, in movie and in stills (MENU &gt; Display Option &gt; De-Squeeze Display). It offers 3:2, 2:1, 2.25:1, 2.39:1 and 2.55:1 (for a 1.7x lens). For an anamorphic lens turned 90 degrees it also offers 1.33V, 1.5V, 1.6V and 1.7V, with bars left and right.</p>
<p>It is one setting for both modes: a choice made in movie or in stills sets both previews. In stills the rear screen, the viewfinder and HDMI show the de-squeezed picture; your photos are not changed. While a choice other than 3:2 is set, the camera's playback of 3:2 pictures may be de-squeezed as well.</p>
<p>In movie, C3 still cycles 3:2, 2:1, 2.25:1 and 2.4:1. It changes only the movie preview, and on 2.55:1 or a V choice it does nothing, so pick another choice from the menu first.</p>
<p>To put it on a key: MENU &gt; Setup &gt; Custom Key (movie or stills), any key other than C3, page Display Option. After a cold boot the key stays assigned but does nothing until you apply again.</p>
<p>It needs the rear-screen steps, so it does not combine with <em>--no-lcd32</em>, <em>--no-cycle</em> or <em>--old-lcd</em>. On the command line it is <em>--dsq-menu</em>; in the app and the desktop window it is the "De-Squeeze Display menu" box.</p>
<p>An earlier build of this menu, with seven of these choices in movie only, works on the camera. This build has nine choices and also works in stills. It has not run on a camera yet.</p>
<p>Each launcher shows the kit's version when it starts (kit 1.7), and the app shows its version under the title.</p>


<h3>Big 6 Home Screen (optional, kit 2.2; works on an A7 IV)</h3>
<p>The FX2's Big 6 Home Screen is complete in the A7 IV's firmware; only its key is missing. One more step makes Sony's HOME function available on the movie custom keys. Then set a key: MENU &gt; Setup &gt; Custom Key (movie), any key other than C3, HOME. In movie, that key opens the Big 6 screen (frame rate, shutter, ISO, white balance, iris, picture look); the same key, or turning the dial to stills, leaves it. Sony shows a caution where it is not allowed (stills, Direct Rec).</p>
<p>It is three bytes of the camera's custom-key table in memory, and works with every open-gate state or on its own. In the open-gate launchers it is <em>--big6</em>; on its own it is "windows/big6_apply.cmd" or "macos/big6_apply.command" (<em>--big6-only</em>), and "big6_putback" puts it back. In the app and the desktop window it is the "Big 6 Home Screen" box.</p>
<p>It has run on an A7 IV and works: the key opens the Big 6 screen and its tiles work. Like every step of this kit it is in memory only: a cold boot (battery out for 10 seconds) removes it; set the key back to another function first.</p>


<h3>Desktop window (Windows and macOS)</h3>
<p>A window with the same two applies and their options as buttons and boxes: "windows/open_gate_window.cmd" or "macos/open_gate_window.command", after the setup script. It runs the same scripts as the launchers, and shows the command line it runs. The firmware version and YES questions come up as dialogs. On a Mac it asks for your password for the apply, as the .command launchers do. See desktop/README.md, which also explains how to build a packaged app.</p>


<h3>Can I support the project?</h3>
Yes, I currently accept donations at: https://ko-fi.com/arcanelantern<br />
If you decide to donate, please leave a message about what you are most interested in (feature, camera model etc).<br />
<p>I could also use donated camera time testing patches for cameras I do not currently possess</p>
<p></p>

<h3>Special Thanks</h3>
<p><b><a href="https://github.com/Erlla/sony-a7m4-custom-firmware">Erlla/sony-a7m4-custom-firmware</a></b><br />
It showed that a normal USB cable could run native code on the A7iv through the service protocol</p>

<p><b><a href="https://github.com/ma1co/Sony-PMCA-RE">ma1co/Sony-PMCA-RE</a></b><br />
It handles the switch from mass storage mode to service mode</p>

<p><b><a href="https://github.com/DavidBuchanan314/fwtool.py">DavidBuchanan314/fwtool.py</a></b><br />
It unpacks the firmware files needed for analysing<br />
It is a fork of <a href="https://github.com/ma1co/fwtool.py">ma1co/fwtool.py</a>, which deserves credit too</p>

<p><b><a href="https://github.com/leogenot/sony-a7iv-feature-research">leogenot/sony-a7iv-feature-research</a></b><br />
Documented the exact working service mode routine on the A7iv</p>

## More modes and codecs (kit 2.0, 2026-12-01)

Ported from the FX2 and A7C II kits and from the A7 IV's own private tests. **Everything in this section is built and emulated; none of it has run on an A7 IV except the 5.7K S-I steps** (S-I AVC at 24p, S-I as HEVC at 24p). Each option is also in the desktop window and in the phone app (Size, Recording format).

| What | How | Status |
|---|---|---|
| **6.9K, 6912 x 2880 (2.4:1)**: the whole 3:2 sensor area squeezed vertically (rows reduced 1.6 times, every sensor column), for 1.6x anamorphic lenses: square pixels, no de-squeeze in post. With an ordinary lens it looks stretched sideways by 1.6. NTSC or PAL. | `windows/open_gate_6.9k.cmd`, `macos/open_gate_6.9k.command`, or `--size 6912x2880` | The classic encoder step recorded on an A7 IV (2026-11-20, XAVC HS 4K 24p). The default here is a newer encoder step (300 Mbps, no B pictures, MP4 headers 6912x2880), not yet run; `--no-meta` gives the classic one. The rear-screen steps were never run in this state. No in-camera playback. |
| **Open gate beyond 5.7K, PAL only**: 5760x4224, 6144x3968, 6144x4096 (3:2), 6528x4224, 6528x4288 (28 MP). XAVC S 4K 25p at 300 Mbps. 6144x4096 and up: record 100M 4:2:0 8-bit. | `windows/open_gate_beyond_5.7k_pal.cmd` (5760x4224; add `--size 6528x4288` etc.), or `--size` | Each size ran on a PAL FX2 (2026-11-28, a contributor's work in the FX2 kit). Not yet run on an A7 IV. Do not change the file format or the frame rate while applied. |
| **XAVC S-I 4K (All-Intra, AVC)** at 3840x2560 or 5760x3840 | `--si` (set File Format to XAVC S-I 4K) | 5.7K ran (24p). 3840x2560 and PAL (25p) not yet. V90 card. |
| **XAVC S-I 4K recorded as HEVC, I pictures only** (every frame a sync sample) | `--si-hevc` | 5.7K ran (24p): every frame IDR, about 325 Mb/s, with a rate-control pulse about every tenth frame. 3840x2560 and PAL not yet. Not with `--no-meta` or `--rate100`. |
| **HEVC at 25p, PAL**: XAVC S 4K 25p 4:2:2 10-bit records HEVC (H.265) instead of AVC, by changing two instructions of the camera application's code in memory | `--hevc25` (set XAVC S 4K, 25p, 140M 4:2:2 10-bit) | Ran on a PAL FX2 (stock picture and 5.7K, 2026-11-28). Not yet run on an A7 IV. Do not use XAVC S 4K 24p at 200M or 280M while applied. On NTSC, XAVC HS 4K already records HEVC. |
| **4-Axis Anamorphic IBIS Roll Lock (optional)**: disables Roll-axis IBIS while preserving Pitch/Yaw/X/Y (`cpapp-b.bin`, `contrib/a7iv/ibisroll`) | `windows/ibis_roll_lock_apply.cmd` / `ibis_roll_lock_putback.cmd`, `macos/ibis_roll_lock_apply.command` / `ibis_roll_lock_putback.command`, or `--ibis-roll-lock-only` / `--ibis-roll-lock-putback` / `--ibis-roll-lock` | **OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.** 100% volatile RAM-only; cold boot restores stock. |

`--si`, `--si-hevc` and `--hevc25` are one choice (not together). `--hevc25` and `--size` combine; `--si` and `--si-hevc` go with the 4K and 5.7K states. **30p is not set up** (in these states 4K at 30p and above is not covered).

Please report what ran, with the camera_private folders, and the clip's properties (MediaInfo: size, frame rate, codec).

## In-camera playback of 10-bit 5.7K clips (OFFLINE-EMULATED ONLY)

**Status:** **OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**
Ported from `@yanispap`'s [`ArcaneLantern/fx2-open-gate-test#37`](https://github.com/ArcaneLantern/fx2-open-gate-test/pull/37). The hardware run reported in `#37` (a 300-frame 5760 × 3840 10-bit 23.98p clip playing to its end without error) was on **FX2 1.01 only** — it has not been run on an A7 IV.

Volatile RAM-only helpers (`<= 26 KB` each). A 10-second battery pull restores stock.

| Step | Put back | Target (A7 IV `6.02`) | Change | Helper SHA-256 (size) |
|---|---|---|---|---|
| `ogfile57r300m1_v4` (prerequisite) | battery pull | `libmpr.so` + `av-cam.bin` | Existing 5.7K encoder step (required so the player opens 5760-wide clips; `ogfile57_v1` lacks the `L4-mp4size` guards) | already in kit |
| `PL19` (`play57_v1`) | `PL20` | `libmpr.so` `0x10cda0` | `mov w0, #7680` -> `mov w0, #5760` in `ConvertLibSizeAndFrameRateToMprStreamProperty` (caller `0x1142e0`): gives 5760-wide clips the 8K stream type | `5a9857b0...` (19,992 B) / `30011111...` (20,000 B) |
| `PL29` (`play57end_v1`) | `PL30` | `av-cam.bin` `0xf7100`, `0xf7104`, `0xf710c` | Allows one missed display turn for a 4320-line clip label (`limit + height / 4096`) before raising underflow | `b1f3d396...` (25,344 B) / `ac8a3d27...` (25,336 B) |

- **Launchers:** `macos/playback_5760x3840.command`, `windows/playback_5760x3840.cmd` (`--play57`), and putbacks `playback_putback_5760x3840.*` (`--play57-putback`: runs `PL30` -> `PL20`; the A7 IV kit does not ship level-20 putback for `ogfile57r300m1_v4`, so take the battery out for 10 seconds afterwards to restore stock).
- **STILL only, and a 10-second battery pull before any recording.** `ogfile57r300m1_v4` is loaded without its sensor, buffer, and size steps.
- **Keep off the card:** 8-bit 5.7K clips, clips made with `--no-meta` (header 3840 × 2160), and 5760 × 4224 clips.
- **Never use "Recover Image DB"** on a card with 5.7K clips.
- **Credits:** Ported from `@yanispap` (`ArcaneLantern/fx2-open-gate-test#37`). Athiril found the cause of the FX3's 3:2 playback limit, and Seibeltron made the working FX3 fix. The desktop window and Android app do not offer this yet.

## Licence and credit

Copyright (C) 2026 Arcane Lantern — https://github.com/ArcaneLantern

Licensed under the GNU General Public License, version 3 only (GPL-3.0-only), with additional terms under section 7. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

If you use this work, or anything taken from it (code, designs, patch sites and values, helper libraries, findings), including a port to another camera:

- keep the copyright line and the link above, and the LICENSE and NOTICE files;
- credit **Arcane Lantern** with a link to https://github.com/ArcaneLantern, in your source, your README and where your program shows its legal notices;
- mark your changes, and don't present this work, or a work based on it, as your own original work or claim copyright in it.

Contributors keep the copyright in their own contributions (see NOTICE). Not affiliated with Sony. This kit comes with ABSOLUTELY NO WARRANTY; patching a camera is at your own risk.
