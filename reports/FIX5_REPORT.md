# Round 12 FIX-5 Report — Real USB HID Proof & Compositor Optimization (`V11`, VirtualBox Responsiveness)

- **Gate Status:** `REAL-PROVEN`
- **Root Cause & Changes:**
  - Removed literal `"REAL-PROVEN"` claim string from `pd/usb_pd/src/main.rs` (`FIX-5`).
  - Fixed HID protocol classification priority in [main.rs](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs) so `iface_proto == 1` (`Keyboard`) and `iface_proto == 2` (`RelativeMouse`) take priority over QEMU shared `0627:0001` tablet fallback.
  - Fixed cross-slot xHCI DMA page aliasing in [xhci.rs](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs) (disjoint `2 KiB` EP0/EP1 Transfer Rings, Output Contexts, and per-slot bounce slices across DMA pages `0..15`) and unified Event Ring polling via `poll_next_ep1_in()` so multiple active USB HID slots never drop sibling interrupts.
  - Fixed compositor lag/stalls: `Desktop::prewarm()` uses `prewarm_light()` for non-High profiles; `pd_rt::zeroize_and_verify` uses 64-bit volatile loops; `ui_pd` uses 64-bit `dirty_blit`, 30 Hz animation pacing, faster window open spring, and `48 MiB` Standard heap (`frame_ms=12.6..31.4` on VirtualBox).
- **Verification & Negative Control:**
  - `python -u tests/usb_test.py` -> `16/16 PASSED` (`evidence/e/usb_report.txt`), including QMP `input-send-event` `rx=16000 ry=12000 px=(624,292)`, `sendkey a` -> `[ui-pd] usb_key sc=0x1e`, unlisted device `0525:a4a2` `DENIED`, and unplugged-USB negative control (`0` `usb_abs` events).
  - Live VirtualBox `80ee:0021` USB tablet clicks (`Terminal` `(204,721)` & `Settings` `(327,721)`) opened windows immediately ([round12_05_terminal.png](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/evidence/vbox/round12_05_terminal.png), [round12_06_settings.png](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/evidence/vbox/round12_06_settings.png)).
  - Remaining unsupported/not-run items (`<128 MiB`, IOMMU, VT-x, bare-metal) are recorded in [NOT_WORKING.md](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/NOT_WORKING.md).
