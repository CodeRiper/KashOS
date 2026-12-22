# KashOS Architectural & Engineering Decisions

**Date:** 2026-12-01
**Version:** KashOS v0.3-hardened

---

## DEC-001: Lock-Free `SharedInputPage` for Pointer & Keyboard Dispatch

- **Context:** Sending individual seL4 synchronous IPC messages (`sel4_send` / `sel4_call`) for every 8042 PS/2 byte and 128 Hz USB HID packet coupled input driver latency directly to compositor rendering latency and risked queue stalls.
- **Decision:** Allocate a single shared 4 KiB page (`INPUT_RING_VADDR`, magic `INPUT_RING_MAGIC`) containing two lock-free single-producer/single-consumer ring buffers (`ps2` and `usb`) mapped into `input-pd`, `usb-pd`, and `ui-pd`. `ui-pd` coalesces high-rate motion packets up to frame cadence while processing every button press/release (`ring_btn_changed`) and keystroke (`ring_key_sc`) immediately.
- **Tradeoff / Risk:** Adds 4 KiB shared memory between input producers and the unprivileged compositor `ui-pd`; contains zero secrets or storage capabilities.

## DEC-002: Hardware 128 Hz CMOS RTC IRQ 8 Pacing for `usb-pd`

- **Context:** Polling xHCI Event Rings inside a `sel4_yield()` loop at priority `210` caused 100% starvation whenever `ui-pd` (priority `235`) rendered animations, dropping USB HID button-release events and freezing mouse clicks.
- **Decision:** Route hardware CMOS RTC IRQ 8 (`IOAPIC` pin 8, vector `0x38`, PIO `0x70..=0x71` limited strictly to `usb-pd` after `rootserver` reads initial boot RTC UNIX time) to an `seL4_Notification` bound to `usb-pd`, and set `[pd.usb] prio = 238` in `system/kash.toml`. `usb-pd` programs Periodic Interrupt Rate (`128 Hz`), blocks via `sel4_wait`, clears RTC Register `C` (`0x0C`), acknowledges the IRQ capability, and drains up to 8 xHCI EP1 IN reports per tick.
- **Tradeoff / Risk:** Grants `usb-pd` exclusive narrow IOPort access to CMOS ports `0x70..=0x71` (zero disk/NIC/framebuffer access); IRQ-paced blocking eliminates polling busy-waits cleanly on single-vCPU VMs.

## DEC-003: VirtualBox vs. QEMU USB Tablet (`0x80ee:0021` vs. `0x0627:0001`) HID Layout

- **Context:** VirtualBox Full-Speed USB Tablet (`VID=0x80EE`, `PID=0x0021`) transmits an 8-byte HID report with 16-bit X at `bytes[4..6]` and Y at `bytes[6..8]`, whereas QEMU `usb-tablet` (`0x0627:0001`) places X at `bytes[1..3]` and Y at `bytes[3..5]`. Furthermore, VirtualBox default OHCI controllers steal Full-Speed USB devices from xHCI unless disabled (`--usb-ohci=off --usb-xhci=on`).
- **Decision:** Parameterize `HidDeviceKind::AbsoluteTablet { max_x, max_y, x_off, y_off }` per device VID/PID in `usb_pd`, parse xHCI Interface & Endpoint descriptors (`desc_t == 5`), decode Transfer Event Endpoint ID from `trb.control >> 16` per xHCI Spec §6.4.2.1, clear `STS_EINT` / `IMAN.IP` cleanly, and configure VirtualBox templates with `--usb-xhci=on --mouse=usbtablet`.

## DEC-004: Compositor Animation & Blit Latency Optimization

- **Context:** Opening complex Liquid Glass windows (e.g., Settings `880x608`) from `Spring::new(0.0, 0.36, 0.7)` rendered an invisible first frame and 10+ heavy frames (`>1 s` total fade-in), while `is_animating()` spun `sel4_yield()` at priority `235`, starving peer PDs and making clicks feel sluggish.
- **Decision:**
  1. Start window `open` spring at `0.65` with crisp critically damped duration `0.14s` (`Spring::new(0.65, 0.14, 1.0)`) so clicks give immediate visual response.
  2. Cap background animation redraws at 30 Hz (`anim_cycles = cycles_per_sec / 30`) with wall-clock `dt` up to `0.067s`, fix clock accumulation across animation frames, and yield cleanly once per iteration.
  3. Add a 64-bit word row-skip fast path in `UiCompositor::dirty_blit` so unchanged scanlines skip per-pixel MMIO diffing.

## DEC-005: Type-Level `UnlockProof` Guard & Single `SysFacts` Source of Truth

- **Context:** Round 12 audit found an empty-passphrase UI bypass (`V1`), hardcoded `+5:30` IST timezone offset (`V2`), and conflicting `ps` / security / privacy counts across UI widgets, terminals, and consoles (`V3`, `V5`, `V6`, `V7`).
- **Decision:** Require `UnlockProof::Kernel(KernelVerified)` to call `Desktop::enter`, remove the empty-passphrase shortcut (guarded with an inverse `--features test-bypass` positive control for testing only), route all time formatting through hardware CMOS RTC + `SysClock::local_civil()`, and populate `SysFacts` strictly from live PD IPC probes (`CheckSource::Measured`, `CheckSource::Enforced`, `CheckSource::ConfigOnly` excluded from score).

## DEC-006: `RamProfile::Standard` 48 MiB UI Heap Budget

- **Context:** Under `-m 512` RAM (`RamProfile::Standard`), allocating `16–24 MiB` for `ui-pd` caused allocation exhaustion on `1280x800` framebuffer compositors due to Liquid Glass scratch canvases, lock blur buffers, and retained window layers (`4 MiB` per full-screen buffer).
- **Decision:** Allocate `48 MiB` (`24 x 2M`) to `ui-pd` on `RamProfile::Standard` (leaving `~397 MiB` free untyped RAM on 512 MiB configurations) while keeping `Low` (`<=256 MiB` RAM) at its compact 2x upscaled single-buffer budget.

## DEC-007: Fixed-Deadline Duress Timing Equalization (`no-duress-equalize` Inverse Control)

- **Context:** Early-exiting the KashFS keyslot scan once Slot 7 matched a duress passphrase created a measurable `6.094%`–`19.8%` timing discrepancy against an invalid passphrase, leaking coercion via timing side channel.
- **Decision:** Evaluate all `SLOTS` (`0..8`) uniformly without early exit, equalize failure I/O (`rng.fill`, `write_block(0, ...)`, `flush()`), and pad total unlock latency to a fixed per-tier deadline (`Store::open_with_deadline` / `Fs::mount_with_deadline`). Maintain an opt-in Cargo feature `no-duress-equalize` strictly as a failing positive control (`tests/duress_timing_test.py`: 1000 runs mean diff `0.315%`, p95 diff `2.073%`; broken feature fails at `111.207%`).

## DEC-008: Strict USB Mass Storage Default-Deny & Exact BAR0 Sizing

- **Context:** Default `system/usb_allowlist.toml` contained boot-time `MassStorage` entries (`0x46f4:0x0001`, `0x0781:0x5583`), violating default-deny on unconfirmed block storage; additionally, `storage-pd` over-allocated `0x2000` bytes on AHCI `BAR5` (`0x81084000`), colliding with ICH9 EHCI `BAR0` (`0x81085000`) and failing `usb-pd` spawn with `Err(6)`.
- **Decision:** Remove all `MassStorage` rules from `system/usb_allowlist.toml` (explicit user airlock gesture required before any block storage mount), implement real MMIO/DMA `EhciController` (`pd/usb_pd/src/ehci.rs`), parse interface descriptors cleanly for both xHCI and EHCI via shared `parse_cfg_iface0`, and bound AHCI & EHCI `mmio_bytes` to exact `0x1000` (4 KiB). Leave UHCI and OHCI honestly marked `NOT-WORKING` until host drivers exist.

## DEC-009: Synchronous Terminal Output & Audited `unsafe` Block Ledger

- **Context:** Line-by-line `Terminal::say` typewriter animation queued command output across 15+ full-window frames, causing visible CLI lag (`ps`, `help`) on software compositors; meanwhile `UNSAFE.md` lacked exact per-block justification and enforcement.
- **Decision:** Push shell output synchronously to `Terminal.lines` (`1`-frame latency), and enforce an automated per-block `UNSAFE.md` ledger via `tools/audit_unsafe.py --check` (`UNSAFE-DOC-AUDIT` inside `tools/no_fake_check.py`, `828` audited entries across `pd/`, `0` undocumented).

## DEC-010: Real VirtualBox COM `IMouse` & Native WinRT OCR Verification

- **Context:** `VBoxManage controlvm` in VirtualBox 7.2.22 lacks `putmouseevent`, and Win32 `SetCursorPos` relies on foreground GUI focus/capture, while un-OCRed screenshots left clock consistency (`V2`) and `GUI` vs `/dev/tty3` `ps` consistency (`V3`) manually verified.
- **Decision:** Drive VirtualBox pointer motion/clicks via VirtualBox COM `ISession::Console::Mouse` (`tools/vbox_mouse.ps1`, supporting both `PutMouseEvent` and `PutMouseEventAbsolute`) and run native `Windows.Media.Ocr.OcrEngine` (`tools/win_ocr.ps1`) + pixel-diff checks across all 7 hypervisor mouse configs (`tests/round12_leftovers_test.py`).


## DEC-011: Sandboxed `.kapp` v2 Protection Domains with Root CNode Slot Recycling (2026-12-06)
- **Context:** Round 12 left desktop applications running in-process inside `ui_pd`, and naive monotonic root CNode slot allocation (`st.dest_slot`) exhausted the 4096-slot root CNode limit (`Untyped Retype: Destination node offset #4096 too large`) after repeated Dock app open/close cycles.
- **Decision:** Run all 9 visible Dock apps (Terminal, Files, Settings, Browser, Notes, Calculator, Photos, ActivityMonitor, About) as standalone Ed25519-signed `.kapp` v2 ELF protection domains spawned by `rootserver` (`app_launcher.rs`) with zero ambient FS/net caps (`badge=0` / manifest-gated IPC only, isolated per-app `InputRing` + shared `AppSurface` frame, volatile zeroization on exit). Partition child slots using `APP_SLOT_STRIDE = 144` with a `free_slot_ranges` recycle list and tail coalescing in `close_kapp_by_badge`.
- **Consequences:** App crashes or hostile syscall probes cannot read raw framebuffer caps, other PDs' memory, or unauthorized endpoints, while opening/closing apps repeatedly across long sessions never leaks root CNode slots. (`seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.)

## DEC-012: Retained-Scene Compositor Caching & Clean Window Footer UI (2026-12-06)
- **Context:** `Desktop::frame()` never cleared `self.windows_force_dirty`, full-client-area glass blur over opaque `.kapp` windows and `ui_pd` busy-spin (`sel4_yield()`) kept frame times high (~500 ms idle) and starved `prio 224` `.kapp` apps, and apps displayed a bottom `[terminal-app badge=10] dlist IPC: 0 fb caps` debug footer.
- **Decision:** Clear `self.windows_force_dirty = false` at frame end, restrict `draw_remote_window()` glass blur to the `42 px` titlebar (`WIN_TITLE_H`), cache static lock/idle desktop frames (`lock_scene_valid`, `frame_clean`), synchronize shared `InputRing` `head`/`tail` via volatile reads/writes, drop the `ui_pd` busy-spin yield, scope dock bounce animations to `MemProfile::High`, and remove all bottom IPC/telemetry status footers from `.kapp` surfaces.
- **Consequences:** Idle UI frame latency dropped to `ui_p50=0.4ms` / `ui_p95=0.7ms` under QEMU selftest, keyboard/mouse events reach `.kapp` PDs reliably, and all 9 Dock windows render cleanly without debug chrome.

## DEC-013: Hidden Unimplemented Media/Messaging Dock Entries (2026-12-06)
- **Context:** No real audio output driver (`Audio`) or cellular/IP messaging transport (`Messages`/`Player`) exists in the microkernel yet.
- **Decision:** Keep `Music`, `Player`, and `Messages` hidden/unexposed rather than shipping placeholder or simulated UI views (`NO FAKE / NO SIMULATION` rule). Classify them honestly as `UNSUPPORTED` in `NOT_WORKING.md`.
- **Consequences:** Every Dock icon exposed to the user launches a real, verified, signed `.kapp` PD with working input/output.

## DEC-014: USB Airlock Read-Only RAM Scratch Sanitizer over Direct Block Mount (2026-12-09)
- **Context:** Mounting untrusted USB MassStorage filesystems directly into kernel/storage PDs exposes `kashfs_pd` and user zones to malformed partition tables, symlink/executable drops, and BadUSB composite-device escalation.
- **Decision:** Keep USB host drivers (`usb_pd`) isolated with zero `kashfs` or app caps. Default-deny hubs, composite interfaces, and MassStorage before unlock (`NOT-RUN`); after explicit Settings approval, read SCSI BOT blocks (`READ(10)`) solely into an isolated RAM scratch area (`usb-airlock`), validate magic bytes/content types, reject executables (`blocked_executable_elf`), and admit clean non-executable objects in RAM only.
- **Consequences:** Raw disk images show `0` USB artifact hits after session/lockdown, and malformed/executable payloads cannot reach `.kapp` cells.

## DEC-015: Revoke `net-pd` PCI `0xCF8..=0xCFF` Slot Before PCI `0x0CF9` Hardware Reset (2026-12-09)
- **Context:** On seL4 x86_64, `IOPortControl` enforces disjoint non-overlapping port ranges; because `net-pd` holds PCI config ports `0x0CF8..=0x0CFF` in CNode slot `10` (32-bit `CONFIG_ADDRESS` spans `0xCF8..=0xCFB`), rootserver's attempt to issue `0x0CF9..=0x0CF9` during lock-screen `Restart` failed with `IOPortControl: Some ports in range already in use`. Also `UiEvent::RestartRequested` passed `mr0 = 2` instead of `mr0 = TERM_CMD_SHUTDOWN, mr1 = 2`.
- **Decision:** Fix `UiEvent::RestartRequested` IPC arguments and record `net_cnode`/`net_cnode_bits` in `HW_GATE` so `hardware_reboot_or_shutdown(true)` revokes `net-pd` slot `10` immediately before issuing `0x0CF9` and writing `0x02` -> `0x06`.
- **Consequences:** Hardware reboot works cleanly from lock screen under seL4 strict IOPort capability disjointness without pre-allocating a shared/leaked `0xCF9` cap.

## DEC-016: Non-Blocking Compositor Input Pause & Slow-TCG Animation Step Cap (2026-12-09)
- **Context:** While `Desktop::is_animating()` ran in `ui-pd` (priority `235`), `sel4_nbrecv(EP_UI)` with `dt = raw_dt.min(0.067)` spun continuously on CPU without yielding to priority-`224` `.kapp` PDs (`Notes`, `Terminal`) for `20–25s` in QEMU TCG.
- **Decision:** Set `AWAITING_APP_PAINT_BADGE` when forwarding actionable input (`kind == 2` / `INPUT_KIND_KEY`) to `Settings`, `Terminal`, or `Notes` so `ui-pd` yields on `sel4_recv(EP_UI)` until the app flushes, and raise the animation `dt` cap to `0.25` when TCG frames exceed `250 ms`.
- **Consequences:** `.kapp` PDs respond immediately under both interactive input tests and rapid 9-app Dock walkthroughs without regressing fast-frame smoothness.

## DEC-017: Per-User Secret-Keyed Zone Isolation Over Admin Override & Strict CLI No-Canned Policy (2026-12-09)
- **Context:** Multi-user systems that let administrators read any user's zone by role bypass weaken user-level confidentiality; meanwhile embedded `#![no_std]` shells cannot pull external `Cargo.lock` digest crates cleanly without workspace lockfile churn.
- **Decision:** Key every user zone (`/Users/<login>` and `UserAccountStore` zone buckets) strictly by keys derived from that user's own secret so neither `bob` nor an `admin` account can read `alice`'s zone without `alice`'s secret. Enforce `Admin` role + `<= 300 s` re-auth TTL in both `policy_pd` (`OP_POLICY_SUDO_AUTH`/`OP_POLICY_SUDO_CHECK`) and `ShellState`. Implement pure-Rust FIPS 180-4 SHA-256 and BLAKE3-256 directly in `kash-ui-core/src/hash.rs` and forbid un-interpolated multi-word status literals in `terminal.rs`/`term_ext.rs` via `UI-CANNED-OUTPUT`.
- **Consequences:** Strong 3-user isolation passes independent unit, positive-control, QEMU, and VirtualBox gates with zero extra crate dependencies.

## DEC-018: Compositor Fast-Paths, `ShadowStamp` Shift-Add & Hierarchical `dirty_blit` (2026-12-14)
- **Context:** Under single-threaded QEMU TCG software MMIO and VirtualBox 60 Hz budgets, full-screen redraws during `window_drag`, `dock_magnify`, `lock_to_desktop`, and `workspace_switch` exceeded `33.0 ms` (`dock_magnify`) or caused redundant LFB bus transactions.
- **Decision:** Replace `/ 255` integer division in `ShadowStamp` with shift-add SWAR blending and `row_span` bounds, quantize `IconCache::level_for` to `{32, 64}`, add `blit_icon_fast`, cache `pill_strip_glass` before pill shadows, skip expensive tooltip shadow/`stroke_rrect`/`pbg` hashing while `Dock::busy()`, cache `ws_osd_cache` and `drag_bg` border strips, and use `MACRO_PX = 64` + `CHUNK_PX = 16` coalescing on top of `p_sl == s_sl` fast row comparison in `dirty_blit`. Wait `24` frames after `op 2` (`window_drag`) `CloseWindow` teardown so `op 3` (`dock_magnify`) benchmarks Dock magnification without leftover closing-window pixels.
- **Consequences:** All `6` compositor operations pass simultaneously at `p95 <= 14.26 ms` on QEMU TCG (`<= 33.0 ms`) and `p95 <= 7.197 ms` on VirtualBox 7.2 (`<= 16.7 ms`), while visual fidelity at rest (`glass_style` tooltips/pills, full shadows) stays intact.

## DEC-019: Resolution-Aware `ui_heap_pages_for` & `MemProfile::Low` `1x1` Wallpaper Guard (2026-12-14)
- **Context:** Keeping a flat `40 MiB` (`20 x 2 MiB`) UI heap for `<= 512 MiB` guests caused OOM panics (`8,294,400 B` failed) at `1920x1080` and `2560x1600` scaling resolutions, while `MemProfile::Low` (`-m 80`) keeps `desktop.wp` at `1x1` (`0x001A_1C23` solid backdrop), causing out-of-bounds panics in `can_dock_only` and `cards_cache`.
- **Decision:** Add `ui_heap_pages_for(ram_mib, fb_w, fb_h)` (`88 MiB` at `>= 1.8 Mpx`, `144 MiB` at `>= 3.0 Mpx` when `>= 384 MiB` RAM) shared identically between `rootserver::ui` and `ui_pd`, and fall back to solid `0x001A_1C23` whenever `self.mem == MemProfile::Low || self.wp.px.len() != screen.px.len()`.
- **Consequences:** Low-RAM QEMU (`64 MiB` CLI-only, `80 MiB` Desktop) and all `6` GOP resolutions (`800x600..2560x1600`) boot cleanly with `0` `2M` retype failures or panics.

## DEC-020: Unified Hardened `pd_rt::heap::FreeListAllocator` Across All 13 PDs & Shared `pd_rt::updater` (2026-12-15)
- **Context:** Hardened allocator invariants (per-allocation pre/post redzones, zero-on-free, delayed quarantine reuse) previously covered only select PDs, while five device/policy PDs (`input_pd`, `policy_pd`, `refmon_pd`, `net_pd`, `storage_pd`) omitted `#[global_allocator]` and `cell_pd` maintained a duplicate A/B updater module. Meanwhile hardware MTE does not exist on `x86_64`.
- **Decision:** Require every PD package in `pd/Cargo.toml` (all `13/13` binary/lib crates) to wire `pd_rt::heap::FreeListAllocator` as `#[global_allocator]`, move multi-image `AbImageSet` (`Kernel`, `Rootserver`, `PdImage`) into `pd_rt::updater` behind `feature = "updater"`, and enforce strict `"Not available"` / `"UNSUPPORTED on x86_64"` reporting for MTE in `kash-ui-core` so UI posture never claims hardware MTE on `x86_64`.
- **Consequences:** All `13` PD binaries share one tested hardened allocator with compile-time negative feature flags (`no-hardened-alloc`, `no-update-verify`) as positive controls.

## DEC-021: Freestanding Multicall `busybox.elf` for Linux ABI L3 with Honest L4–L6 Scope Exclusion (2026-12-15)
- **Context:** Host `/bin/busybox` in WSL is dynamically linked against `/lib64/ld-linux-x86-64.so.2`, which violates L6 scope and `kash-linux-abi`'s static ELF model, while `x86_64` musl-gcc emits SSE/string intrinsics unless constrained.
- **Decision:** Compile freestanding static `tests/fixtures/linux_bin/busybox.elf` (`9,784 B`) in WSL with `-ffreestanding -fno-builtin -static -nostdlib -fno-pie -no-pie -mno-sse -mno-mmx`, extend `kash-linux-abi` with general ModR/M/SIB ALU/shift/div/jcc/cmovcc execution, `argc`/`argv`/`envp` stack setup, and real in-cell VFS/mmap/futex syscalls for L1–L3, and keep `L4–L6` / dynamic glibc / Firefox / Chromium explicitly `NOT-WORKING` / `UNSUPPORTED`.
- **Consequences:** Real compiled Linux multicall `busybox.elf` applets (`selftest`, `echo`, `uname`, `id`, `cat`, `false=1`) execute inside isolated `cell-pd` under QEMU and VirtualBox with zero fake stubs.

## DEC-022: Hybrid GPT+MBR + SeaBIOS Legacy Boot Path Sharing Exact Disk Layout for 32-bit EFI Macs (2026-12-15)
- **Context:** Older/mixed Apple MacBook models with IA-32 EFI firmware cannot directly execute `BOOTX64.EFI` without maintaining a separate 32-bit-to-64-bit EFI thunk, while Apple's BIOS CSM boots standard MBR sectors.
- **Decision:** Keep the **exact same single disk layout** (`LBA 0` MBR -> `LBA 1..33` GPT -> `LBA 2048` FAT32 ESP -> `LBA 262144` KashFS Partition 2) for both `kashos-uefi.img` and `kashos-bios.img`: embed Stage 1 MBR in `disk[0:446]` (preserving Protective+Hybrid MBR partition table `446..512`), place BIOS Stage 2 in the unused alignment gap `LBA 34..96`, and extract 64-bit `kernel.elf` `PT_LOAD` segments into contiguous ESP `\EFI\BOOT\KSEG.BIN` alongside `ROOTSRV.ELF`. Display remains GOP-only (CLI/serial on SeaBIOS without EFI GOP).
- **Consequences:** Identical binary images (`kashos-uefi.img == kashos-bios.img`) boot natively on both OVMF UEFI and SeaBIOS MBR without partition layout drift.

## DEC-023: Default-Deny External USB Hubs vs Chipset Internal Hub Allowlist & Unlocked Hub HID Routing (2026-12-15)
- **Context:** MacBook Pro mid-2012 internal keyboard/trackpad sit behind the integrated Intel Panther Point Rate Matching Hub (`8087:0024`), whereas external USB hubs (`0409:55aa` etc.) must remain default-denied before unlock to prevent BadUSB / rogue storage injection.
- **Decision:** Explicitly allowlist chipset hub `0x8087:0x0024` (`class = "Hub"`) while keeping unknown hubs default-denied at boot, implement real EHCI split-transaction & xHCI routed downstream enumeration (`enumerate_ehci_hub`, `enumerate_xhci_hub`), expose unlocked `USB_CMD_HUB_APPROVE` (`0x0507`) via `usb allow <hub|vid:pid>`, attach single-interface HIDs behind the approved hub, and keep downstream `MassStorage` and nested hubs denied.
- **Consequences:** Both pre-unlock hub default-deny and post-unlock HID functionality behind a USB hub are proven cleanly in QEMU without weakening airlock guarantees.

## DEC-024: Retire Obsolete M12 `tests/p8_apps_test.py` Legacy String Harness (2026-12-16)
- **Context:** `tests/p8_apps_test.py` booted `kashos-uefi.img` expecting monolithic `cell_pd` M12 serial strings (`[m12-terminal]...`, `[m12-files]...`, `[m12-settings]...`, `[m12-browser]...`, `[MILESTONE M12] ...: SUCCESS`). In Round 13 (`R13-3`, `R13-4`, `R13-7`) and Round 12 (`FIX-6`), in-process M12 app demos were replaced by isolated `.kapp` v2 PDs (`apps_pd`), silent release builds, and dedicated tests (`tests/click_every_dock_app_test.py`, `tests/hostile_apps/run_all.py`, `tests/r13_7_hardening_linux_test.py`).
- **Decision:** Delete `tests/p8_apps_test.py` cleanly per Round 14 Finding `F-5` rather than keeping dead assertions for removed M12 strings. Coverage for Terminal, Files, Settings killswitches, Browser/gateway, and signed A/B updates rests on `tests/click_every_dock_app_test.py`, `tests/hostile_apps/run_all.py`, `tests/r13_4_security_test.py`, and `tests/r13_7_hardening_linux_test.py` (and `R14-2` will add `app_host` `G-UI-FREEZE` verification).
- **Consequences:** Zero obsolete legacy-string test failures remain in `tests/`.

## DEC-025: Retire Pre-Isolation `F8` `tests/pg_settings_panes_test.py` Until `R14-2` Restores 33-Pane Settings (2026-12-16)
- **Context:** `tests/pg_settings_panes_test.py` bypassed the lock screen with removed debug key `F8`, pressed `F7` for removed `[provenance]` debug prints, and asserted in-process `ui-pd` serial logs (`[ui-pd] switched to settings pane: ...`) from before `FIX-1` (no lock bypass) and `R13-3` (isolated `apps_pd` Settings cell). Because `R13-3` replaced the 33-pane `kash-ui-core` Settings UI with an 8-row thin wrapper in `apps_pd/src/bin/settings.rs`, 33-pane Settings is genuinely `NOT-WORKING` until `R14-2` (`app_host` + `G-UI-FREEZE`) restores the original `kash-ui-core` panes inside isolated PDs.
- **Decision:** Delete obsolete `tests/pg_settings_panes_test.py`, remove its dead row from `tests/run_all.py`, update `claims.json` `C-20` honestly to `NOT-WORKING` awaiting `R14-2` `app_host` restoration, and rewrite `tests/pb_provenance_test.py` to execute live `tools/no_fake_check.py` + `tests/test_no_fake_check.py` instead of reading a stale `F8` serial log (`evidence/pb/qemu_serial.log`).
- **Consequences:** `run_all.py --fresh` no longer masks `pb_provenance_test` behind a pre-`FIX-1` log, and `C-20` accurately reflects current `NOT-WORKING` status until `R14-2`.
