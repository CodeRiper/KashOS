# Kash UI

Desktop UI for **KashOS**: a `no_std` + `alloc` software-rendered Liquid-Glass shell written entirely in Rust.

**Shell** — boot/BIOS animation, lock screen (passphrase or scrambled-keypad PIN, duress passphrase, wipe + auto-reboot),
status icons with camera/mic/screen privacy indicators, Dock, Spotlight, quick settings, **Notification Centre**,
**overview** (Mission Control with live thumbnails and search), **Alt+Tab switcher**, desktop context menu, toasts.
**Desktop styles** — three ready-made looks, **Fusion** (default: Kash menu bar + clear glass, Harmony stadium dock, control panel and
service cards, with Windows-style Snap Layouts/Assist and GNOME-style dynamic workspaces + hot corner), **Kash** and **HarmonyOS**, plus *Custom*.
Top bar, dock, window buttons, quick settings and widgets are independent options (Settings → Desktop Style); the Windows 11 and GNOME
*looks* were removed in Round 6, their *features* (Snap Layouts, Snap Assist, dynamic workspaces, hot corner, overview search, tray-style
status chips, window-button styles) are kept and mixable.
**Liquid-glass controls** — sliders, toggles and segmented controls are refractive clear-glass with spring-animated knobs; Settings →
Appearance has Look / Blur / Edge refraction / Highlights sliders for every glass surface.
**Customisation** — Control Center (shortcut tiles on/off + reorder, slider cards, security row), menu bar (Search / Battery / Wi-Fi items,
date, height, Transparent / Glass / Solid background, status chips), Dock (see below) — all live, all in Settings.
**Dock (Round 7)** — three separate glass pills on one baseline: **apps**, **folders** (Downloads · Documents · Pictures · Trash) and the **All Files** lock pill.
Settings → Desktop & Dock: magnification on/off, zoom amount and spread (`dock_magnify`, `dock_zoom_spread`), icon style (`dock_icon_style` 0 Default · 1 Glass · 2 Tinted), folders-in-their-own-pill on/off, folders left/right of the apps, pill gap, icon spacing, corner roundness, distance from the screen
edge, size, magnification, **Dock transparency** and **shadow** sliders, motion feel (Smooth / Snappy / Bouncy), tooltips, auto-hide, Reset Dock.
**macOS 27 menu bar & Dock (Round 8)** — the menu bar has **no background** by default (titles, clock and icons sit straight on the wallpaper, switch between
white and black to suit it, and get a soft shadow under light ink); *Settings → Desktop Style → Menu bar → Background* = Transparent · Glass (“Show menu bar background”) · Solid,
and *Reduce transparency* turns Transparent into a flat fill. The Dock gets **Zoom amount** (1.25×–2.4×), **Zoom spread** (how many neighbours swell) with a live curve preview, an **icon style**
(Default · Glass layers · Tinted in your accent), **drag a pinned app to reorder it** (neighbours glide aside) or **drag it up and out to remove it** (Remove tag + poof), and one master
**Glass transparency** slider (Appearance) that moves every glass surface and the Dock together.
**Premium Dock (Round 9)** — rebuilt on a strict pixel grid. Researched rules, then applied: every length is a whole pixel and the icon size is even (so icon centres, pill edges, the 1 px dividers
and the running lights all land exactly on pixels, and padding is identical on all four sides of every pill); the pill corner is **concentric** with the icon corner (pill radius = icon radius + padding, icon
radius ≈ 22.4 % of its width — *Corner roundness* at the middle is exactly that, lower is tighter, 1.0 is a full capsule); the Documents / Pictures / All Files icons are real squircle tiles (they were folder
glyphs that looked unlike the rest); rim lights and the Glass finish follow the true squircle edge (they used a rounded rect, up to 0.35–0.5 px off) and are baked into the cached icon bitmap, so Glass costs nothing per frame; the pills
get a gradient rim, a dark hairline and a soft sheen; two-layer icon shadows; dividers fade out at both ends. Motion: the launch bounce is three ballistic hops (parabolas, each lower and shorter, instant rebound);
the pills no longer lift on hover (they stay crisp on the grid, only icons swell); a pressed icon shrinks about its centre; the running light fades and swells in/out; the tooltip glides between icons.
Windows keep an equal margin of air above the Dock (`DockGeom::reserve()`).
**Transparency per surface (Round 7)** — Settings → Appearance → *Transparency by surface*: five liquid-glass sliders (menu bar, windows & sidebars, menus &
popovers, buttons & controls, widgets & overview) from clear to frosted; *Reduce transparency* still wins. **Smooth transformations** — popovers and Dock
stacks/menus grow out of (and shrink back into) the icon that opened them, and a glass volume/brightness HUD slides up above the Dock; both switchable
(Appearance → Motion; *Reduce motion* turns the morph off).
**Window manager** — 8 virtual workspaces, per-workspace auto-tiling (master/columns/rows/grid/spiral), Snap Layouts + Snap Assist,
edge snapping, float/pin/sticky, shake-to-minimise, focus-follows-mouse, gaps, shadows, animation speed (Settings → Windows & Workspaces).
**Dock folders + All Files** — Documents / Pictures / Trash folder stacks (fan-out, open in Files) and a separate **All Files** pill that
opens the whole file system behind a passphrase gate (lockout, idle auto-lock, duress, kernel-verify events — see “All Files”).
**Apps** — Files, Settings (33 panes incl. a GrapheneOS-style Security section, user accounts and widgets), Terminal, **Browser**
(tabs, omnibox search, bookmarks, history, downloads, find-in-page, privacy controls), Notes, **Photos** (real PNG/JPEG/BMP/GIF viewer),
**Videos** (real MJPEG-AVI player with transport controls), Music, Messages, Activity Monitor, Calculator.
**Widgets** — 14 real-data widgets (clock, calendar, world clocks, timer, stopwatch, to-do, quick note, security score, sensor switches,
system, display sliders, notifications, search, power) that can be added, removed and reordered in the flyout, on the desktop, or in Settings → Widgets.
**Low-memory mode** — `Desktop::with_memory(w, h, boot, ram_mib)` picks cache sizes for the machine (≈100 MB laptops → `Low`).
**Sensor kill switches** — GrapheneOS-style *Block all sensors* / *Block all radios* (camera, mic, location, motion, Wi-Fi, Bluetooth).

No OS dependencies: it draws into a `Vec<u32>` framebuffer (`0x00RRGGBB`) and consumes a plain `Input` struct.
Fonts (Inter, DejaVu Sans Mono) are embedded; all icons and wallpapers are procedural.

## Add it to your kernel

```toml
# kernel/Cargo.toml
[dependencies]
kash-ui = { path = "../kash-ui" }      # or copy the crate folder next to your kernel
```

| Need | Detail |
|---|---|
| Global allocator | `#[global_allocator]` with a real heap. Budget **≥ 64 MiB** at 1440×900 (framebuffer ×4 buffers, window layers, glass scratch, icon cache). A 2 MiB bump arena is not enough. |
| FPU/SSE | Enable SSE2 (x86-64) / FP+NEON (AArch64) for the kernel target. Soft-float works but is far too slow. |
| Framebuffer | Linear 32-bit framebuffer from UEFI GOP / Multiboot2 / VBE. |
| Input | Mouse position + buttons + wheel, and key events (PS/2, USB-HID). `pointer.rs` turns raw PS/2 packets into this. |
| Timer | A monotonic `dt` per frame (seconds) and optionally wall-clock seconds. |

## Minimal glue

```rust
use kash_ui::desktop::{Desktop, Input};
use kash_ui::geom::Pt;
use kash_ui::ui::{Key, KeyEv};
use kash_ui::shell::lock::UiEvent;

let (w, h) = (fb.width as i32, fb.height as i32);
let mut ui = Desktop::with_memory(w, h, /* play boot + lock screen */ true, machine_ram_mib());   // < 256 MiB → Low profile
// or Desktop::new(w, h, true) for the Balanced default
ui.sys.unix_secs = rtc_unix_seconds();               // wall clock; the UI ticks it itself afterwards
ui.sys.passphrase = load_passphrase_from_kvault();   // demo default is "kash"
ui.load_fs(kernel::vfs_snapshot());                  // Files / Dock stacks / Photos / Videos show this tree (a labelled demo tree until you do)
ui.set_media_backend(Box::new(KernelMedia::new()));  // file bytes + optional codecs for Photos and Videos (see "Photos & Videos")
ui.set_all_files_kernel_verify(true);                // let the kernel check the All Files passphrase (see "All Files")

loop {
    let input = Input {
        mouse: Pt::new(mouse.x as f32, mouse.y as f32),   // absolute, framebuffer pixels
        left: mouse.left, right: mouse.right,
        wheel: Pt::new(0.0, mouse.wheel_notches as f32),  // NOTCHES, + = scroll down (see "Mouse & scrolling")
        keys: keyboard.drain().map(|k| KeyEv { key: Key::Char, ch: k.ch, ctrl: k.ctrl, shift: k.shift, alt: k.alt }).collect(),
        dt: timer.elapsed_seconds(),                      // clamped inside
        alt: Some(keyboard.alt_down()),                   // or None if you cannot tell (see Alt+Tab)
    };
    ui.frame(&input);
    fb.blit(&ui.screen.px);                               // w*h u32, 0x00RRGGBB

    for ev in ui.take_events() {
        match ev {
            UiEvent::Unlocked => {}
            UiEvent::DuressUnlock => kernel::mount_decoy_vault_and_alert(),   // looks identical to the user
            UiEvent::FailedAttempts(n) => kernel::note_failed_unlock(n),
            UiEvent::WipeRequested => kernel::destroy_vault_keys(),           // wipe-after-N-failures threshold hit
            UiEvent::ShutdownRequested => kernel::power_off(),
            UiEvent::RestartRequested => kernel::reboot(),                    // also fired by the auto-reboot timer
            UiEvent::SleepRequested => kernel::sleep(),
            UiEvent::Locked => {}
            UiEvent::User(e) => kernel::apply_user_event(e),                  // create / delete / passphrase / role / switch (see "Users")
            UiEvent::GuestSession => kernel::start_guest_session(),
            UiEvent::KillSwitches(k) => kernel::apply_kill_switches(k),       // cut/restore camera, mic, GPS, motion, radios (see "Sensor kill switches")
            UiEvent::AllFilesAuth { login, passphrase } => {                  // only with set_all_files_kernel_verify(true) (see "All Files")
                ui.all_files_result(kernel::verify_passphrase(&login, &passphrase));
            }
            UiEvent::AllFilesUnlocked => kernel::grant_full_namespace(),
            UiEvent::AllFilesLocked => kernel::revoke_full_namespace(),
            UiEvent::AllFilesDenied(n) => kernel::note_failed_unlock(n),
        }
    }
    if ui.exit_requested { break; }
}
```

`Input` also has `Default` (mouse 0,0, no buttons, 60 Hz, `alt: None`), so `Input { mouse, left, ..Default::default() }` works.
Idle cost is ~0.2 ms/frame (retained scene + cursor sprite only); animating frames cost 4–15 ms on a 2-vCPU x86 host,
so you can `hlt` until the next input/vsync when `ui.frame` was cheap.

## Mouse & scrolling

* The wheel is in **notches**; `Scroll` converts with `WHEEL_PX = 50` px per notch and applies Settings → Mouse
  (scroll speed, natural scrolling) itself. Positive `wheel.y` = scroll down (same sign as the PS/2 wheel byte).
* Every scroll view has momentum, rubber-band overscroll, a draggable overlay scrollbar and PageUp/PageDown/Ctrl+Home/End.
* `pointer.rs` (host-tested, `cargo test -p kash-ui`) gives you the kernel half:

```rust
use kash_ui::pointer::{Ps2Decoder, Pointer, ENABLE_WHEEL, ENABLE_REPORTING};
// init (after reset): send ENABLE_WHEEL to the mouse as 0xF3,200 0xF3,100 0xF3,80, read id (0xF2): 3 → wheel, then 0xF4
let mut dec = Ps2Decoder::new(mouse_id == 3);
let mut ptr = Pointer::new(w, h);
// for every mouse byte (IRQ12 or polling the controller's aux bit):
if let Some(p) = dec.push(byte) { ptr.feed(&p, &ui.sys); }      // honours sys.tracking + sys.pointer_accel
// every frame:
let input = ptr.take_input(keys, dt, Some(alt_down));            // consumes accumulated wheel notches
```
The decoder resyncs on garbage bytes, drops overflow packets, sign-extends correctly and parses the IntelliMouse wheel nibble.

## Desktop styles

`ui.sys.shell` (`shell::style::ShellCfg`) says how the shell looks; `ui.apply_preset(i)` (0 **Fusion** · 1 **Kash** · 2 **HarmonyOS**; index 3 is
*Custom*, which only appears when you edit a part) swaps the whole bundle live. Names: `shell::style::PRESET_NAMES`. Every part is its own enum, so any
mix works (editing one in Settings flips the preset to *Custom*). Fusion is the default.

| Part | Options |
|---|---|
| Top bar (`bar`) | Mac menu bar · Harmony slim status bar (+ status chips) — height 26–38 px, Transparent (default) / Glass / Solid background (`shell.bar_bg` 1 / 0 / 2), Search / Battery / Wi-Fi items, date next to the clock |
| Dock (`dock`) | Mac magnifying dock · Harmony floating stadium pill (magnification is a separate switch, so Fusion has both) |
| Launcher / Overview | Launchpad · Mission Control (Spaces bar, type to search apps/files/settings) |
| Window buttons (`caption`) | Classic (glowing glyphs) · Harmony (soft pills) · traffic-light dots (left side) |
| Quick settings (`quick`) | Control Center (Mac) · Control panel (Harmony: round shortcut tiles, orderable) |
| Widgets (`widgets`) | off · flyout (Ctrl Alt W) · service cards on the desktop |
| Window-manager features carried over | Snap Layouts, Snap Assist, dynamic workspaces, hot corner (Settings → Windows & Workspaces; preset-dependent defaults) |
| Details | window corner radius, maximise edge-to-edge, glass Look / Blur / Edge refraction / Highlights (Settings → Appearance) |

**Customisation (all live):** Settings → Control Center: eight shortcut tiles (Wi-Fi, Bluetooth, Kash Share, Focus, Dark mode, Clear glass, Block
sensors, Block radios) can be hidden and re-ordered (`shell::style::CcCfg`; **order/visibility apply to the Panel layout**, the Mac layout honours the
slider cards and the security row), slider cards (brightness / volume / glass look), menu-bar items and height (`ui.sys.bar_items`, `ui.sys.shell.bar_height`,
`bar_bg`), Dock options (everything listed under **Dock (Round 7)** above), per-surface transparency (`ui.sys.glass_surf: [f32; 5]`, 0 = clear, 0.5 = stock, 1 = frosted).
The Dock sits at the bottom only (no side/top dock). `ui.sys.dock_geom()` returns the computed Dock metrics; `desktop.dock_pinned()` / `set_dock_pinned(..)` read and restore the pinned-app order the user dragged into place; `ui.sys.dock_reset()` restores the stock Dock.

Widgets show **only data the UI really has** (time/calendar, the live security score and grade, camera/mic state, recent notifications,
brightness/volume). There is no weather or news widget because there is no network source to read.

## Window manager

| Feature | How |
|---|---|
| Workspaces | 8 virtual desktops (`WmCfg::ws_count` mirrors the live count). `Ctrl Alt ← →` switch, `Ctrl Alt 1–8` jump, add `Shift` to carry the focused window. Slide animation, name pill, optional dynamic mode (always one spare, empties vanish — GNOME) and wrap-around. Drag a window thumbnail onto a workspace in the overview to move it. |
| Auto-tiling | Per workspace: Off · Master+stack · Columns · Rows · Grid · Spiral. `Ctrl Alt T` cycles, `Ctrl Alt F` floats/tiles the focused window, gaps and master ratio in Settings. |
| Snap Layouts | Hover a window's maximise button (~0.45 s): 6 layouts (halves, 2/3+1/3, thirds, main+2 stacked, focus centre, quarters). Click a zone to snap. |
| Snap Assist | After snapping, the other windows are offered (live thumbnails) for the empty zones. `Esc` or a click elsewhere cancels. |
| Edge snapping | Drag a title bar to the left/right edge (half), the top (maximise) or a corner; animated preview. `Ctrl Shift ← → ↑ ↓` snap/centre by keyboard. |
| Window options | `Ctrl Alt A` always on top · Window menu → show on all workspaces · shake a title bar to minimise the others (shake again to restore) · double-click title bar to maximise · focus-follows-mouse · open new windows centred · window shadow strength · dim inactive windows · animation speed. |
| Overview | `Ctrl ↑` (or the hot corner): live window thumbnails, click to focus, × to close, workspace strip, drag-to-workspace, type to search apps/files/settings, `Esc` to leave. |
| Alt+Tab | Hold Alt, tap Tab (Shift = backwards), ←/→/Enter/Esc work too. With `Input.alt = Some(..)` it commits when Alt is released; with `None` it commits ~0.9 s after the last Tab. |
| Other | `Ctrl Esc` launcher (Launchpad) · `Ctrl Alt D` show desktop · `Ctrl Alt W` widgets · `Ctrl Space` Spotlight · `Ctrl Shift L` lock · `Ctrl Shift N` Notification Centre · `Ctrl M/W/Q` minimise/close/quit · `Ctrl ,` Settings. |

Host hooks: `ui.push_cmd(Cmd::…)` (`Workspace(n)`, `WorkspaceStep(d)`, `MoveToWorkspace(n)`, `NewWorkspace`, `Tile(mode|255)`, `ToggleFloat`,
`ToggleOnTop`, `ToggleSticky`, `Snap(Zone)`, `ShowDesktop`, `Widgets`, `MissionControl`, `Launchpad`, …) and `ui.sys.wm` (`WmCfg`).

## Security & privacy settings (what the kernel must honour)

Settings → **Security Center, Exploit Protection, Device Unlock, Hardware & Ports, Network Privacy, Data & Sensors**
(+ Privacy & Security per-app pages and Users & Groups sessions). The Security Center shows a posture score computed from the
checks in `security::checks()` and has one-click fixes plus three presets (Standard / Hardened / Paranoid; "Custom" appears when
you deviate). **All of this is UI state in `ui.sys.sec` (`security::SecState`)**; the UI does not secure anything by itself.

*Enforced inside the UI crate:*

| Option | Effect |
|---|---|
| `unlock_pin`, `pin_scramble` | Lock screen switches to a PIN keypad whose digits are re-shuffled on every failed attempt. |
| `wipe_after` | After N failed unlocks emits `UiEvent::WipeRequested` (you destroy the keys). |
| `auto_reboot` | While locked longer than the limit emits `UiEvent::RestartRequested` + `restart_requested`. |
| `prompt_delay` | The Allow button of a permission prompt stays inert for 1 s (anti-tapjacking). |
| `cam_off`, `mic_off`, Lockdown, per-app Allow/Ask/Deny | `Registry::effective()` returns Deny; menu bar indicators and the Privacy Report show live use. |

*State the kernel must read from `ui.sys.sec.cfg` and apply* (and write back if it changes them itself):
memory tagging (`mem_tag`), W^X, KASLR, stack protector, hardened allocator, zero-on-free, JIT/dynamic-code/debug defaults, crash
reports, 2-factor unlock, USB policy (`usb`), Bluetooth/Wi-Fi auto-off timers, DMA guard, hot-plug prompt, MAC randomisation,
DNS mode, connectivity check, time sync, IPv6 privacy, inbound blocking, generic hostname, sensor/storage scope defaults,
clipboard auto-clear, secure paste, EXIF stripping, capture blocking, secure keyboard, guest session (+ wipe), install blocking,
and the per-app flags in `ui.sys.reg.sec(name)` (`AppSec`: compat, jit, dyn_code, debuggable, scoped files/contacts, …).

*Reporting hardware reality:* the "Hardware protections" table shows `ui.sys.sec.hw`. It ships with **demo values**; overwrite it from
your boot code (`HwStatus { source: "KashOS kernel", nx: Feat::On, smep: .., smap: .., iommu: .. }`).
*Live indicators:* call `ui.sys.reg.begin_use("camera-app", Perm::Camera, now)` / `end_use(..)` around real sensor access
(it returns the effective `PS`); log events with `ui.sys.sec.log(now, severity, text)`.
`ui.sys.reg.check("curl", Perm::Network)` is the capability-layer check for CLI tools and drivers.

## Low-memory machines (≈100 MB RAM)

`Desktop::with_memory(w, h, boot, ram_mib)` → `MemProfile::for_ram_mib`: **Low** < 256 MiB, **Balanced** < 2 GiB, **High** ≥ 2 GiB.

| | Low | Balanced | High |
|---|---|---|---|
| Per-window composite snapshots | off (re-composite from the retained layer) | on | on |
| Mission Control backdrop / previous wallpaper | not kept | backdrop not kept | kept |
| Glyph / icon prewarm | minimal | normal | full |

`ui.mem_report()` returns the heap the UI itself holds (screen, scene, wallpaper, window layers, glyph and icon caches), and
Settings → About / Activity Monitor show it. This is the UI's own buffers only, **not** the kernel's footprint. The profile changes
memory and speed only, never what is drawn: `preview verify` (cached vs redraw-everything) reports 0 differing frames under `VPROF=low|balanced|high`.
Rough sizing: framebuffer width × height × 4 bytes × ~3–4 retained buffers + window layers (≈ window area × 4 bytes each);
at 1024×768 that is a few tens of MiB in the Low profile — measure `mem_report().total()` on the real machine.

## Sensor kill switches (GrapheneOS-style)

Settings → **Sensor Kill Switches**, quick settings, Control Center and the shortcuts **Ctrl Alt S** (block all sensors) and **Ctrl Alt R**
(block all radios). Switches: camera, microphone, location, motion sensors, radios. While a switch is on the registry denies every app
(`Registry::effective()`), indicators and the Privacy Report say so, and running sessions are cut mid-use.
**The UI only records the state.** Whenever it changes you get `UiEvent::KillSwitches(KillState { camera, microphone, location, motion, radios })`
(and `ui.sys.sec.cfg` holds it). The kernel **must** power the device down / mask its interrupt / refuse the syscalls to match; until it
does, the switch is a UI promise, not a hardware guarantee. Read `ui.sys.sec.cfg` at boot to restore the saved state.

## Users & accounts

Settings → **Users & Groups** (create, delete, passphrase, administrator, enabled) and a lock-screen picker with a Guest tile.
State is `ui.sys.users`; restore it at boot with `ui.load_users(records, signed_in_login)`. Every change arrives as `UiEvent::User(UserEvent)`:
`Created{login,name,admin}` (make `/Users/<login>`), `PassphraseSet{login,passphrase}` (derive a key with **Argon2id**, store only the
derived key/hash, zero the plaintext), `Deleted`, `AdminChanged`, `EnabledChanged`, `Switched{login}`. `UiEvent::GuestSession` = temporary
session with no access to the owner's files/keys.
**Caveat:** in the standalone UI the passphrase check is a demo comparison on the in-memory record. Real authentication must be done by the
kernel (verify the Argon2id hash on unlock); do not ship the demo check.

## File system, Dock folders and “All Files”

* `vfs.rs`: `Vfs` is a **snapshot** the kernel hands over with `ui.load_fs(vfs::Node)` (re-send it when files change; `Vfs.rev` bumps so Files, the Dock stacks,
  Photos and Videos refresh). Until you do, a **labelled demo tree** stands in. Files, Spotlight, the Dock stacks and the two viewers all read the same tree.
* Dock: **Downloads / Documents / Pictures** folder stacks and the Trash (toggle each in Settings → Desktop & Dock; click = fan-out of recent items, “Open in Files”)
  sit in their **own glass pill**, and the **All Files** lock is a third pill; all pills share one baseline and height (`DockGeom`, `ui.sys.dock_*`).
  The folders pill can be merged back into the app pill, moved to the left, and every spacing/rounding/transparency/shadow/motion value is a setting (persist the `dock_*` fields yourself).
* Normal Files shows only `vfs::HOME_VISIBLE` (Applications, CLI Applications, Drivers, Desktop, Documents, Downloads, Pictures, Music, Videos).
  Everything else (System, Vault, Users, …; `vfs::is_gated`) is reachable only through **All Files**.
* All Files asks for the signed-in user's passphrase (or the duress passphrase, which unlocks a decoy view and emits `UiEvent::DuressUnlock`).
  5 wrong attempts in a row → refused for 30 s, doubling per further failure (cap 10 min). It re-locks after the idle time you choose
  (2 / 5 / 15 / 60 min; any use extends it), when the screen locks (switchable) or via the pill's Lock command. State: `ui.sys.access` (`vfs::Access`).
* **Who checks the passphrase.** By default the UI compares against the in-memory record — **a demo**. For real use call
  `ui.set_all_files_kernel_verify(true)`: the UI then emits `UiEvent::AllFilesAuth { login, passphrase }` and waits (`pending`) for
  `ui.all_files_result(ok)`. Other events: `AllFilesUnlocked` (expose the full namespace to this session), `AllFilesLocked` (withdraw it),
  `AllFilesDenied(n)`. **The kernel must refuse paths outside `HOME_VISIBLE` while the gate is shut** — hiding folders in the UI is not a security boundary,
  and the UI cannot stop a process from reading what the kernel lets it read. Zero the passphrase after verifying.

## Photos & Videos

Both apps read through **one trait object**, so the kernel supplies files and (optionally) extra codecs:

```rust
use kash_ui::media::{MediaBackend, Reader, VideoSource, DecodeOpts, Picture, MediaError};
struct KernelMedia { /* VFS handle, codecs */ }
impl MediaBackend for KernelMedia {
    fn name(&self) -> &str { "KashOS VFS" }                              // anything but "none" turns the demo content off
    fn open(&mut self, path: &str) -> Option<Box<dyn Reader>> { /* len() + read_at(off, buf) over the file, e.g. "Pictures/a.jpg" */ }
    // optional: return Some(..) for formats you decode, None = "not mine" and the built-in decoders try next
    fn decode_image(&mut self, path: &str, bytes: &[u8], o: &DecodeOpts) -> Option<Result<Picture, MediaError>> { None }
    fn open_video(&mut self, path: &str, r: &mut dyn Reader) -> Option<Result<Box<dyn VideoSource>, MediaError>> { None }
}
ui.set_media_backend(Box::new(KernelMedia::new()));
```

*Built in (pure Rust, `no_std`, tested against Pillow reference output and hand-made fixtures — 29 tests in `media/tests.rs`):*

| Format | Support |
|---|---|
| PNG | all colour types and bit depths, tRNS, Adam7 interlace (CRC/Adler are **not** verified) |
| JPEG | baseline + extended sequential Huffman, grey / YCbCr / RGB (Adobe), any chroma sampling, restart markers, **EXIF orientation**; MCU rows stream into a down-scaler (large photos never exist at full size); DC-only fast path for thumbnails |
| BMP | 1–32 bpp, bitfields, top-down / bottom-up |
| GIF | LZW, interlace, transparency, disposal methods, **animation** |
| Video | **AVI with MJPEG video** (idx1 index or a `movi` scan; PCM/other audio tracks are *described* in the info panel) |

*Refused with a named reason (“needs the kernel codec”), never a blank frame:* progressive JPEG, CMYK JPEG, WebP, HEIC, H.264 / VP9 / AV1, MP4 / MKV demuxing,
OpenDML (AVIX) AVI. Plug your own decoder into `decode_image` / `open_video` to add them.
**No audio is played** — the player shows volume/mute and the audio track details, but sound needs your kernel's sound driver; the UI does not pretend.

*Photos:* library grid (thumbnails decoded lazily, one per frame), viewer with fit / 100 % / zoom to cursor / pan / rotate (any angle) / mirror / EXIF-upright,
transparency over a checkerboard, GIF playback, slideshow, info panel, camera strip. Keys: `← →` navigate, `Space` slideshow, `+ - 0 1` zoom, `r l` rotate, `i` info, `Esc` back.
*Videos:* playlist sidebar, clear-glass transport pill (seek bar, ±10 s, skip, speed 0.5–2×, loop, mute, volume), auto-play next, info panel.
Keys: `Space` play/pause, `← →` ±5 s (Shift 30 s), `↑ ↓` volume, `m` mute, `l` loop, `i` info, `[ ]` speed, `, .` frame step, `n p` next/previous.

*Memory:* decode budgets follow `sys.mem_tier` (max side 1280 / 2048 / 2560 px on Low / Balanced / High, byte and frame caps per file). A picture larger than
the budget is **down-scaled while decoding**; the info panel says “reduced to fit memory” and “100 %” then means decoded pixels, not the original.
Decoding is **synchronous inside the frame** (one thumbnail per frame; the viewer shows a loading frame first), so a huge file on a slow CPU will hitch rather than block forever.
Without a backend both apps show **clearly labelled demo art / a demo clip** so every screen can be seen.

## Browser

`apps/browser.rs` (UI) over pure logic in `crate::web::*` (`url`, `html`, `layout`, `tab`, `store`, `privacy`, `pages`, `net`), all `no_std`.

* Tabs (Ctrl T/W, Ctrl 1–9, Ctrl Tab / Ctrl Shift Tab), omnibox (Ctrl L) that classifies input as URL or search, default search engine selectable, bookmarks (Ctrl D),
  history (Ctrl H), downloads, find-in-page (Ctrl F), reload/stop (Ctrl R), zoom, private tabs, per-site tracker/cookie controls.
* Renders an **HTML subset**: headings, paragraphs, lists, links, block quotes, code/pre, tables (basic), forms (GET and POST, url-encoded) and images as labelled
  placeholders. **No JavaScript, no CSS, no image decoding, no plugins** (pages that need JS say so instead of showing a blank page).
* Privacy defaults: tracking parameters stripped (`utm_*`, `fbclid`, …), known tracker hosts blocked, third-party cookies blocked,
  no Referer, `Sec-GPC: 1`, https-first, user-info in URLs dropped (`https://bank.com@evil.test/` shows the real host), sensor permissions
  go through the same registry as native apps.
* Internal pages (offline, rendered by the UI): `kash://start  history  bookmarks  downloads  settings  about  sensors`.
* **Network:** the UI never opens a socket. Implement `web::net::NetBackend` (`start`, `poll`, `cancel`, `save_download`, `name`, `online`)
  in the kernel and hand it over with `ui.set_net(Box::new(..))`. The backend **must** honour `Request::policy`, verify TLS certificates and
  host names, follow no redirects itself (the UI re-applies its rules per hop) and cap the body at `Request::max_body`.
  Persist bookmarks/history/settings with `ui.take_web_state() -> Option<String>` (call each frame; `Some` when changed) and `ui.load_web_state(&str)` at boot.
* **Verified only against `DemoNet`** (canned pages). The sandbox this was built in has no internet, so no live fetch, TLS, redirect chain or
  real-world page has been tested. Real sites will often look plain or break (no CSS/JS) — it is a reader-style browser, not Chromium.

## Widgets

Shared state `ui.sys.wid` (`shell::widgetkit::WidgetSet`): one list for the Windows-style flyout (**Ctrl Alt W**, "Customize" to add/remove/reorder)
and one for desktop cards (Harmony style); Settings → **Widgets** edits the list of the active style. Kinds use only real data:
clock, calendar, world clocks (fixed UTC offsets, no DST table), timer, stopwatch (these count `dt` — call `frame()` at display rate),
to-do, quick note, security score, sensor switches, system (UI buffers + kernel stats), display sliders, notifications, search (→ Browser), power.
Persist with `ui.take_widget_state()` / `ui.load_widget_state(&str)`. Battery/CPU/RAM-in-use come from the kernel: call
`ui.set_host_stats(Some(HostStats { ram_used_kib, ram_total_kib, cpu_pct, battery_pct, charging }))`; without it the widget says "not reported".
There is no weather/news widget (no data source).

## Settings: what is real

Every control in Settings is one of: **enforced in the UI** (appearance, accent, dock, window manager, tiling, hot corner, lock options,
PIN keypad, wipe threshold, kill switches, users, widgets, browser privacy, **Increase contrast** = solid backgrounds, **Reduce motion** =
animations at 3× speed, **Bold text**, **Shake to locate**, **24-hour time**, date next to the clock, Do Not Disturb and *Allow notifications*
for the shell's own banners), **state the kernel must apply** (security/network/hardware options listed above, notification
preferences, Wi-Fi/Bluetooth/volume/brightness), or **dimmed with “Needs kernel support”** (focus schedules, flash-for-alerts,
mono audio, function-key mode, keyboard repeat, automatic time/time zone, “require passphrase after lock”, …) — those have no
backend yet and are not clickable, so the UI does not pretend. When you add a backend, route the setting through `ui.sys` and
replace the `row_unavailable` / `row_note` call with a real control.

**Whenever your own code mutates `ui.sys` directly**, bump the matching revision (`sys.reg.rev`, `sys.sec.rev`, `sys.users.rev`) so retained
windows repaint; the provided methods already do.

## Other hooks

* **Passphrase / duress** — `ui.sys.passphrase`, `ui.sys.duress_pass`, `ui.sys.sec.pin`. Persist them in kvault yourself, never in clear text.
* **Permission manager** — `ui.sys.reg` (`registry::Registry`) per app/CLI tool/driver; replace the seed data in `Registry::new()` with your packages.
* **Settings state** — `ui.sys` (`ui::SysState`): appearance, accent, Dock, tracking/scroll, hot corner, tiling, Wi-Fi/Bluetooth flags,
  Phantom services. Read it to apply changes in the kernel; write it to mirror kernel state. The UI notices
  `reg.rev` / `sec.rev` / `users.rev` changes (use the provided methods, or increment the right `rev` after editing fields directly).
* **`Cmd::OpenUrl(String)`** — open a URL in the Browser from anywhere (widgets, CLI hooks). `ui.push_cmd(Cmd::OpenUrl(..))`.
* **Apps** — implement `app::App` and add a variant to `ui::AppKind` + `desktop::make_app`.
* **Files** — `ui.load_fs(vfs::Node)` hands over the kernel's tree (the demo tree in `vfs::demo_tree()` is only a stand-in); file bytes for Photos/Videos come from `ui.set_media_backend(..)`.
* **Open a file from the host** — `ui.push_cmd(Cmd::OpenFile("Pictures/a.jpg".into()))` routes images to Photos and videos to Videos (Files uses it for double-click).

## Layout

```
src/gfx.rs glass.rs comp.rs   software renderer, Liquid Glass (blur, refraction, specular), compositor
src/anim.rs                   spring animation
src/ui.rs                     immediate-mode widgets, SysState
src/desktop.rs                window manager + frame loop (retained / cached rendering)
src/wm.rs                     tiling engine, snap zones/layouts, caption geometry, workspace helpers (unit-tested)
src/pointer.rs                PS/2 decoder + pointer integrator (tests)
src/security.rs registry.rs   security state/presets/score; app registry + permission model
src/vfs.rs                    file-tree snapshot (`Vfs`, `load_fs`) + All Files gate state (`Access`, lockout, idle expiry, events) (unit-tested)
src/shell/                    dock (apps | folders | All Files pills, stacks, morph), allfiles (passphrase dialog), menubar, overview, snapui (Snap Layouts/Assist), widgets, quick
                              (Control Center / panel), style (ShellCfg/CcCfg/WmCfg, presets), lock/BIOS/boot, overlays, extras (Alt+Tab, desktop menu), notifcenter
src/apps/                     Files, Settings (+ privacy, lock, security, stylepanes, userpane, widgetpane, sensor), Terminal, Browser, tools, ...
                              photos.rs (viewer), player.rs (video), misc.rs (Notes, Music, Messages)
src/media/                    MediaBackend / Reader / VideoSource contract + decoders: inflate, png, jpeg, bmp, gif, avi (MJPEG); tests.rs (29 tests, Pillow-checked)
testdata/                     fixtures for the decoder tests (gen.py makes them; ref_*.rgba are Pillow reference output)
src/web/                      browser engine: url, html (subset parser), layout, tab (history/loading), store (bookmarks/history/settings),
                              privacy (tracker rules), pages (kash:// pages), net (NetBackend contract + DemoNet/OfflineNet)
src/users.rs                  accounts, passphrase records, UserEvent queue
src/shell/widgetkit.rs        widget kinds, add/remove/shift, persistence, timers (unit-tested); widgets.rs draws them
```

## Status / known limits

* Verified on the host (Linux x86-64) with the `preview` crate: PNG/MP4 renders, **140 unit tests** (tiling, snap zones, workspaces, pointer decoder,
  URL/HTML/layout/tab/store/privacy of the browser, users, widget state, the file tree + All Files gate, Dock geometry/signature/reset, the per-surface transparency maths, and the PNG/JPEG/BMP/GIF/AVI decoders against
  Pillow reference output), asserted click-through scenarios (`VSCEN=sens|usr|wid|web|set|af|cust|media|dock|mac|audit|motion`: sensor switches, user creation + lock-screen picker,
  widgets, browser, every Settings pane + the wired options, All Files gate, customisation, photo/video viewers on real files) and a cached-vs-reference equivalence check
  (`preview verify`, `VSCEN=presets|sty|ov|snap|ws|shake|drag|sens|usr|wid|web|set|gl|af|cust|media|dock|mac|audit|motion|demo`, `VPROF=low|balanced|high`): **0 differing frames** (cached retained rendering vs. redrawing everything
  every frame). Idle desktop costs ≈0.35 ms/frame on the dev machine (not measured on a 100 MB laptop).
* Photos/Videos are verified with generated test files (`preview/media/`: patterns, a logo with alpha, an EXIF-rotated JPEG, a GIF, MJPEG AVIs) and the Pillow-checked
  unit tests — **not** with real-world camera files at scale. Real camera JPEGs are often progressive or have unusual markers: the viewer says so and refuses rather than guessing.
  Decoding is synchronous and unoptimised (no SIMD), and there is no audio output.
* **All Files** in the standalone UI is a demo gate (see “File system, Dock folders and All Files”): only the kernel can actually withhold files.
* **Never built for a bare-metal target** — the target could not be installed in the sandbox. The crate is `#![no_std]` and compiles
  against `core`+`alloc` only, but expect small fixes at first link (allocator, SSE flags, `libm`).
* Fusion / Kash / HarmonyOS are **inspired recreations of signature features** (Snap Layouts + Assist, dynamic workspaces, hot corner, stadium dock,
  control panel, service cards), not clones: no vendor assets, fonts or logos are used (all procedural). Not included: Windows jump lists / pin editing /
  Copilot-style features, GNOME extensions, HarmonyOS cross-device “super device” features, weather/news feeds. The Windows 11 and GNOME looks (taskbar, Start,
  Activities, GNOME top bar) were removed on purpose. Names are descriptive only; rename the presets if you ship commercially.
* Customisation limits: Control Center tile re-ordering applies to the Panel layout only; the Dock is bottom-only; the menu-bar items you can hide are Search, Battery and Wi-Fi.
* **Volume / brightness HUD**: it appears when `ui.sys.volume` / `ui.sys.brightness` change (Control Center sliders, Ctrl+Alt+↑/↓ = volume, + Shift = brightness) and shows the
  *UI's* value. Those keys emit `Cmd::Volume(±1)` / `Cmd::Brightness(±1)`; **the kernel must apply them** to a real mixer / backlight (there is no sound driver in the UI, and none is faked).
* **macOS 27 research (Sept 2026 sources: MacRumors, 9to5Mac, Public Space)** drove the Round 8 look. *Not* done: the menu-bar overflow arrow, the light-grey Dock indicator for apps that
  keep a background process (there is no background-process model), Dock *Clear* icon appearance, and Apple's single master slider's three-notch preview (the master slider exists, without notches).
  Pixel-exact fidelity is not claimed — it is an inspired recreation with no vendor assets.
* **Round 9 Dock research** (Apple's published Dock behaviour and third-party analyses of it) set the rules above: concentric corners, an icon corner radius of ≈ 22.4 % of the width with a continuous (squircle) corner, a launch bounce of about three
  hops, a magnification that falls off like a Gaussian. The exact Apple numbers are not public, so the bounce height (½ icon), hop timing (0.46 / 0.34 / 0.25 s) and the zoom curve are **approximations**, not measurements of macOS. The centred Dock can sit
  0.5 px off the exact screen centre when its total width is odd (a pixel-snapped layout cannot be symmetric then). Not done: Genie / Scale minimise-effect choice, auto-hide delay/speed sliders, per-app Dock badges.
* **Tinted icons** recolour whatever pixels the icon draws (luminance → accent ramp), so it is a per-frame pixel pass over each icon (cheap, but the first thing to skip on a very slow machine).
* **Transparency** is a rendering parameter of the software compositor (tint opacity and blur radius per surface); it is not true see-through to other windows beyond what the glass blur already samples.
* Dock customisation, per-surface transparency and the HUD/morph switches live in `ui.sys` and are **not serialised** (no config format yet); `dock_sig()` hashes them if you want a cheap change detector.
* Security settings are state, not enforcement (see above); the hardware table is demo data until your kernel reports.
* Kill switches, user accounts and passphrases are UI state + events; the kernel must act on them (see the sections above).
* Browser: reader-style HTML subset, no JS/CSS/images; tested only with `DemoNet` (no live internet in the build sandbox). Omnibox has no text
  selection / clipboard yet.
* Messages/Music are UI prototypes with sample content (Photos and Videos are real viewers; see above).
* Widgets show system data only; battery/CPU need `set_host_stats`.
* Fonts are Inter (SIL OFL 1.1) and DejaVu Sans Mono (Bitstream Vera licence); keep their notices when you ship.

## Try it on a PC first

```
cargo build --release -p preview
target/release/preview video out/demo.mp4     # full desktop tour
target/release/preview boot  out/boot.mp4     # BIOS → logo → lock → duress
target/release/preview sec   out/sec.mp4      # security panes   · lock → PIN/auto-reboot  · wm → Mission Control/Alt+Tab/tiling/Notification Centre
target/release/preview presets out/p.mp4   # Fusion / Kash / HarmonyOS tour (also: ov, snap, ws, sty, shake, drag, gl = liquid-glass controls)
target/release/preview af    out/af.mp4    # Dock folder stacks + All Files gate (wrong passphrase, lockout, unlock, idle lock)
target/release/preview cust  out/cust.mp4  # customisation: Control Center tiles, menu bar, glass tuning
target/release/preview dock  out/dock.mp4  # Dock: separate pills, magnification, stacks, Settings sliders, per-surface transparency, volume/brightness HUD (PNGs next to the mp4)
target/release/preview mac   out/mac.mp4   # Round 8: transparent menu bar on several wallpapers, zoom amount/spread, icon styles, drag-reorder / drag-out + poof (PNGs next to the mp4)
target/release/preview audit out/audit.mp4 # Round 9: asserts the Dock's pixel alignment in 9 states (sizes, presets, spacing, merged pill, after hovering) — fails loudly if any edge leaves the grid
target/release/preview motion out/motion.mp4 # Round 9: contact sheet of the launch bounce, press, running-light fade and tooltip glide (PNGs next to the mp4)
target/release/preview media out/media.mp4 # Photos + Videos on the real files in crates/preview/media (PNG/JPEG/GIF/AVI, refusal states)
target/release/preview decode crates/preview/media/Pictures/desk-setup.jpg 2048   # time + peak heap of the built-in decoders on one file (writes <file>.out.png)
VSCEN=presets target/release/preview verify # cache equivalence on one scenario · plain `verify` = the long demo
VSCEN=media VPROF=low target/release/preview verify   # also: web usr sens set af cust gl dock  ·  VPROF=low|balanced|high (balanced can take several minutes)
target/release/preview set out/set/set.mp4 1280 800   # every Settings pane + wired-option clicks (PNGs next to the mp4)
target/release/preview bench                 # frame cost
```
