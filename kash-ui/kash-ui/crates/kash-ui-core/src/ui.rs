//! Immediate-mode UI context: input, drawing helpers, widgets, system settings.
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::glass::*;
use crate::icons::*;
use crate::mathf::*;
use crate::text::*;
use crate::theme::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Key { Char, Enter, Backspace, Delete, Left, Right, Up, Down, Home, End, Tab, Escape, Space, PageUp, PageDown, F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12 }

#[derive(Clone, Copy, Debug)]
pub struct KeyEv { pub key: Key, pub ch: char, pub ctrl: bool, pub shift: bool, pub alt: bool }

#[derive(Clone, Debug, Default)]
pub struct Io {
    pub mouse: Pt,
    pub down: bool,
    pub pressed: bool,
    pub released: bool,
    pub right_pressed: bool,
    pub click_count: u32,
    pub wheel: Pt,
    pub keys: Vec<KeyEv>,
    pub dt: f32,
    pub time: f32,
    /// Is the pointer allowed to hover/click things in this context (not blocked by something above)?
    pub hot: bool,
    pub focused: bool,
}

impl Io {
    pub fn local(&self, origin: Pt) -> Io {
        let mut o = self.clone();
        o.mouse = Pt::new(self.mouse.x - origin.x, self.mouse.y - origin.y);
        o
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AppKind { Files, Settings, Terminal, About, Notes, Browser, Photos, Music, Messages, ActivityMonitor, Calculator, Player, Installer }

impl AppKind {
    pub fn name(&self) -> &'static str {
        match self { AppKind::Files => "Files", AppKind::Settings => "System Settings", AppKind::Terminal => "Terminal", AppKind::About => "About KashOS",
            AppKind::Notes => "Notes", AppKind::Browser => "Browser", AppKind::Photos => "Photos", AppKind::Music => "Music", AppKind::Messages => "Messages", AppKind::ActivityMonitor => "Activity Monitor", AppKind::Calculator => "Calculator", AppKind::Player => "Videos", AppKind::Installer => "Install KashOS" }
    }

    /// Canonical kernel endpoint badge for sandboxed `.kapp` PDs (`None` for disabled/removed apps).
    pub const fn badge(self) -> Option<usize> {
        match self {
            AppKind::Terminal => Some(10),
            AppKind::Files => Some(11),
            AppKind::Settings => Some(12),
            AppKind::Browser => Some(13),
            AppKind::Notes => Some(15),
            AppKind::Calculator => Some(16),
            AppKind::Photos => Some(17),
            AppKind::ActivityMonitor => Some(18),
            AppKind::About => Some(19),
            AppKind::Music | AppKind::Messages | AppKind::Player | AppKind::Installer => None,
        }
    }

    /// Convert a `.kapp` badge (`10..=19`) back to `AppKind`.
    pub const fn from_badge(badge: usize) -> Option<Self> {
        match badge {
            10 => Some(AppKind::Terminal),
            11 => Some(AppKind::Files),
            12 => Some(AppKind::Settings),
            13 => Some(AppKind::Browser),
            15 => Some(AppKind::Notes),
            16 => Some(AppKind::Calculator),
            17 => Some(AppKind::Photos),
            18 => Some(AppKind::ActivityMonitor),
            19 => Some(AppKind::About),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Cmd {
    Open(AppKind),
    OpenSettingsPane(usize),
    OpenPermissions(String),
    Quit(AppKind),
    Launchpad,
    OpenPath(String),
    /// open a file by its tree path (`Documents/Reports/VAPT.pdf`): the app that handles its kind opens it
    OpenFile(String),
    /// the Dock's All Files pill: open the whole-filesystem window if the gate is open, otherwise ask for the passphrase
    AllFiles,
    /// shut the All Files gate now
    AllFilesLock,
    Toast(String),
    /// nudge the output volume by n steps (1/16 each); the HUD shows it
    Volume(i8),
    /// nudge the display brightness by n steps (1/16 each)
    Brightness(i8),
    CloseWindow,
    Minimize,
    Zoom,
    Spotlight,
    Lock,
    Shutdown,
    Restart,
    /// Request per-connection hardware MAC rotation via `rootserver -> gateway_pd`.
    RotateMac,
    /// Run an unmodified Debian x86_64 Linux ELF via `rootserver::lnx_runtime` (`LNXPAK1`).
    LinuxRun(String),
    /// Start an interactive Linux 6.6.142 app inside the seL4 VT-x/EPT VM (`firefox-esr` / `lynx`).
    LaunchLinux(String),
    /// Request runtime display mode change (e.g. Bochs VBE DISPI under QEMU/VBox).
    SetDisplayMode(u32, u32),
    MissionControl,
    Notifications,
    /// switch to workspace n / step ±1 (wraps if configured)
    Workspace(usize),
    WorkspaceStep(i32),
    /// move the focused window to workspace n (`usize::MAX` = a new one) / to the next or previous one
    MoveToWorkspace(usize),
    MoveToWorkspaceStep(i32),
    NewWorkspace,
    RemoveWorkspace(usize),
    /// auto-tiling mode for the current workspace (index into `wm::TileMode::ALL`, 255 = cycle)
    Tile(u8),
    ToggleFloat,
    ToggleOnTop,
    ToggleSticky,
    /// snap the focused window to a zone
    Snap(crate::wm::Zone),
    /// minimise everything / bring it back
    ShowDesktop,
    /// Windows-style Widgets flyout
    Widgets,
    /// toggle the master “Block all sensors” kill switch (camera, microphone, location, motion sensors)
    BlockSensors,
    /// toggle the master “Block all radios” kill switch (Wi-Fi, Bluetooth, NFC)
    BlockRadios,
    /// open this text in the Browser: a URL, or words to search for (the widgets and the shell use it)
    OpenUrl(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Appearance { Light, Dark, Auto }

/// One entry of the notification history shown in the Notification Centre.
#[derive(Clone, Debug)]
pub struct Notif { pub t: i64, pub title: String, pub body: String, pub app: AppKind }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SysClock {
    pub utc_secs: i64,
    pub tz_offset_min: i32,
}

impl SysClock {
    pub const fn new(utc_secs: i64, tz_offset_min: i32) -> Self {
        Self { utc_secs, tz_offset_min }
    }

    pub fn local_civil(&self) -> (i32, u32, u32, u32, u32, u32) {
        crate::shell::menubar::civil(self.utc_secs, self.tz_offset_min as i64)
    }

    pub fn local_civil_at(&self, unix: i64) -> (i32, u32, u32, u32, u32, u32) {
        crate::shell::menubar::civil(unix, self.tz_offset_min as i64)
    }
}

/// All user-facing system settings (what the Settings app edits and the shell reads).
#[derive(Clone, Debug)]
pub struct SysState {
    /// Notification history, oldest first (kernel/apps can push here; `Cmd::Toast` adds to it automatically).
    pub notifs: Vec<Notif>,
    /// Set by widgets that draw a blinking caret this frame (lets the compositor schedule 10 Hz redraws).
    pub blink_req: bool,
    pub appearance: Appearance,
    pub accent: usize,
    pub clarity: f32,
    /// glass tuning, 0..1 with 0.5 = stock (see `Theme`)
    pub glass_blur: f32,
    pub glass_refract: f32,
    pub glass_shine: f32,
    /// per-surface transparency: menu bar · windows · menus & popovers · controls · widgets & overview (0.5 = stock)
    pub glass_surf: [f32; 5],
    pub reduce_transparency: bool,
    pub dock_size: f32,
    pub dock_magnify: f32,
    pub dock_magnify_on: bool,
    /// How many neighbours grow with the icon under the pointer (0 = just that one, 1 = a wide swell)
    pub dock_zoom_spread: f32,
    /// Icon finish: 0 Default · 1 Glass (layered bezel + sheen) · 2 Tinted (accent monochrome)
    pub dock_icon_style: u8,
    pub dock_autohide: bool,
    /// Hot corner that opens Mission Control: 0 = off, 1 = top-left, 2 = top-right, 3 = bottom-left, 4 = bottom-right.
    pub hot_corner: usize,
    /// Drag a window to a screen edge to tile it (half / maximise) with an animated preview.
    pub snap_windows: bool,
    pub wallpaper: usize,
    pub wifi: bool,
    pub bluetooth: bool,
    pub airdrop: bool,
    pub focus: bool,
    pub brightness: f32,
    pub volume: f32,
    pub cursor_size: f32,
    pub tracking: f32,
    /// 0..1 wheel speed (0.3 ≈ 48 px per notch) and natural (inverted) scrolling.
    pub scroll_speed: f32,
    pub natural_scroll: bool,
    pub pointer_accel: bool,
    pub notifications: bool,
    pub night_shift: bool,
    // Phantom kernel services (mirrors kernel/src/phantom.rs Tier3Status)
    pub anon_gateway: bool,
    pub packet_filter: bool,
    pub kill_switch: bool,
    pub telemetry: bool,
    pub key_manager: bool,
    pub duress: bool,
    pub unix_secs: i64,
    pub clock: SysClock,
    pub screen: Rect,
    pub settings_pane_request: Option<usize>,
    pub reg: crate::registry::Registry,
    pub privacy_request: Option<String>,
    pub privacy_goto_log: bool,
    pub dock_recents: bool,
    pub dock_downloads: bool,
    pub dock_indicators: bool,
    pub dock_bounce: bool,
    pub stack_view: usize,
    pub dock_docs: bool,
    pub dock_pics: bool,
    pub dock_trash: bool,
    /// show the All Files pill next to the Dock
    pub dock_allfiles: bool,
    /// Documents / Pictures / Downloads / Trash live in their own glass pill (false = after a divider in the main pill)
    pub dock_folder_pill: bool,
    /// the folder pill sits left of the apps pill instead of right
    pub dock_folders_left: bool,
    /// 0..1 space between the pills (6..24 px)
    pub dock_pill_gap: f32,
    /// 0..1 space between icons
    pub dock_spacing: f32,
    /// 0..1 corner roundness (0 = soft rectangle, 1 = full capsule)
    pub dock_round: f32,
    /// 0..1 distance from the bottom edge (4..26 px)
    pub dock_margin: f32,
    /// 0..1 Dock glass: 0 = nearly invisible, 0.5 = stock, 1 = frosted
    pub dock_glass: f32,
    /// 0..1 shadow under the pills (0.5 = stock)
    pub dock_shadow: f32,
    /// 0 smooth · 1 snappy · 2 bouncy
    pub dock_anim: usize,
    /// name tooltips above the icons
    pub dock_tips: bool,
    /// glass HUD when volume or brightness changes
    pub fx_hud: bool,
    /// popovers (Dock stacks and menus) grow out of the icon they belong to
    pub fx_morph: bool,
    /// Control Center / quick-settings contents
    pub cc: crate::shell::style::CcCfg,
    /// which status icons the top bar shows
    pub bar_items: crate::shell::style::BarItems,
    /// the file tree the shell shows (the kernel hands over a snapshot with `Desktop::load_fs`; a demo tree stands in)
    pub fs: crate::vfs::Vfs,
    /// a file the shell asked a viewer to open (tree path); the viewer takes it on its next frame
    pub media_request: Option<String>,
    /// A video file the Videos player should open next (set by Files / the Dock stacks through `Cmd::OpenFile`).
    pub video_request: Option<String>,
    /// Where photos and videos come from and which codecs exist (`Desktop::set_media_backend`). No backend = demo content.
    pub media: crate::media::MediaHandle,
    /// System backend providing live kernel / supervisor queries.
    pub backend: crate::backend::SysBackendHandle,
    /// the All Files gate (passphrase-protected whole-filesystem view)
    pub access: crate::vfs::Access,
    // ── lock screen / credentials (Kash UI) ──
    /// User accounts (Settings → Users & Groups, lock-screen picker). The signed-in user's passphrase lives in `users`.
    pub users: crate::users::Users,
    /// a Guest session is running (picked on the lock screen)
    pub guest_session: bool,
    pub duress_pass: String,
    pub duress_active: bool,
    /// `true` = duress mounts decoy zone (`DuressMode::OpenDecoy`), `false` = destroys header (`CryptoErase`).
    pub duress_decoy_mode: bool,
    /// Separate Private Vault passphrase (never shares login/duress passphrases), RAM-only buffer, 120s idle auto-lock (H-14).
    pub vault_pass: String,
    pub vault_unlocked: bool,
    pub vault_last_active: i64,
    pub vault_buf: Vec<u8>,
    /// 0 never, 1 = 1 min, 2 = 5 min, 3 = 10 min of inactivity.
    pub lock_idle: usize,
    pub lock_buttons: bool,
    pub lock_clock: bool,
    pub lock_user: bool,
    pub lock_gateway: bool,
    pub bios_on_boot: bool,
    // ── notifications ──
    pub notif_preview: usize,
    pub notif_locked: bool,
    pub notif_sleeping: bool,
    pub notif_mirror: bool,
    pub notif_group: usize,
    pub notif_apps: Vec<AppNotif>,
    // ── security & privacy (GrapheneOS-class) ──
    pub sec: crate::security::SecState,
    /// last kill-switch state handed to the kernel (see `sync_kill`)
    pub kill_seen: crate::security::KillState,
    // ── desktop style + window manager (Settings → Desktop Style / Windows & Workspaces) ──
    pub shell: crate::shell::style::ShellCfg,
    pub wm: crate::shell::style::WmCfg,
    // ── browser ──
    /// Browser settings, history, bookmarks, downloads (the kernel persists it: `Desktop::take_web_state`).
    pub web: crate::web::store::WebState,
    /// The network backend the browser talks to (`Desktop::set_net`). Offline until the kernel provides one.
    pub net: crate::web::net::NetHandle,
    /// 0 = low-memory machine (<256 MiB), 1 = balanced, 2 = high. Apps size their caches from it.
    pub mem_tier: u8,
    // ── accessibility / clock options that really change the shell (Settings → Accessibility, Date & Time) ──
    /// Solid backgrounds instead of glass (the same switch as `reduce_transparency`, plus it lives under “Increase contrast”).
    pub high_contrast: bool,
    /// Animations run at the fastest speed.
    pub reduce_motion: bool,
    /// Every text weight is bumped one step (Regular → Medium → Semibold → Bold).
    pub bold_text: bool,
    /// Shaking the mouse briefly enlarges the pointer.
    pub shake_locate: bool,
    /// 24-hour clock in the bar, taskbar, lock screen and widgets.
    pub clock24: bool,
    // ── widgets ──
    /// Which widgets are shown and the state some of them keep (`Desktop::take_widget_state` / `load_widget_state` persist it).
    pub wid: crate::shell::widgetkit::WidgetSet,
    /// RAM / CPU / battery as reported by the kernel (`Desktop::set_host_stats`); `None` until it reports.
    pub host: Option<HostStats>,
    /// Bytes the shell itself holds in buffers and caches (refreshed about once a second).
    pub ui_bytes: usize,
    /// Seconds this desktop session has been running (the time the host fed to `frame`).
    pub ui_secs: f32,
    pub ui_windows: usize,
    /// Per-app display lists received over IPC (`0 = Terminal`, `1 = Files`, `2 = Settings`).
    pub app_dlists: [Option<crate::dlist::AppDisplayList>; 3],
    /// Text waiting for the Browser to open in a new tab (`Cmd::OpenUrl`).
    pub web_inbox: Vec<String>,
    pub sel4_invocations: u64,
    pub sel4_calls: u64,
    pub sel4_sends: u64,
    pub sel4_recvs: u64,
    pub sel4_reply_recvs: u64,
    pub sel4_replies: u64,
    pub display_dpi: f32,
    pub display_scale: f32,
    pub display_layout: u8,
    /// Persistent Developer Mode flag (permits unsigned `.kapp` bundles with top banner).
    pub dev_mode: bool,
    /// Active trusted OS permission prompt modal `(app_badge, perm_id, app_label)`.
    pub sys_perm_modal: Option<(usize, u8, String)>,
    /// Active trusted OS cross-zone Share/File Picker modal `(src_badge, slot)`.
    pub share_picker_modal: Option<(usize, usize)>,
    /// Pending unlocked USB Hub approval request (`Some(vid<<16 | pid)` or `Some(0)` for any pending hub).
    pub pending_usb_hub_approve: Option<u32>,
    /// Pending interactive Linux VM launch request (`"firefox-esr"` or `"lynx"`).
    pub pending_linux_vm: Option<String>,
    /// True when the running seL4 kernel includes VT-x/EPT Linux VM support (`vtx64`).
    pub vtx_linux_available: bool,
}

/// Machine numbers only the kernel knows. Give them to `Desktop::set_host_stats`; the System widget shows what is present.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HostStats { pub ram_used_kib: u64, pub ram_total_kib: u64, pub cpu_pct: Option<f32>, pub battery_pct: Option<u8>, pub charging: bool }

/// Per-app notification preferences (Settings → Notifications).
#[derive(Clone, Copy, Debug)]
pub struct AppNotif { pub allow: bool, pub style: usize, pub badges: bool, pub sounds: bool, pub lock_screen: bool, pub center: bool }
impl AppNotif { pub fn new() -> AppNotif { AppNotif { allow: true, style: 1, badges: true, sounds: true, lock_screen: true, center: true } } }

/// Dock measurements derived from the settings (see `SysState::dock_geom`).
/// Every length is a whole number of pixels and `base` is even, so at rest every edge, icon, divider and indicator lands exactly on the pixel grid
/// (icon centres on integer x, dividers on a single pixel column) and the pill corner is concentric with the icon corner.
#[derive(Clone, Copy, Debug)]
pub struct DockGeom { pub hs: bool, pub base: f32, pub pad: f32, pub gap: f32, pub sep: f32, pub pill_gap: f32, pub margin: f32, pub radius: f32 }
impl DockGeom {
    pub fn pill_h(&self) -> f32 { self.base + self.pad * 2.0 }
    /// Corner radius of an icon tile at rest (Apple's continuous corner ≈ 22.4 % of the width).
    pub fn icon_radius(&self) -> f32 { self.base * 0.2237 }
    /// Pixels at the bottom of the screen windows must not cover: the pill, the floating margin and an equal margin of air above it.
    pub fn reserve(&self) -> f32 { self.pill_h() + self.margin + self.margin.max(8.0) }
}

impl SysState {
    /// Switch the whole desktop to a preset (0 Kash · 1 Windows 11 · 2 GNOME · 3 HarmonyOS): the shell look plus the window-manager habits that go with it.
    /// A navigation request is waiting for the Settings window to draw (it consumes it); until then that window must not be served from cache.
    pub fn settings_request_pending(&self) -> bool { self.settings_pane_request.is_some() || self.privacy_request.is_some() || self.privacy_goto_log }
    /// Bring the registry and radios in line with the kill switches. Returns the new state when it changed (the host gets it as `UiEvent::KillSwitches`).
    pub fn sync_kill(&mut self) -> Option<crate::security::KillState> {
        use crate::registry::Perm;
        let k = self.sec.cfg.kill_state();
        if k == self.kill_seen { return None; }
        let old = self.kill_seen;
        self.reg.kill[Perm::Camera.idx()] = k.camera; self.reg.kill[Perm::Microphone.idx()] = k.microphone;
        self.reg.kill[Perm::Location.idx()] = k.location; self.reg.kill[Perm::Sensors.idx()] = k.motion; self.reg.kill[Perm::Bluetooth.idx()] = k.radios;
        // whatever was running stops the moment its switch flips
        let kill = self.reg.kill;
        self.reg.active.retain(|u| !kill[u.perm.idx()]);
        if k.radios { self.wifi = false; self.bluetooth = false; self.airdrop = false; }
        let t = self.unix_secs;
        let mut parts: Vec<&str> = Vec::new();
        if k.camera != old.camera { parts.push(if k.camera { "camera off" } else { "camera on" }); }
        if k.microphone != old.microphone { parts.push(if k.microphone { "microphone off" } else { "microphone on" }); }
        if k.location != old.location { parts.push(if k.location { "location off" } else { "location on" }); }
        if k.motion != old.motion { parts.push(if k.motion { "motion sensors off" } else { "motion sensors on" }); }
        if k.radios != old.radios { parts.push(if k.radios { "radios off" } else { "radios allowed" }); }
        if !parts.is_empty() { self.sec.log(t, if k.any() { 1 } else { 0 }, alloc::format!("Kill switches: {}", parts.join(", "))); }
        self.kill_seen = k; self.reg.rev += 1;
        Some(k)
    }
    /// The signed-in user's passphrase (empty = none).
    pub fn pass(&self) -> &str { &self.users.cur().pass }
    pub fn hint(&self) -> &str { &self.users.cur().hint }
    /// Who is using the desktop: the display name of the signed-in user, or “Guest”.
    pub fn who(&self) -> String { if self.guest_session { String::from("Guest") } else { self.users.cur().name.clone() } }
    /// Dock geometry derived from the settings; the Dock draws with it and the window manager reserves `reserve()` px at the bottom.
    pub fn dock_geom(&self) -> DockGeom {
        let hs = self.shell.dock == crate::shell::style::DockStyle::Harmony;
        let l = |a: f32, b: f32, t: f32| a + (b - a) * t.clamp(0.0, 1.0);
        let whole = |v: f32| crate::mathf::floor(v + 0.5);
        let even = |v: f32| 2.0 * whole(v * 0.5);
        let base = even(if hs { 34.0 + self.dock_size * 40.0 } else { 38.0 + self.dock_size * 46.0 });
        let pad = if hs { 9.0 } else { 10.0 };
        // gap is even and sep is odd, so the divider (1 px) sits centred on exactly one pixel column
        let gap = even(l(4.0, 14.0, self.dock_spacing) + if hs { 1.0 } else { -1.0 });
        let sep = if hs { 17.0 } else { 21.0 };
        // corner roundness: 0.5 = concentric with the icons (pill radius = icon radius + padding); below that tighter, above that on toward a full capsule
        let h = base + pad * 2.0;
        let concentric = base * 0.2237 + pad;
        let u = self.dock_round.clamp(0.0, 1.0);
        let radius = if u <= 0.5 { l(concentric * 0.5, concentric, u * 2.0) } else { l(concentric, h * 0.5, (u - 0.5) * 2.0) };
        DockGeom { hs, base, pad, gap, sep, pill_gap: whole(l(6.0, 24.0, self.dock_pill_gap)), margin: whole(l(4.0, 26.0, self.dock_margin)), radius }
    }
    /// Everything about the Dock that changes what it looks like or where it sits, folded into one number (cache invalidation).
    pub fn dock_sig(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        let mut mix = |v: u64| { h ^= v; h = h.wrapping_mul(0x100_0000_01b3); };
        for f in [self.dock_size, self.dock_magnify, self.dock_zoom_spread, self.dock_pill_gap, self.dock_spacing, self.dock_round, self.dock_margin, self.dock_glass, self.dock_shadow] { mix(f.to_bits() as u64); }
        mix(self.dock_magnify_on as u64 | (self.dock_autohide as u64) << 1 | (self.dock_folder_pill as u64) << 2 | (self.dock_folders_left as u64) << 3 | (self.dock_tips as u64) << 4
            | (self.dock_allfiles as u64) << 5 | (self.dock_docs as u64) << 6 | (self.dock_pics as u64) << 7 | (self.dock_trash as u64) << 8 | (self.dock_downloads as u64) << 9
            | (self.dock_recents as u64) << 10 | (self.dock_indicators as u64) << 11 | (self.dock_anim as u64) << 12 | (self.dock_icon_style as u64) << 14);
        h
    }
    /// Back to the stock Dock (layout, geometry, glass, animation) — the folder / pill toggles keep their meaning.
    pub fn dock_reset(&mut self) {
        self.dock_size = 0.45; self.dock_magnify = 0.44; self.dock_zoom_spread = 0.5; self.dock_icon_style = 1; self.dock_magnify_on = true; self.dock_autohide = false;
        self.dock_folder_pill = true; self.dock_folders_left = false; self.dock_pill_gap = 0.35; self.dock_spacing = 0.5; self.dock_round = 0.5;
        self.dock_margin = 0.25; self.dock_glass = 0.5; self.dock_shadow = 0.5; self.dock_anim = 0; self.dock_tips = true;
        self.dock_recents = true; self.dock_downloads = true; self.dock_docs = true; self.dock_pics = true; self.dock_trash = true; self.dock_allfiles = true;
        self.dock_indicators = true; self.dock_bounce = true;
    }
    pub fn apply_preset(&mut self, i: usize) {
        let i = i.min(2);
        self.shell = crate::shell::style::ShellCfg::preset(i);
        self.dock_autohide = false;
        match i {
            // Fusion: Windows' Snap Layouts + Snap Assist, GNOME's dynamic workspaces + hot corner, on Kash/Harmony visuals
            0 => { self.wm.snap_layouts = true; self.wm.snap_assist = true; self.wm.ws_dynamic = true; self.wm.ws_wrap = true; self.hot_corner = 1; self.dock_magnify_on = true; self.dock_round = 0.5; }
            1 => { self.wm.snap_layouts = true; self.wm.snap_assist = true; self.wm.ws_dynamic = false; self.wm.ws_wrap = true; self.hot_corner = 0; self.dock_magnify_on = true; self.dock_round = 0.5; }
            _ => { self.wm.snap_layouts = false; self.wm.snap_assist = false; self.wm.ws_dynamic = false; self.wm.ws_wrap = true; self.hot_corner = 0; self.dock_magnify_on = false; self.dock_round = 1.0; }
        }
    }
}

impl SysState {
    pub fn new() -> SysState {
        let mut s = SysState {
            notifs: alloc::vec![
                Notif { t: 0, title: String::from("Security Center"), body: String::from("Review your security posture and apply the recommended fixes."), app: AppKind::Settings },
                Notif { t: 0, title: String::from("KashOS"), body: String::from("Welcome to Kash UI — Ctrl ↑ opens Mission Control."), app: AppKind::About },
            ],
            blink_req: false,
            appearance: Appearance::Light, accent: 0, clarity: 0.55, glass_blur: 0.5, glass_refract: 0.5, glass_shine: 0.5, glass_surf: [0.5; 5], reduce_transparency: false,
            dock_size: 0.45, dock_magnify: 0.44, dock_zoom_spread: 0.5, dock_icon_style: 1, dock_magnify_on: true, dock_autohide: false, hot_corner: 0, snap_windows: true, wallpaper: 0,
            wifi: false, bluetooth: false, airdrop: false, focus: false, brightness: 1.0, volume: 0.55, cursor_size: 0.0, tracking: 0.5, scroll_speed: 0.3, natural_scroll: false, pointer_accel: true,
            notifications: true, night_shift: false,
            anon_gateway: true, packet_filter: true, kill_switch: true, telemetry: false, key_manager: true, duress: false,
            unix_secs: 0, clock: SysClock::new(0, 330), screen: Rect::new(0.0, 0.0, 1440.0, 900.0), settings_pane_request: None,
            users: crate::users::Users::new(), guest_session: false, duress_pass: String::new(), duress_active: false, duress_decoy_mode: true, vault_pass: String::new(), vault_unlocked: false, vault_last_active: 0, vault_buf: Vec::new(), lock_idle: 0, lock_buttons: true, lock_clock: true, lock_user: true, lock_gateway: true, bios_on_boot: false,
            notif_preview: 1, notif_locked: true, notif_sleeping: false, notif_mirror: false, notif_group: 0, notif_apps: alloc::vec![AppNotif::new(); 32],
            sec: crate::security::SecState::new(), kill_seen: crate::security::KillState::default(), reg: crate::registry::Registry::new(), privacy_request: None, privacy_goto_log: false, dock_recents: true, dock_downloads: true, dock_indicators: true, dock_bounce: true, stack_view: 0, dock_docs: true, dock_pics: true, dock_trash: true, dock_allfiles: true, dock_folder_pill: true, dock_folders_left: false, dock_pill_gap: 0.35, dock_spacing: 0.5, dock_round: 0.5, dock_margin: 0.25, dock_glass: 0.5, dock_shadow: 0.5, dock_anim: 0, dock_tips: true, fx_hud: true, fx_morph: true, cc: crate::shell::style::CcCfg::new(), bar_items: crate::shell::style::BarItems::new(), fs: crate::vfs::Vfs::demo(), access: crate::vfs::Access::new(), media_request: None, video_request: None, media: crate::media::MediaHandle::none(), backend: crate::backend::SysBackendHandle::none(),
            shell: crate::shell::style::ShellCfg::new(), wm: crate::shell::style::WmCfg::new(),
            web: crate::web::store::WebState::default(), net: crate::web::net::NetHandle::offline(), mem_tier: 1,
            high_contrast: false, reduce_motion: false, bold_text: false, shake_locate: true, clock24: false,
            wid: crate::shell::widgetkit::WidgetSet::new(), host: None, ui_bytes: 0, ui_secs: 0.0, ui_windows: 0, app_dlists: [None, None, None], web_inbox: Vec::new(),
            sel4_invocations: 0, sel4_calls: 0, sel4_sends: 0, sel4_recvs: 0, sel4_reply_recvs: 0, sel4_replies: 0,
            display_dpi: 113.0, display_scale: 1.0, display_layout: 0,
            dev_mode: false,
            sys_perm_modal: None,
            share_picker_modal: None,
            pending_usb_hub_approve: None,
            pending_linux_vm: None,
            vtx_linux_available: false,
        };
        s.fs.sync_users(&s.users);
        s
    }

    /// Idle auto-lock duration for Private Vault in seconds (`120s` = 2 min, H-14).
    pub const VAULT_IDLE_SECS: i64 = 120;

    /// Set the separate Private Vault passphrase (must differ from login & duress passphrases).
    pub fn set_vault_pass(&mut self, pass: &str) -> core::result::Result<(), &'static str> {
        if pass.chars().count() < 6 {
            return Err("Vault passphrase must be at least 6 characters.");
        }
        if !self.pass().is_empty() && pass == self.pass() {
            return Err("Vault passphrase must differ from your login passphrase.");
        }
        if !self.duress_pass.is_empty() && pass == self.duress_pass {
            return Err("Vault passphrase must differ from your duress passphrase.");
        }
        self.vault_pass = String::from(pass);
        Ok(())
    }

    /// Unlock the Private Vault with its own passphrase and start its 120s idle timer.
    pub fn unlock_vault(&mut self, pass: &str, now: i64) -> bool {
        if self.vault_pass.is_empty() || pass != self.vault_pass {
            return false;
        }
        self.vault_unlocked = true;
        self.vault_last_active = now;
        true
    }

    /// Lock Private Vault immediately and zeroize its RAM-only viewer buffer (H-14).
    pub fn lock_vault(&mut self) {
        self.vault_unlocked = false;
        for b in self.vault_buf.iter_mut() {
            // SAFETY: volatile write prevents dead-store elimination on secret zeroize.
            unsafe { core::ptr::write_volatile(b, 0); }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.vault_buf.clear();
        if self.media_request.as_deref().map(|s| s.starts_with("Vault")).unwrap_or(false) {
            self.media_request = None;
        }
        if self.video_request.as_deref().map(|s| s.starts_with("Vault")).unwrap_or(false) {
            self.video_request = None;
        }
    }

    /// Enforce Private Vault 2-minute idle auto-lock (H-14).
    pub fn tick_vault(&mut self, now: i64) {
        if self.vault_unlocked && now.saturating_sub(self.vault_last_active) >= Self::VAULT_IDLE_SECS {
            self.lock_vault();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CursorShape { Arrow, IBeam, Hand, ResizeNS, ResizeEW, ResizeNWSE, ResizeNESW, Move }

pub struct Ctx<'a> {
    pub cv: &'a mut Canvas,
    pub fonts: &'a mut Fonts,
    pub scratch: &'a mut GlassScratch,
    pub th: &'a Theme,
    pub io: &'a Io,
    pub anims: &'a mut Anims,
    pub sys: &'a mut SysState,
    pub cmds: &'a mut Vec<Cmd>,
    pub bounds: Rect,
    pub cursor: &'a mut CursorShape,
    /// Set when the pointer is over any interactive widget (stops titlebar-drag).
    pub over_widget: &'a mut bool,
}

pub struct WidgetResp { pub hovered: bool, pub pressed: bool, pub clicked: bool, pub down: bool }
impl WidgetResp { pub fn none() -> WidgetResp { WidgetResp { hovered: false, pressed: false, clicked: false, down: false } } }

impl<'a> Ctx<'a> {
    pub fn text(&mut self, x: f32, baseline: f32, s: &str, size: f32, wt: Weight, c: Color) -> f32 { self.fonts.draw(self.cv, x, baseline, s, size, wt, c) }
    pub fn text_in(&mut self, r: Rect, s: &str, size: f32, wt: Weight, c: Color, a: Align) { self.fonts.draw_in(self.cv, r, s, size, wt, c, a) }
    pub fn measure(&mut self, s: &str, size: f32, wt: Weight) -> f32 { self.fonts.measure(s, size, wt) }
    pub fn glass(&mut self, rect: Rect, kind: GlassKind, radius: f32) {
        let st = self.th.glass(kind, radius);
        self.cv.glass(rect, &st, self.scratch);
    }
    pub fn glass_style(&mut self, rect: Rect, st: &GlassStyle) { self.cv.glass(rect, st, self.scratch); }
    pub fn icon(&mut self, ic: Icon, r: Rect, c: Color) { draw_icon(self.cv, ic, r, c); }
    /// Cached coloured app tile.
    pub fn app_icon(&mut self, k: AppKind, r: Rect) { let d = self.th.is_dark(); self.fonts.icons.draw(self.cv, app_key(k) + if d { 500 } else { 0 }, r, 1.0, &|cv, rr| app_icon_t(cv, k, rr, d)); }
    pub fn file_icon(&mut self, k: FileKind, r: Rect) { self.fonts.icons.draw(self.cv, file_key(k), r, 1.0, &|cv, rr| file_icon(cv, k, rr)); }
    pub fn trash_icon(&mut self, r: Rect) { let d = self.th.is_dark(); self.fonts.icons.draw(self.cv, if d { 800 } else { 300 }, r, 1.0, &|cv, rr| trash_icon_t(cv, rr, false, d)); }
    /// Cached tile with the Glass finish baked into the bitmap (the Dock then pays nothing per frame for it). `key` is the plain key; glass copies live at key + 1000.
    pub fn tile_cached(&mut self, key: u16, r: Rect, glass: bool, paint: &dyn Fn(&mut Canvas, Rect)) {
        let d = self.th.is_dark();
        self.fonts.icons.draw(self.cv, key + if glass { 1000 } else { 0 }, r, 1.0, &|cv, rr| { paint(cv, rr); if glass { glass_finish(cv, rr, d); } });
    }
    pub fn tile_cached_fast(&mut self, key: u16, r: Rect, glass: bool, fast: bool, paint: &dyn Fn(&mut Canvas, Rect)) {
        let d = self.th.is_dark();
        self.fonts.icons.draw_ex(self.cv, key + if glass { 1000 } else { 0 }, r, 1.0, fast, &|cv, rr| { paint(cv, rr); if glass { glass_finish(cv, rr, d); } });
    }
    pub fn app_icon_g(&mut self, k: AppKind, r: Rect, glass: bool) { let d = self.th.is_dark(); self.tile_cached(app_key(k) + if d { 500 } else { 0 }, r, glass, &|cv, rr| app_icon_t(cv, k, rr, d)); }
    pub fn app_icon_gf(&mut self, k: AppKind, r: Rect, glass: bool, fast: bool) { let d = self.th.is_dark(); self.tile_cached_fast(app_key(k) + if d { 500 } else { 0 }, r, glass, fast, &|cv, rr| app_icon_t(cv, k, rr, d)); }
    pub fn trash_icon_g(&mut self, r: Rect, glass: bool) { let d = self.th.is_dark(); self.tile_cached(if d { 800 } else { 300 }, r, glass, &|cv, rr| trash_icon_t(cv, rr, false, d)); }
    pub fn trash_icon_gf(&mut self, r: Rect, glass: bool, fast: bool) { let d = self.th.is_dark(); self.tile_cached_fast(if d { 800 } else { 300 }, r, glass, fast, &|cv, rr| trash_icon_t(cv, rr, false, d)); }

    pub fn hover(&self, r: Rect) -> bool { self.io.hot && r.contains(self.io.mouse.x, self.io.mouse.y) }
    pub fn anim(&mut self, id: u32, target: f32) -> f32 { self.anims.follow(id, target, Preset::Snappy) }
    pub fn anim_p(&mut self, id: u32, target: f32, p: Preset) -> f32 { self.anims.follow(id, target, p) }

    /// Hit region with press tracking (a press must start *and* end inside to click).
    /// Also handles coalesced same-frame press+release taps (common under VM bursts).
    pub fn hit(&mut self, id: u32, r: Rect) -> WidgetResp {
        let hovered = self.hover(r);
        if hovered { *self.over_widget = true; }
        let cap = id2(id, 0x51);
        let was = self.anims.get(cap).unwrap_or(0.0) > 0.5;
        let mut pressed_now = was;
        if hovered && self.io.pressed { pressed_now = true; }
        let mut clicked = false;
        if self.io.released {
            if hovered && (was || self.io.pressed) { clicked = true; }
            pressed_now = false;
        } else if !self.io.down { pressed_now = false; }
        self.anims.follow(cap, if pressed_now { 1.0 } else { 0.0 }, Preset::Snappy);
        self.anims.snap(cap, if pressed_now { 1.0 } else { 0.0 });
        WidgetResp { hovered, pressed: pressed_now, clicked, down: pressed_now }
    }

    pub fn separator_h(&mut self, x0: f32, x1: f32, y: f32) { let c = self.th.separator(); self.cv.fill_rect(Rect::new(x0, y, x1 - x0, 1.0), c); }

    pub fn button(&mut self, id: &str, r: Rect, label: &str, prominent: bool) -> bool {
        let h = id_of(id);
        let resp = self.hit(h, r);
        let hv = self.anim(id2(h, 1), if resp.hovered { 1.0 } else { 0.0 });
        let pr = self.anim(id2(h, 2), if resp.pressed { 1.0 } else { 0.0 });
        let rad = (r.h * 0.5).min(14.0);
        if prominent {
            let c = self.th.accent().lighten(hv * 0.08).darken(pr * 0.12);
            self.cv.fill_rrect(r, rad, c);
            self.text_in(r, label, 13.0, Weight::Medium, Color::WHITE, Align::Center);
        } else {
            let c = self.th.control_fill().mix(self.th.control_fill_hi(), hv * 0.6 + pr * 0.6);
            self.cv.fill_rrect(r, rad, c);
            let lc = self.th.label();
            self.text_in(r, label, 13.0, Weight::Regular, lc, Align::Center);
        }
        resp.clicked
    }

    pub fn glass_icon_button(&mut self, id: &str, r: Rect, ic: Icon, enabled: bool) -> bool {
        let h = id_of(id);
        let resp = if enabled { self.hit(h, r) } else { WidgetResp::none() };
        let hv = self.anim(id2(h, 1), if resp.hovered { 1.0 } else { 0.0 });
        let pr = self.anim(id2(h, 2), if resp.pressed { 1.0 } else { 0.0 });
        let rr = r.inset(-pr * 1.5);
        let mut st = self.th.glass(GlassKind::Control, rr.h * 0.5);
        st.tint.a = (st.tint.a as f32 * (1.0 + hv * 0.25)).min(255.0) as u8;
        self.cv.glass(rr, &st, self.scratch);
        let c = if enabled { self.th.label() } else { self.th.label3() };
        draw_icon(self.cv, ic, Rect::new(rr.cx() - 9.0, rr.cy() - 9.0, 18.0, 18.0), c);
        resp.clicked
    }

    /// Liquid-Glass lens: a clear capsule that bends the pixels under its rim. `clear` 0 = milky (at rest) … 1 = see-through
    /// (pressed / moving), `lift` raises it off the surface (bigger, softer shadow). Used by sliders, switches and segmented controls.
    pub fn lens(&mut self, r: Rect, clear: f32, lift: f32) {
        let (clear, lift) = (saturate(clear), saturate(lift));
        let rad = r.h * 0.5;
        self.cv.shadow_rrect(r.offset(0.0, 1.0 + 2.5 * lift), rad, 2.5 + 4.5 * lift, Color::rgba(0, 0, 0, (34.0 + 26.0 * lift) as u8), false);
        if self.th.reduce_transparency {
            let c = self.th.pick(Color::WHITE, Color::rgb(98, 98, 104));
            self.cv.fill_rrect(r, rad, c);
        } else {
            let mut st = self.th.glass(GlassKind::Control, rad);
            st.blur = 0.0; st.bezel = (r.h * 0.46).min(10.0); st.refraction = 1.1 + 0.9 * clear; st.saturation = 1.0 + 0.35 * clear; st.spec = 0.0; st.brightness = 0.0;
            let base = self.th.pick(Color::WHITE, Color::rgb(214, 216, 226));
            st.tint = Color { a: lerp(212.0, 44.0, clear) as u8, ..base };
            self.cv.glass(r, &st, self.scratch);
            // body shading: light from above (bright upper half, soft shade low down) so a clear lens still reads as a solid piece of glass
            let up = Color::rgba(255, 255, 255, (26.0 + 64.0 * clear) as u8);
            self.cv.fill_rrect(r.inset(1.0), (rad - 1.0).max(0.0), Paint::VGrad { y0: r.y, y1: r.y + r.h * 0.62, c0: up, c1: Color::rgba(255, 255, 255, 0) });
            let dn = Color::rgba(0, 0, 0, (8.0 + 26.0 * clear) as u8);
            self.cv.fill_rrect(r.inset(1.0), (rad - 1.0).max(0.0), Paint::VGrad { y0: r.y + r.h * 0.45, y1: r.bottom(), c0: Color::rgba(0, 0, 0, 0), c1: dn });
        }
        // edge light: a dark hairline all round, a bright one along the upper half (light from above)
        self.cv.stroke_rrect(r, rad, 1.0, Color::rgba(0, 0, 0, 26));
        self.cv.push_clip(Rect::new(r.x, r.y, r.w, r.h * 0.5));
        self.cv.stroke_rrect(r.inset(0.5), (rad - 0.5).max(0.0), 1.0, Color::rgba(255, 255, 255, (120.0 + 90.0 * clear) as u8));
        self.cv.pop_clip();
    }

    pub fn toggle(&mut self, id: &str, r: Rect, on: &mut bool) -> bool {
        let h = id_of(id);
        let resp = self.hit(h, r);
        if resp.clicked { *on = !*on; }
        let t = self.anim_p(id2(h, 3), if *on { 1.0 } else { 0.0 }, Preset::Bouncy);
        let pr = self.anim(id2(h, 2), if resp.pressed { 1.0 } else { 0.0 });
        let off = self.th.pick(Color::rgba(120, 120, 128, 66), Color::rgba(120, 120, 128, 110));
        let track = off.mix(self.th.accent(), saturate(t));
        self.cv.fill_rrect(r, r.h * 0.5, track);
        // the knob is a glass lens: wide capsule at rest, grows and turns clear while pressed, stretches while it travels
        let kh = r.h - 4.0;
        let travel = saturate(4.0 * saturate(t) * (1.0 - saturate(t)));
        let kw = (kh * (1.5 + 0.55 * pr) + kh * 0.35 * travel).min(r.w - 4.0);
        let x0 = r.x + 2.0; let x1 = r.right() - 2.0 - kw;
        let kx = lerp(x0, x1, t.clamp(-0.1, 1.1));
        let kr = Rect::new(kx, r.y + 2.0, kw, kh).inset(-pr * 2.0);
        self.lens(kr, pr + 0.5 * travel, pr);
        resp.clicked
    }

    pub fn slider(&mut self, id: &str, r: Rect, v: &mut f32) -> bool {
        let h = id_of(id);
        let resp = self.hit(h, r.inset_xy(-8.0, -12.0));
        let mut changed = false;
        if resp.pressed || resp.clicked || (resp.hovered && self.io.pressed) {
            let nv = saturate((self.io.mouse.x - r.x - 15.0) / (r.w - 30.0).max(1.0));
            if (nv - *v).abs() > 0.0001 { *v = nv; changed = true; }
        }
        let pr = self.anim(id2(h, 2), if resp.pressed { 1.0 } else { 0.0 });
        let ty = r.cy();
        let kx = r.x + 15.0 + (r.w - 30.0) * *v;
        // groove + accent fill with a soft gloss; the lens below bends both at its rim
        let tc = self.th.pick(Color::rgba(120, 120, 128, 60), Color::rgba(120, 120, 128, 110));
        let gr = Rect::new(r.x, ty - 3.0, r.w, 6.0);
        self.cv.fill_rrect(gr, 3.0, tc);
        let acc = self.th.accent();
        self.cv.fill_rrect(Rect::new(r.x, ty - 3.0, (kx - r.x).max(0.0), 6.0), 3.0, acc);
        self.cv.fill_rrect(Rect::new(r.x + 1.0, ty - 2.5, (kx - r.x - 2.0).max(0.0), 2.0), 1.0, Color::rgba(255, 255, 255, 46));
        // thumb: lags the pointer a little → stretches along the drag direction like a drop of liquid
        let lag = self.anim_p(id2(h, 6), kx, Preset::Snappy);
        let vel = kx - lag;
        let st = saturate(fabs(vel) / 10.0);
        let kw = 30.0 + 12.0 * pr + 14.0 * st; let kh = 20.0 + 6.0 * pr - 3.0 * st;
        let cx0 = kx - vel * 0.25;
        let kr = Rect::new(cx0 - kw * 0.5, ty - kh * 0.5, kw, kh);
        self.lens(kr, pr * 0.9 + st * 0.5, pr);
        changed
    }

    pub fn segmented(&mut self, id: &str, r: Rect, labels: &[&str], sel: &mut usize) -> bool {
        let h = id_of(id);
        let n = labels.len().max(1);
        let sw = r.w / n as f32;
        let mut changed = false;
        let resp = self.hit(h, r);
        if resp.clicked {
            let i = (((self.io.mouse.x - r.x) / sw) as usize).min(n - 1);
            if i != *sel { *sel = i; changed = true; }
        }
        let t = self.anim_p(id2(h, 9), *sel as f32, Preset::Snappy);
        let pr = self.anim(id2(h, 2), if resp.pressed { 1.0 } else { 0.0 });
        self.cv.fill_rrect(r, r.h * 0.5, self.th.control_fill());
        // selection lens: stretches toward where it is going and turns clear while it moves
        let dist = saturate(fabs(*sel as f32 - t));
        let lw = sw - 4.0 + sw * 0.5 * dist;
        let lx = r.x + sw * (t + 0.5) - lw * 0.5;
        let lr = Rect::new(lx, r.y + 2.0, lw, r.h - 4.0).inset(-pr * 1.5);
        self.lens(lr, dist + pr * 0.6, pr * 0.8);
        for (i, l) in labels.iter().enumerate() {
            let cr = Rect::new(r.x + sw * i as f32, r.y, sw, r.h);
            let lc = self.th.label();
            self.text_in(cr, l, 12.5, if i == *sel { Weight::Medium } else { Weight::Regular }, lc, Align::Center);
        }
        changed
    }

    /// Single-line text field. Returns true when Enter pressed.
    pub fn text_field(&mut self, id: &str, r: Rect, st: &mut FieldState, hint: &str, icon: Option<Icon>) -> bool {
        let h = id_of(id);
        let resp = self.hit(h, r);
        if resp.hovered && self.io.pressed { st.focused = true; st.caret = st.text.chars().count(); }
        else if self.io.pressed && !resp.hovered { st.focused = false; }
        let foc = self.anim(id2(h, 5), if st.focused { 1.0 } else { 0.0 });
        self.cv.fill_rrect(r, r.h * 0.5, self.th.field_bg());
        if foc > 0.01 { self.cv.stroke_rrect(r, r.h * 0.5, 2.0, self.th.accent().fade(0.55 * foc)); }
        let mut tx = r.x + 10.0;
        if let Some(ic) = icon { draw_icon(self.cv, ic, Rect::new(tx, r.cy() - 7.0, 14.0, 14.0), self.th.label2()); tx += 20.0; }
        let mut entered = false;
        if st.focused && self.io.focused {
            for k in self.io.keys.iter() {
                match k.key {
                    Key::Char | Key::Space => { if !k.ctrl { let ch = if k.key == Key::Space { ' ' } else { k.ch }; let bi = char_byte(&st.text, st.caret); st.text.insert(bi, ch); st.caret += 1; st.blink = caret_reset(self.io.time); } }
                    Key::Backspace => { if st.caret > 0 { let bi = char_byte(&st.text, st.caret - 1); st.text.remove(bi); st.caret -= 1; } }
                    Key::Delete => { if st.caret < st.text.chars().count() { let bi = char_byte(&st.text, st.caret); st.text.remove(bi); } }
                    Key::Left => { if st.caret > 0 { st.caret -= 1; } st.blink = caret_reset(self.io.time); }
                    Key::Right => { if st.caret < st.text.chars().count() { st.caret += 1; } st.blink = caret_reset(self.io.time); }
                    Key::Home => st.caret = 0,
                    Key::End => st.caret = st.text.chars().count(),
                    Key::Enter => entered = true,
                    Key::Escape => st.focused = false,
                    _ => {}
                }
            }
        }
        if st.focused { self.sys.blink_req = true; }
        let tr = Rect::new(tx, r.y, r.right() - tx - 8.0, r.h);
        if st.text.is_empty() {
            let c = self.th.label3();
            self.text_in(tr, hint, 13.0, Weight::Regular, c, Align::Left);
            if st.focused && caret_on(self.io.time, st.blink) { let a = self.th.accent(); self.cv.fill_rect(Rect::new(tr.x, r.cy() - 8.0, 1.5, 16.0), a); }
        } else {
            self.cv.push_clip(tr);
            let shown: String = if st.mask { st.text.chars().map(|_| '•').collect() } else { st.text.clone() };
            let pre: String = shown.chars().take(st.caret).collect();
            let pw = self.measure(&pre, 13.0, Weight::Regular);
            let scroll = if pw > tr.w - 6.0 { pw - tr.w + 6.0 } else { 0.0 };
            let lc = self.th.label();
            self.text(tr.x - scroll, r.cy() + 4.7, &shown, 13.0, Weight::Regular, lc);
            self.cv.pop_clip();
            if st.focused && caret_on(self.io.time, st.blink) { let a = self.th.accent(); self.cv.fill_rect(Rect::new(tr.x + pw - scroll, r.cy() - 8.0, 1.5, 16.0), a); }
        }
        if resp.hovered { *self.cursor = CursorShape::IBeam; }
        entered
    }

    pub fn group_box(&mut self, r: Rect) {
        self.cv.fill_rrect(r, 12.0, self.th.group_bg());
        self.cv.stroke_rrect(r, 12.0, 0.8, self.th.separator());
    }
}

fn char_byte(s: &str, ci: usize) -> usize { s.char_indices().nth(ci).map(|(i, _)| i).unwrap_or(s.len()) }

/// Caret blink on a 10 Hz grid so cached frames stay exactly in step with live ones.
pub fn caret_on(time: f32, t0: f32) -> bool { let a = crate::mathf::floor(time * 10.0) as i64; let b = crate::mathf::round(t0 * 10.0) as i64; (a - b).rem_euclid(10) < 6 }
pub fn caret_reset(time: f32) -> f32 { crate::mathf::floor(time * 10.0) / 10.0 }
#[derive(Clone, Debug, Default)]
pub struct FieldState { pub text: String, pub caret: usize, pub focused: bool, pub blink: f32, pub mask: bool }

/// Scroll state with wheel inertia, rubber-banding, an overlay scrollbar (fade, hover-grow, drag, click-to-page) and keyboard paging.
/// `Io::wheel.y` is measured in wheel notches (positive = content moves up / view scrolls down); one notch ≈ 48 px at the default speed.
#[derive(Clone, Debug, Default)]
pub struct Scroll { pub y: f32, pub v: f32, pub max: f32, vis: f32, idle: f32, grab: f32, dragging: bool, last_y: f32 }
pub const WHEEL_PX: f32 = 50.0;
impl Scroll {
    pub fn moving(&self) -> bool { self.v.abs() > 0.01 || self.y < -0.01 || self.y > self.max + 0.01 || self.vis > 0.004 || self.dragging }
    pub fn update(&mut self, io: &Io, hovered: bool, max: f32) {
        self.max = max.max(0.0);
        if hovered { self.v += io.wheel.y * WHEEL_PX; }
        let dt = io.dt.min(0.05);
        if !self.dragging {
            self.y += self.v * dt * 60.0 * 0.12;
            self.v *= exp(-dt * 7.5);
            if self.y < 0.0 { self.y += (0.0 - self.y) * (1.0 - exp(-dt * 14.0)); if fabs(self.y) < 0.2 { self.y = 0.0; } }
            if self.y > self.max { self.y += (self.max - self.y) * (1.0 - exp(-dt * 14.0)); if fabs(self.y - self.max) < 0.2 { self.y = self.max; } }
            if fabs(self.v) < 0.02 { self.v = 0.0; }
        }
        if fabs(self.y - self.last_y) > 0.01 || self.v.abs() > 0.05 || (hovered && (io.wheel.y != 0.0)) { self.idle = 0.0; }
        self.last_y = self.y;
    }
    /// PageUp / PageDown / Ctrl+Home / Ctrl+End.
    pub fn keys(&mut self, io: &Io, view: f32) {
        if !io.focused { return; }
        for k in io.keys.iter() {
            match k.key {
                Key::PageDown => self.v += view * 0.9 * 1.04,
                Key::PageUp => self.v -= view * 0.9 * 1.04,
                Key::Home if k.ctrl => self.v -= (self.y + 40.0) * 1.04,
                Key::End if k.ctrl => self.v += (self.max - self.y + 40.0) * 1.04,
                _ => {}
            }
        }
    }
    /// Draw the overlay scrollbar for a viewport whose track is `track` (right edge of the scroll area).
    pub fn bar(&mut self, cx: &mut Ctx, id: &str, track: Rect) {
        if self.max < 1.0 || track.h < 40.0 { self.vis = 0.0; self.dragging = false; return; }
        let dt = cx.io.dt.min(0.05);
        let view = track.h;
        let th = (track.h * view / (self.max + view)).clamp(34.0, track.h);
        let travel = (track.h - th).max(1.0);
        let t = (self.y / self.max).clamp(0.0, 1.0);
        // rubber-band: the thumb squashes a little while overscrolled
        let over = if self.y < 0.0 { -self.y } else if self.y > self.max { self.y - self.max } else { 0.0 };
        let th = (th - over.min(40.0) * 0.5).max(24.0);
        let ty = if self.y < 0.0 { track.y } else if self.y > self.max { track.bottom() - th } else { track.y + travel * t };
        let strip = Rect::new(track.right() - 16.0, track.y, 16.0, track.h);
        let thumb = Rect::new(track.right() - 16.0, ty - 2.0, 16.0, th + 4.0);
        let hov_strip = cx.hover(strip);
        if hov_strip { *cx.over_widget = true; }
        if !self.dragging && cx.io.pressed && cx.hover(thumb) { self.dragging = true; self.grab = cx.io.mouse.y - ty; }
        else if !self.dragging && cx.io.pressed && hov_strip { let dir = if cx.io.mouse.y < ty { -1.0 } else { 1.0 }; self.v += dir * view * 0.9 * 1.04; }
        if self.dragging {
            if cx.io.down { self.y = (((cx.io.mouse.y - self.grab - track.y) / travel).clamp(0.0, 1.0)) * self.max; self.v = 0.0; self.idle = 0.0; }
            else { self.dragging = false; }
        }
        self.idle += dt;
        let target = if self.dragging || hov_strip || self.idle < 0.9 { 1.0 } else { 0.0 };
        self.vis += (target - self.vis) * (1.0 - exp(-dt * if target > self.vis { 22.0 } else { 6.5 }));
        if target == 0.0 && self.vis < 0.004 { self.vis = 0.0; }
        let hid = id_of(id) ^ 0x5CB;
        let grow = cx.anim(id2(hid, 1), if self.dragging || cx.hover(thumb) || hov_strip { 1.0 } else { 0.0 });
        if self.vis < 0.01 { return; }
        let lab = cx.th.label();
        if grow > 0.01 { cx.cv.fill_rrect(Rect::new(track.right() - 13.0 - 1.0, track.y, 11.0, track.h), 5.5, lab.fade(0.055 * grow * self.vis)); }
        let w = 5.0 + 4.0 * grow;
        let thr = Rect::new(track.right() - w - 3.0, ty, w, th);
        let a = (0.30 + 0.16 * grow + if self.dragging { 0.14 } else { 0.0 }) * self.vis;
        cx.cv.fill_rrect(thr, w * 0.5, lab.fade(a));
    }
}

/// Simple vertical form layout for Settings-style panes.
pub struct Form { pub x: f32, pub y: f32, pub w: f32 }
pub struct Group { pub x: f32, pub w: f32, pub y: f32, pub row_h: f32, pub idx: usize }

impl<'a> Ctx<'a> {
    pub fn group_begin(&mut self, f: &mut Form, rows: usize, row_h: f32) -> Group {
        let h = rows as f32 * row_h;
        self.group_box(Rect::new(f.x, f.y, f.w, h));
        let g = Group { x: f.x, w: f.w, y: f.y, row_h, idx: 0 };
        f.y += h + 18.0;
        g
    }
    pub fn group_row(&mut self, g: &mut Group) -> Rect {
        let r = Rect::new(g.x, g.y + g.idx as f32 * g.row_h, g.w, g.row_h);
        if g.idx > 0 { let c = self.th.separator(); self.cv.fill_rect(Rect::new(r.x + 14.0, r.y, r.w - 14.0, 1.0), c); }
        g.idx += 1;
        r
    }
    pub fn heading(&mut self, f: &mut Form, s: &str) {
        let c = self.th.label2();
        self.text(f.x + 6.0, f.y + 12.0, s, 12.0, Weight::Semibold, c);
        f.y += 22.0;
    }
    pub fn caption(&mut self, f: &mut Form, s: &str) {
        let lines = self.fonts.wrap(s, 11.5, Weight::Regular, f.w - 12.0);
        f.y -= 8.0;
        let c = self.th.label2();
        for l in lines { self.text(f.x + 6.0, f.y + 12.0, &l, 11.5, Weight::Regular, c); f.y += 15.0; }
        f.y += 12.0;
    }
    pub fn row_toggle(&mut self, g: &mut Group, id: &str, label: &str, sub: &str, on: &mut bool) -> bool {
        let r = self.group_row(g);
        let lc = self.th.label();
        if sub.is_empty() {
            self.text_in(Rect::new(r.x + 14.0, r.y, r.w - 90.0, r.h), label, 13.5, Weight::Regular, lc, Align::Left);
        } else {
            self.text(r.x + 14.0, r.y + r.h * 0.5 - 2.0, label, 13.5, Weight::Regular, lc);
            let c2 = self.th.label2();
            self.text(r.x + 14.0, r.y + r.h * 0.5 + 13.0, sub, 11.5, Weight::Regular, c2);
        }
        self.toggle(id, Rect::new(r.right() - 14.0 - 40.0, r.cy() - 11.0, 40.0, 22.0), on)
    }
    /// A dimmed, non-interactive switch (right edge of a row whose feature has no backend yet) with a short tag.
    pub fn dead_switch(&mut self, r: Rect, tag: &str) {
        let sw = Rect::new(r.right() - 14.0 - 40.0, r.cy() - 11.0, 40.0, 22.0);
        let off = self.th.pick(Color::rgba(120, 120, 128, 40), Color::rgba(120, 120, 128, 60));
        self.cv.fill_rrect(sw, 11.0, off);
        self.cv.fill_rrect(Rect::new(sw.x + 2.0, sw.y + 2.0, 18.0, 18.0), 9.0, Color::WHITE.fade(0.55));
        let c = self.th.label3();
        self.text_in(Rect::new(r.x, r.y, sw.x - r.x - 10.0, r.h), tag, 11.0, Weight::Regular, c, Align::Right);
    }
    /// A label-only row (no control) for a setting that needs a kernel service the shell does not have yet.
    pub fn row_note(&mut self, g: &mut Group, label: &str, tag: &str) {
        let r = self.group_row(g);
        let (l2, c3) = (self.th.label2(), self.th.label3());
        self.text_in(Rect::new(r.x + 14.0, r.y, r.w - 200.0, r.h), label, 13.5, Weight::Regular, l2, Align::Left);
        self.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), tag, 11.0, Weight::Regular, c3, Align::Right);
    }
    /// A switch row for something the shell cannot act on yet: shown dimmed, with “Needs kernel support” instead of pretending to work.
    pub fn row_unavailable(&mut self, g: &mut Group, label: &str, sub: &str) {
        let r = self.group_row(g);
        let l2 = self.th.label2();
        if sub.is_empty() { self.text_in(Rect::new(r.x + 14.0, r.y, r.w - 200.0, r.h), label, 13.5, Weight::Regular, l2, Align::Left); }
        else {
            self.text(r.x + 14.0, r.y + r.h * 0.5 - 2.0, label, 13.5, Weight::Regular, l2);
            let c3 = self.th.label3();
            let s = self.fonts.fit(sub, 11.5, Weight::Regular, r.w - 220.0);
            self.text(r.x + 14.0, r.y + r.h * 0.5 + 13.0, &s, 11.5, Weight::Regular, c3);
        }
        self.dead_switch(r, "Unavailable");
    }
    pub fn row_slider(&mut self, g: &mut Group, id: &str, label: &str, v: &mut f32, lo: &str, hi: &str) -> bool {
        let r = self.group_row(g);
        let lc = self.th.label();
        self.text(r.x + 14.0, r.cy() + 4.7, label, 13.5, Weight::Regular, lc);
        let c2 = self.th.label2();
        let sx = r.x + r.w * 0.44; let sw = r.w * 0.38;
        if !lo.is_empty() { self.text_in(Rect::new(sx - 52.0, r.y, 46.0, r.h), lo, 11.5, Weight::Regular, c2, Align::Right); }
        let ch = self.slider(id, Rect::new(sx, r.y, sw, r.h), v);
        if !hi.is_empty() { self.text(sx + sw + 8.0, r.cy() + 4.3, hi, 11.5, Weight::Regular, c2); }
        ch
    }
    pub fn row_value(&mut self, g: &mut Group, label: &str, value: &str) -> Rect {
        let r = self.group_row(g);
        let lc = self.th.label(); let c2 = self.th.label2();
        self.text_in(Rect::new(r.x + 14.0, r.y, r.w * 0.5, r.h), label, 13.5, Weight::Regular, lc, Align::Left);
        self.text_in(Rect::new(r.x + r.w * 0.4, r.y, r.w * 0.6 - 14.0, r.h), value, 13.0, Weight::Regular, c2, Align::Right);
        r
    }
}

#[cfg(test)]
mod dock_tests {
    use super::*;

    #[test]
    fn dock_geometry_follows_the_settings() {
        let mut s = SysState::new();
        let g0 = s.dock_geom();
        assert!(g0.reserve() > g0.pill_h() + g0.margin && g0.pill_h() == g0.base + g0.pad * 2.0);
        s.dock_size = 1.0; assert!(s.dock_geom().base > g0.base);
        s.dock_pill_gap = 1.0; assert!(s.dock_geom().pill_gap > g0.pill_gap);
        s.dock_margin = 1.0; assert!(s.dock_geom().reserve() > g0.reserve());
        s.dock_round = 0.0; assert!(s.dock_geom().radius < g0.radius);
        s.dock_spacing = 0.0; assert!(s.dock_geom().gap < g0.gap);
    }

    #[test]
    fn dock_sig_sees_every_dock_setting_and_reset_restores_stock() {
        let stock = SysState::new().dock_sig();
        let mut s = SysState::new();
        let tweaks: [fn(&mut SysState); 14] = [
            |s| s.dock_folder_pill = false, |s| s.dock_folders_left = true, |s| s.dock_pill_gap = 0.9, |s| s.dock_spacing = 0.1, |s| s.dock_round = 0.2, |s| s.dock_margin = 0.8,
            |s| s.dock_glass = 0.9, |s| s.dock_shadow = 0.1, |s| s.dock_anim = 2, |s| s.dock_tips = false, |s| s.dock_allfiles = false, |s| s.dock_trash = false,
            |s| s.dock_zoom_spread = 0.9, |s| s.dock_icon_style = 2,
        ];
        for t in tweaks.iter() { let mut x = SysState::new(); t(&mut x); assert_ne!(x.dock_sig(), stock); t(&mut s); }
        assert_ne!(s.dock_sig(), stock);
        s.dock_reset();
        assert_eq!(s.dock_sig(), stock, "Reset Dock returns to the stock Dock");
    }

    #[test]
    fn dock_metrics_are_whole_pixels_and_corners_are_concentric() {
        for hs in [false, true] {
            for size in [0.0f32, 0.17, 0.45, 0.73, 1.0] {
                for spacing in [0.0f32, 0.3, 0.5, 1.0] {
                    let mut s = SysState::new();
                    s.shell.dock = if hs { crate::shell::style::DockStyle::Harmony } else { crate::shell::style::DockStyle::Mac };
                    s.dock_size = size; s.dock_spacing = spacing; s.dock_round = 0.5;
                    let g = s.dock_geom();
                    for (n, v) in [("base", g.base), ("pad", g.pad), ("gap", g.gap), ("sep", g.sep), ("pill_gap", g.pill_gap), ("margin", g.margin), ("pill_h", g.pill_h())] { assert_eq!(v, v.round(), "{n} must be a whole pixel ({v})"); }
                    assert_eq!(g.base % 2.0, 0.0, "even base ⇒ icon centres on whole pixels");
                    assert_eq!((g.gap + g.sep) % 2.0, 1.0, "gap + sep odd ⇒ the 1 px divider is centred on one pixel column");
                    // concentric: the pill corner sits exactly `pad` outside the icon corner
                    assert!((g.radius - (g.icon_radius() + g.pad)).abs() < 1e-3, "radius {} vs icon {} + pad {}", g.radius, g.icon_radius(), g.pad);
                }
            }
        }
        // the roundness slider spans tight → concentric → capsule
        let mut s = SysState::new();
        s.dock_round = 0.0; let tight = s.dock_geom().radius;
        s.dock_round = 0.5; let mid = s.dock_geom().radius;
        s.dock_round = 1.0; let full = s.dock_geom();
        assert!(tight < mid && mid < full.radius);
        assert!((full.radius - full.pill_h() * 0.5).abs() < 1e-3, "1.0 is a full capsule");
    }

    #[test]
    fn coalesced_same_frame_click_fires_hit() {
        let mut fonts = Fonts::new();
        let mut scratch = GlassScratch::default();
        let mut anims = Anims::default();
        let mut sys = SysState::new();
        let th = Theme::new();
        let mut cv = Canvas::new(200, 100);
        let area = Rect::new(0.0, 0.0, 200.0, 100.0);
        let r = Rect::new(20.0, 20.0, 100.0, 30.0);
        let io = Io { mouse: Pt::new(50.0, 35.0), down: false, pressed: true, released: true, hot: true, focused: true, ..Io::default() };
        let mut cmds = Vec::new();
        let mut cur = CursorShape::Arrow;
        let mut over = false;
        let mut cx = Ctx { cv: &mut cv, fonts: &mut fonts, scratch: &mut scratch, th: &th, io: &io, anims: &mut anims, sys: &mut sys, cmds: &mut cmds, bounds: area, cursor: &mut cur, over_widget: &mut over };
        let resp = cx.hit(id_of("tap_btn"), r);
        assert!(resp.clicked, "coalesced same-frame press+release must click");
        assert!(over, "hovered widget must mark over_widget");
    }

    #[test]
    fn slider_responds_to_coalesced_tap_and_drag() {
        let mut fonts = Fonts::new();
        let mut scratch = GlassScratch::default();
        let mut anims = Anims::default();
        let mut sys = SysState::new();
        let th = Theme::new();
        let mut cv = Canvas::new(400, 100);
        let area = Rect::new(0.0, 0.0, 400.0, 100.0);
        let r = Rect::new(50.0, 20.0, 230.0, 32.0);
        let mut v = 0.5f32;
        let run = |anims: &mut Anims, sys: &mut SysState, cv: &mut Canvas, fonts: &mut Fonts, scratch: &mut GlassScratch, v: &mut f32, io: Io| -> bool {
            let mut cmds = Vec::new();
            let mut cur = CursorShape::Arrow;
            let mut over = false;
            let mut cx = Ctx { cv, fonts, scratch, th: &th, io: &io, anims, sys, cmds: &mut cmds, bounds: area, cursor: &mut cur, over_widget: &mut over };
            cx.slider("test_sl", r, v)
        };
        // Coalesced tap near 15%
        let x15 = r.x + 15.0 + (r.w - 30.0) * 0.15;
        let ch = run(&mut anims, &mut sys, &mut cv, &mut fonts, &mut scratch, &mut v, Io { mouse: Pt::new(x15, r.cy()), down: false, pressed: true, released: true, hot: true, focused: true, ..Io::default() });
        assert!(ch && (v - 0.15).abs() < 0.02, "coalesced tap failed: ch={} v={}", ch, v);
        // Multi-frame drag to 85%
        let _ = run(&mut anims, &mut sys, &mut cv, &mut fonts, &mut scratch, &mut v, Io { mouse: Pt::new(x15, r.cy()), down: true, pressed: true, hot: true, focused: true, ..Io::default() });
        let x85 = r.x + 15.0 + (r.w - 30.0) * 0.85;
        let ch = run(&mut anims, &mut sys, &mut cv, &mut fonts, &mut scratch, &mut v, Io { mouse: Pt::new(x85, r.cy()), down: true, pressed: false, hot: true, focused: true, ..Io::default() });
        assert!(ch && (v - 0.85).abs() < 0.02, "drag failed: ch={} v={}", ch, v);
        let _ = run(&mut anims, &mut sys, &mut cv, &mut fonts, &mut scratch, &mut v, Io { mouse: Pt::new(x85, r.cy()), down: false, released: true, hot: true, focused: true, ..Io::default() });
        assert!((v - 0.85).abs() < 0.02, "value snapped back on release: v={}", v);
    }

    #[test]
    fn files_sidebar_clicks_navigate_on_coalesced_tap() {
        use crate::app::App;
        use crate::apps::files::Files;
        let mut fonts = Fonts::new();
        let mut scratch = GlassScratch::default();
        let mut anims = Anims::default();
        let mut sys = SysState::new();
        let th = Theme::new();
        let area = Rect::new(0.0, 0.0, 920.0, 620.0);
        let mut cv = Canvas::new(920, 620);
        let mut app = Files::new();
        let mut click_at = |app: &mut Files, x: f32, y: f32| {
            let io = Io { mouse: Pt::new(x, y), down: false, pressed: true, released: true, dt: 0.016, time: 1.0, hot: true, focused: true, ..Io::default() };
            let mut cmds = Vec::new();
            let mut cur = CursorShape::Arrow;
            let mut over = false;
            let mut cx = Ctx { cv: &mut cv, fonts: &mut fonts, scratch: &mut scratch, th: &th, io: &io, anims: &mut anims, sys: &mut sys, cmds: &mut cmds, bounds: area, cursor: &mut cur, over_widget: &mut over };
            app.draw(&mut cx, area);
        };
        // Sidebar Favorites start at y = 58 + 20 = 78, row pitch 31: Applications (78), Desktop (109), Documents (140), Downloads (171)
        click_at(&mut app, 80.0, 186.0);
        assert_eq!(app.title(), "Downloads", "clicking Downloads in sidebar must navigate");
        click_at(&mut app, 80.0, 93.0);
        assert_eq!(app.title(), "Applications", "clicking Applications in sidebar must navigate");
        // Locations section starts after 7*31 + 10 = 227 => 78+227 = 305 header, +20 = 325: Kash HD (325), CLI Applications (356), Drivers (387)
        click_at(&mut app, 80.0, 402.0);
        assert_eq!(app.title(), "Drivers", "clicking Drivers in sidebar must navigate");
    }

    #[test]
    fn lock_screen_buttons_and_pass_field_respond_on_coalesced_tap() {
        use crate::shell::lock::{Lock, Phase};
        let mut fonts = Fonts::new();
        let mut scratch = GlassScratch::default();
        let mut anims = Anims::default();
        let mut sys = SysState::new();
        let uid = sys.users.cur().id;
        let _ = sys.users.set_pass(uid, "test-pass-123", None);
        let th = Theme::new();
        let area = Rect::new(0.0, 0.0, 1280.0, 800.0);
        let bg = Canvas::new(1280, 800);
        let mut cv = Canvas::new(1280, 800);
        let mut lock = Lock::new();
        lock.phase = Phase::Locked;
        lock.show.snap(1.0);
        let mut click_at = |lock: &mut Lock, x: f32, y: f32| {
            let io = Io { mouse: Pt::new(x, y), down: false, pressed: true, released: true, dt: 0.016, time: 2.0, hot: true, focused: true, ..Io::default() };
            let mut cmds = Vec::new();
            let mut cur = CursorShape::Arrow;
            let mut over = false;
            let mut cx = Ctx { cv: &mut cv, fonts: &mut fonts, scratch: &mut scratch, th: &th, io: &io, anims: &mut anims, sys: &mut sys, cmds: &mut cmds, bounds: area, cursor: &mut cur, over_widget: &mut over };
            lock.update_draw(&mut cx, &bg, true);
        };
        // Sleep button sits at cxm - 100 = 540, btn_cy = 800 - 100 = 700
        click_at(&mut lock, 540.0, 700.0);
        assert!(lock.events.iter().any(|e| matches!(e, crate::shell::lock::UiEvent::SleepRequested)), "Sleep button click must emit SleepRequested");
        // Passphrase field sits at cxm=640, ay=800*0.45=360, fy=360+86=446, fh=40 => center (640, 466)
        click_at(&mut lock, 640.0, 466.0);
        assert!(lock.events.iter().any(|e| matches!(e, crate::shell::lock::UiEvent::SleepRequested)));
    }
}
