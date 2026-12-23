//! Desktop styles: every part of the shell (bar, dock, launcher, overview, window buttons, quick settings, widgets)
//! is an independent option; a *preset* is just a bundle of them (Kash · Windows 11 · GNOME · HarmonyOS).
use core::sync::atomic::{AtomicU32, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BarStyle { /// menu bar: logo + app menus left, status right
    Mac, /// slim status bar: clock left, status right (HarmonyOS)
    Harmony }
impl BarStyle {
    pub const ALL: [BarStyle; 2] = [BarStyle::Mac, BarStyle::Harmony];
    pub fn height(self) -> f32 { match self { BarStyle::Mac => 30.0, BarStyle::Harmony => 28.0 } }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DockStyle { /// floating glass pill with fisheye magnification
    Mac, /// stadium pill with hover-lift and running bars (HarmonyOS); magnification can be switched on in Settings → Desktop & Dock
    Harmony }
impl DockStyle { pub const ALL: [DockStyle; 2] = [DockStyle::Mac, DockStyle::Harmony]; }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LauncherStyle { /// full-screen grid of apps with search and a Recent row
    Launchpad }
impl LauncherStyle { pub const ALL: [LauncherStyle; 1] = [LauncherStyle::Launchpad]; }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OverviewStyle { /// Mission Control: Spaces bar on top, type to search apps/files/settings
    Mission }
impl OverviewStyle { pub const ALL: [OverviewStyle; 1] = [OverviewStyle::Mission]; }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CaptionStyle { /// glowing – □ ✕ glyphs (Kash)
    Classic, /// soft pills (HarmonyOS)
    Harmony, /// red / yellow / green dots on the left
    Traffic }
impl CaptionStyle { pub const ALL: [CaptionStyle; 3] = [CaptionStyle::Classic, CaptionStyle::Harmony, CaptionStyle::Traffic]; }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QuickStyle { /// Control Center (macOS)
    Mac, /// big cards + round shortcuts (HarmonyOS control panel)
    Panel }
impl QuickStyle { pub const ALL: [QuickStyle; 2] = [QuickStyle::Mac, QuickStyle::Panel]; }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WidgetStyle { Off, /// flyout panel (Ctrl Alt W)
    Panel, /// service cards on the desktop
    Cards }
impl WidgetStyle { pub const ALL: [WidgetStyle; 3] = [WidgetStyle::Off, WidgetStyle::Panel, WidgetStyle::Cards]; }

pub const PRESET_NAMES: [&str; 4] = ["Fusion", "Kash", "HarmonyOS", "Custom"];

/// How the shell looks and where its pieces live.
#[derive(Clone, Debug)]
pub struct ShellCfg {
    /// 0 Fusion (Kash × Harmony) · 1 Kash · 2 HarmonyOS · 3 Custom (any option edited by hand)
    pub preset: usize,
    pub bar: BarStyle,
    pub dock: DockStyle,
    pub launcher: LauncherStyle,
    pub overview: OverviewStyle,
    pub caption: CaptionStyle,
    pub quick: QuickStyle,
    pub widgets: WidgetStyle,
    /// status items sit in glass capsules (HarmonyOS look) instead of bare icons
    pub bar_chips: bool,
    /// window corner radius (px)
    pub corner: f32,
    /// maximised windows fill the work area edge-to-edge with square corners
    pub max_edge: bool,
    /// show seconds / date next to the clock
    pub clock_date: bool,
    /// top bar height in px (26..38)
    pub bar_height: f32,
    /// top bar background: 0 glass ("Show menu bar background") · 1 transparent (macOS 27 default: titles and icons straight on the wallpaper) · 2 solid
    pub bar_bg: u8,
}

impl ShellCfg {
    pub fn new() -> ShellCfg { ShellCfg::preset(0) }
    pub fn preset(i: usize) -> ShellCfg {
        match i {
            // Kash classic: menu bar, fisheye dock, glowing caption buttons, Control Center
            1 => ShellCfg { preset: 1, bar: BarStyle::Mac, dock: DockStyle::Mac, launcher: LauncherStyle::Launchpad, overview: OverviewStyle::Mission, caption: CaptionStyle::Classic, quick: QuickStyle::Mac, widgets: WidgetStyle::Off, bar_chips: false, corner: 24.0, max_edge: false, clock_date: true, bar_height: 30.0, bar_bg: 1 },
            // HarmonyOS: slim status bar, stadium dock, soft-pill captions, control panel, service cards
            2 => ShellCfg { preset: 2, bar: BarStyle::Harmony, dock: DockStyle::Harmony, launcher: LauncherStyle::Launchpad, overview: OverviewStyle::Mission, caption: CaptionStyle::Harmony, quick: QuickStyle::Panel, widgets: WidgetStyle::Cards, bar_chips: true, corner: 20.0, max_edge: false, clock_date: true, bar_height: 28.0, bar_bg: 1 },
            // Fusion: Kash's menu bar, glowing classic caption buttons, clear glass + Harmony's stadium dock (with magnification), control panel and service cards
            _ => ShellCfg { preset: 0, bar: BarStyle::Mac, dock: DockStyle::Harmony, launcher: LauncherStyle::Launchpad, overview: OverviewStyle::Mission, caption: CaptionStyle::Classic, quick: QuickStyle::Panel, widgets: WidgetStyle::Cards, bar_chips: false, corner: 22.0, max_edge: false, clock_date: true, bar_height: 30.0, bar_bg: 1 },
        }
    }
    /// Pixels the top bar occupies.
    pub fn top_inset(&self) -> f32 { self.bar_height.clamp(26.0, 38.0) }
}

/// Which status icons the top bar shows (the Control Center icon is always there so the panel can never be lost).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BarItems { pub search: bool, pub battery: bool, pub wifi: bool }
impl BarItems { pub fn new() -> BarItems { BarItems { search: true, battery: false, wifi: false } } }

/// Number of shortcut tiles the Control Center panel can show.
pub const CC_TILES: usize = 8;
pub const CC_TILE_NAMES: [&str; CC_TILES] = ["Wi-Fi", "Bluetooth", "Kash Share", "Focus", "Dark mode", "Clear glass", "Block sensors", "Block radios"];

/// What the Control Center / quick-settings panel contains. The Panel layout honours the order, the shortcut switches and the
/// slider cards; the Control Center (Mac) layout honours the slider cards and the security row.
#[derive(Clone, Debug, PartialEq)]
pub struct CcCfg {
    /// tile ids (0..8) in display order
    pub order: [u8; CC_TILES],
    /// bit per tile id: shown
    pub on: u8,
    pub bright: bool,
    pub volume: bool,
    /// the Liquid Glass “Clear ↔ Tinted” slider card
    pub look: bool,
    /// Mac layout: the Block sensors / Block radios row
    pub security_row: bool,
}
impl CcCfg {
    pub fn new() -> CcCfg { CcCfg { order: [0, 1, 2, 3, 4, 5, 6, 7], on: 0xFF, bright: true, volume: true, look: true, security_row: true } }
    pub fn shown(&self, id: u8) -> bool { self.on & (1 << id) != 0 }
    pub fn set_shown(&mut self, id: u8, v: bool) { if v { self.on |= 1 << id; } else { self.on &= !(1 << id); } }
    /// tile ids to draw, in order
    pub fn tiles(&self) -> alloc::vec::Vec<u8> { self.order.iter().copied().filter(|t| self.shown(*t)).collect() }
    pub fn cards(&self) -> usize { self.bright as usize + self.volume as usize + self.look as usize }
    /// move the tile at position `i` up (-1) or down (+1) in the order
    pub fn shift(&mut self, i: usize, dir: i32) {
        let j = i as i32 + dir;
        if j < 0 || j >= CC_TILES as i32 { return; }
        self.order.swap(i, j as usize);
    }
    /// height of the Panel layout for this content
    pub fn panel_h(&self) -> f32 {
        let rows = ((self.tiles().len() + 3) / 4) as f32;
        16.0 + rows * 94.0 + if rows > 0.0 { 6.0 } else { 0.0 } + self.cards() as f32 * 76.0 + 2.0 + 34.0 + 16.0
    }
    /// height of the Control Center (Mac) layout for this content
    pub fn mac_h(&self) -> f32 {
        let top = 12.0 + 138.0 + 10.0; // connectivity / focus / dark+clear block
        let sec = if self.security_row { 72.0 } else { 0.0 };
        top + sec + self.cards() as f32 * 70.0 + if self.cards() > 0 { 0.0 } else { -8.0 } + 12.0
    }
}

/// Window-manager behaviour (independent of the visual style).
#[derive(Clone, Debug)]
pub struct WmCfg {
    /// hovering the maximise button shows the Snap Layouts flyout
    pub snap_layouts: bool,
    /// after snapping, offer the remaining windows for the empty zones
    pub snap_assist: bool,
    pub focus_follows_mouse: bool,
    pub center_new: bool,
    /// gap between tiled windows / to the screen edge
    pub gap: f32,
    pub outer_gap: f32,
    /// share of the area the master window takes in master-stack tiling
    pub master_ratio: f32,
    /// auto-tiling mode per workspace (index into `wm::TileMode::ALL`)
    pub tile: [u8; 8],
    /// GNOME-style: always one empty workspace at the end, empties vanish
    pub ws_dynamic: bool,
    pub ws_wrap: bool,
    /// show the workspace name pill when switching
    pub ws_osd: bool,
    /// the overview lists windows of every workspace, not just the current one
    pub overview_all: bool,
    /// animation speed multiplier (1 = normal)
    pub anim_speed: f32,
    /// 0..1 shadow strength under windows
    pub shadow: f32,
    /// dim inactive windows a little (0..1)
    pub dim_inactive: f32,
    /// double-click a title bar: maximise
    pub dbl_maximize: bool,
    /// shake a window by its title bar to minimise all the others
    pub shake_minimize: bool,
    /// read-only mirrors written by the Desktop every frame (so Settings can show them)
    pub ws_cur: usize,
    pub ws_count: usize,
}
impl WmCfg {
    pub fn new() -> WmCfg {
        WmCfg { snap_layouts: true, snap_assist: true, focus_follows_mouse: false, center_new: false, gap: 8.0, outer_gap: 8.0, master_ratio: 0.55, tile: [0; 8], ws_dynamic: false, ws_wrap: true, ws_osd: true,
            overview_all: false, anim_speed: 1.0, shadow: 0.6, dim_inactive: 0.4, dbl_maximize: true, shake_minimize: true, ws_cur: 0, ws_count: 1 }
    }
}

// ─────────────── process-wide shell metrics ───────────────
// The shell lays itself out relative to these (top bar height, space reserved at the bottom, which edge the quick panels hang from).
// They are set once per frame by `Desktop::frame`; a kernel runs the UI on one thread so relaxed atomics are plenty.
static TOP: AtomicU32 = AtomicU32::new(0x41F0_0000);      // 30.0
static BOTTOM: AtomicU32 = AtomicU32::new(0x4300_0000);   // 128.0
static PBOT: AtomicU32 = AtomicU32::new(0);
static QUICK: AtomicU32 = AtomicU32::new(0);
static QH_PANEL: AtomicU32 = AtomicU32::new(0x43C0_0000); // 384.0
static QH_MAC: AtomicU32 = AtomicU32::new(0x43E9_0000);   // 466.0

pub fn set_metrics(top: f32, bottom: f32, panels_bottom: bool) {
    TOP.store(top.to_bits(), Ordering::Relaxed); BOTTOM.store(bottom.to_bits(), Ordering::Relaxed); PBOT.store(panels_bottom as u32, Ordering::Relaxed);
}
pub fn set_quick(q: QuickStyle) { QUICK.store(q as u32, Ordering::Relaxed); }
/// Heights of the two Control Center layouts for the current content (set once per frame from `CcCfg`).
pub fn set_quick_heights(panel: f32, mac: f32) { QH_PANEL.store(panel.to_bits(), Ordering::Relaxed); QH_MAC.store(mac.to_bits(), Ordering::Relaxed); }
pub fn quick_height(q: QuickStyle) -> f32 { f32::from_bits(match q { QuickStyle::Mac => QH_MAC.load(Ordering::Relaxed), QuickStyle::Panel => QH_PANEL.load(Ordering::Relaxed) }) }
/// Which quick-settings layout is active (the flyout geometry depends on it).
pub fn quick_style() -> QuickStyle { QuickStyle::ALL[(QUICK.load(Ordering::Relaxed) as usize).min(1)] }
/// Height of the top bar (0 when there is none).
#[inline] pub fn bar_h() -> f32 { f32::from_bits(TOP.load(Ordering::Relaxed)) }
/// Pixels reserved at the bottom of the screen (dock / taskbar), used for the work area.
#[inline] pub fn bottom_inset() -> f32 { f32::from_bits(BOTTOM.load(Ordering::Relaxed)) }
#[inline] pub fn panels_bottom() -> bool { PBOT.load(Ordering::Relaxed) != 0 }
/// Top of a panel of height `h` hanging from the bar, or sitting above the taskbar when `panels_bottom()`.
pub fn panel_y(screen_h: f32, h: f32) -> f32 {
    if panels_bottom() { (screen_h - bottom_inset() - 12.0 - h).max(8.0) } else { bar_h() + 8.0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_has_the_transparent_macos_bar_and_fusion_has_no_chips() {
        for i in 0..3 { assert_eq!(ShellCfg::preset(i).bar_bg, 1, "preset {} starts with no bar background", i); }
        assert!(!ShellCfg::preset(0).bar_chips, "Fusion's bar is the plain macOS one");
    }
}
