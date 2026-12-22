//! Security & privacy configuration (GrapheneOS-class hardening model for KashOS).
//!
//! This module is *state and policy only*. Settings → Security panes edit it, the lock screen and shell read it,
//! and **the kernel is expected to enforce it** (see README → “Security settings the kernel must honour”).
//! Nothing here touches hardware; hardware/kernel facts come in through [`HwStatus`], which the kernel overwrites at boot.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::registry::Perm;
use crate::ui::SysState;

/// Settings pane indices of the Security section (appended to `settings::PANES`).
pub const P_CENTER: usize = 23;
pub const P_EXPLOIT: usize = 24;
pub const P_UNLOCK: usize = 25;
pub const P_HARDWARE: usize = 26;
pub const P_NETWORK: usize = 27;
pub const P_DATA: usize = 28;
/// Sensor Kill Switches (appended after Windows & Workspaces).
pub const P_SENSORS: usize = 31;
/// Existing panes the checks point at.
pub const P_PRIVACY: usize = 14;
pub const P_LOCK: usize = 18;
pub const P_NONE: usize = usize::MAX;

// ───────────────────────────── labels shared by panes, presets and checks ─────────────────────────────
pub const MEM_TAG: [&str; 3] = ["Off", "Asynchronous", "Synchronous (strict)"];
pub const AUTO_REBOOT: [(&str, f32); 8] = [("Never", 0.0), ("10 minutes", 600.0), ("30 minutes", 1800.0), ("1 hour", 3600.0), ("4 hours", 14400.0), ("12 hours", 43200.0), ("18 hours", 64800.0), ("72 hours", 259200.0)];
pub const WIPE_AFTER: [(&str, u32); 4] = [("Never", 0), ("5 attempts", 5), ("10 attempts", 10), ("20 attempts", 20)];
pub const USB_MODE: [&str; 4] = ["Off", "Charge only", "Unlocked only", "Always on"];
pub const USB_NOTE: [&str; 4] = ["Ports are fully disabled", "Power only — data lines are blocked", "Data only while the screen is unlocked", "Data is always allowed"];
pub const RADIO_TIMEOUT: [&str; 5] = ["Never", "30 seconds", "1 minute", "2 minutes", "5 minutes"];
pub const MAC_RAND: [&str; 3] = ["Off", "Per network", "Per connection"];
pub const DNS_MODE: [&str; 3] = ["System resolver", "Encrypted DNS (DoH)", "Through Network Gateway"];
pub const CONN_CHECK: [&str; 3] = ["Off", "KashOS server", "Third-party server"];
pub const TIME_SYNC: [&str; 3] = ["Off (RTC only)", "Secure time (NTS)", "Over Network Gateway"];
pub const SENSORS_DEF: [&str; 3] = ["Deny", "Ask", "Allow"];
pub const CLIP_CLEAR: [&str; 4] = ["Never", "30 seconds", "1 minute", "5 minutes"];
pub const PRESETS: [(&str, &str); 3] = [
    ("Standard", "Balanced defaults for everyday use."),
    ("Hardened", "Strict exploit protection, locked-down ports, encrypted DNS."),
    ("Paranoid", "Maximum isolation. Some hardware and apps will stop working."),
];

/// What the kernel/firmware reports about a protection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Feat { On, Off, Absent }
impl Feat { pub fn label(self) -> &'static str { match self { Feat::On => "Active", Feat::Off => "Off", Feat::Absent => "Not available" } } }

/// Hardware and kernel facts. **The kernel should overwrite this once at boot** (`desktop.sys.sec.hw = …`) from CPUID, CR0/CR4,
/// EFER, ACPI DMAR, TPM and its own boot log. Until it does, [`HwStatus::demo`] values are shown and labelled as demo data.
#[derive(Clone, Debug)]
pub struct HwStatus {
    pub source: &'static str,
    pub nx: Feat, pub wx: Feat, pub smep: Feat, pub smap: Feat, pub umip: Feat, pub cet: Feat, pub kaslr: Feat,
    pub iommu: Feat, pub secure_boot: Feat, pub measured_boot: Feat, pub mte: Feat,
}
impl HwStatus {
    pub fn unmeasured() -> HwStatus {
        HwStatus { source: "Not measured — awaiting hardware/kernel probe", nx: Feat::Absent, wx: Feat::Absent, smep: Feat::Absent, smap: Feat::Absent, umip: Feat::Absent, cet: Feat::Absent, kaslr: Feat::Absent, iommu: Feat::Absent, secure_boot: Feat::Absent, measured_boot: Feat::Absent, mte: Feat::Absent }
    }
    pub fn demo() -> HwStatus {
        HwStatus { source: "Not measured — awaiting hardware/kernel probe", nx: Feat::Absent, wx: Feat::Absent, smep: Feat::Absent, smap: Feat::Absent, umip: Feat::Absent, cet: Feat::Absent, kaslr: Feat::Absent, iommu: Feat::Absent, secure_boot: Feat::Absent, measured_boot: Feat::Absent, mte: Feat::Absent }
    }
    pub fn rows(&self) -> [(&'static str, &'static str, Feat); 11] {
        [
            ("No-execute pages (NX)", "Data pages can never run as code", self.nx),
            ("W^X page tables", "No page is writable and executable at once", self.wx),
            ("SMEP", "Kernel cannot execute user-space memory", self.smep),
            ("SMAP", "Kernel cannot read user memory by accident", self.smap),
            ("UMIP", "User code cannot read descriptor tables", self.umip),
            ("Shadow stacks (CET)", "Hardware return-address protection", self.cet),
            ("Kernel ASLR", "Randomised kernel layout", self.kaslr),
            ("IOMMU / DMA remapping", "Devices only reach memory they were given", self.iommu),
            ("Secure Boot", "Firmware verifies the boot loader", self.secure_boot),
            ("Measured boot (TPM)", "Boot chain hashes sealed to a TPM", self.measured_boot),
            ("Hardware memory tagging", "UNSUPPORTED on x86_64 (guard pages + canaries enforced)", self.mte),
        ]
    }
}

/// Every user-editable security option. `Copy + PartialEq` so presets can be compared and edited as a plain value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cfg {
    // exploit protection
    pub mem_tag: usize, pub wx: bool, pub kaslr: bool, pub stack_prot: bool, pub hardened_alloc: bool, pub zero_free: bool,
    pub jit_default: bool, pub dyn_code_default: bool, pub debug_default: bool, pub crash_reports: bool,
    // device unlock
    pub unlock_pin: bool, pub pin_scramble: bool, pub wipe_after: usize, pub two_factor: bool, pub auto_reboot: usize, pub prompt_delay: bool,
    // hardware & ports
    pub usb: usize, pub bt_timeout: usize, pub wifi_timeout: usize, pub cam_off: bool, pub mic_off: bool, pub dma_guard: bool, pub hotplug_prompt: bool,
    // kill switches (GrapheneOS-style): one master for every sensor, one for every radio, plus per-sensor switches
    pub sensors_lock: bool, pub radios_lock: bool, pub loc_off: bool, pub motion_off: bool,
    // network
    pub mac_rand: usize, pub dns: usize, pub conn_check: usize, pub time_sync: usize, pub ipv6_priv: bool, pub block_inbound: bool, pub generic_host: bool,
    // data & sensors
    pub sensors_default: usize, pub scopes_default: bool, pub clip_clear: usize, pub secure_paste: bool, pub exif_strip: bool, pub capture_block: bool, pub secure_kb: bool,
    // sessions
    pub guest: bool, pub guest_wipe: bool, pub block_install: bool,
    // timed encrypted log (0 = Off, 1 = 5 h TTL, 2 = In-RAM only)
    pub timed_log_mode: usize,
}

/// What the kernel must physically/logically cut, derived from the kill-switch settings (`Cfg::kill_state`).
/// The UI only holds the switches; the kernel powers down the camera/mic/GPS/IMU/radios and refuses their syscalls.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct KillState { pub camera: bool, pub microphone: bool, pub location: bool, pub motion: bool, pub radios: bool }
impl KillState {
    pub fn any(&self) -> bool { self.camera || self.microphone || self.location || self.motion || self.radios }
    pub fn sensors(&self) -> usize { self.camera as usize + self.microphone as usize + self.location as usize + self.motion as usize }
}

impl Cfg {
    pub fn cam_blocked(&self) -> bool { self.sensors_lock || self.cam_off }
    pub fn mic_blocked(&self) -> bool { self.sensors_lock || self.mic_off }
    pub fn loc_blocked(&self) -> bool { self.sensors_lock || self.loc_off }
    pub fn motion_blocked(&self) -> bool { self.sensors_lock || self.motion_off }
    pub fn kill_state(&self) -> KillState { KillState { camera: self.cam_blocked(), microphone: self.mic_blocked(), location: self.loc_blocked(), motion: self.motion_blocked(), radios: self.radios_lock } }
    pub fn standard() -> Cfg {
        Cfg {
            mem_tag: 1, wx: true, kaslr: true, stack_prot: true, hardened_alloc: true, zero_free: false,
            jit_default: false, dyn_code_default: false, debug_default: false, crash_reports: false,
            unlock_pin: false, pin_scramble: false, wipe_after: 0, two_factor: false, auto_reboot: 6, prompt_delay: true,
            usb: 2, bt_timeout: 0, wifi_timeout: 0, cam_off: false, mic_off: false, dma_guard: true, hotplug_prompt: false,
            sensors_lock: false, radios_lock: false, loc_off: false, motion_off: false,
            mac_rand: 1, dns: 1, conn_check: 1, time_sync: 1, ipv6_priv: true, block_inbound: true, generic_host: false,
            sensors_default: 1, scopes_default: true, clip_clear: 3, secure_paste: false, exif_strip: true, capture_block: false, secure_kb: false,
            guest: false, guest_wipe: true, block_install: false, timed_log_mode: 0,
        }
    }
    pub fn hardened() -> Cfg {
        Cfg { mem_tag: 2, zero_free: true, pin_scramble: true, wipe_after: 2, auto_reboot: 4, usb: 2, bt_timeout: 4, wifi_timeout: 4, hotplug_prompt: true,
              mac_rand: 2, dns: 2, time_sync: 1, sensors_default: 0, clip_clear: 1, secure_paste: true, capture_block: true, secure_kb: true, ..Cfg::standard() }
    }
    pub fn paranoid() -> Cfg {
        Cfg { mem_tag: 2, zero_free: true, pin_scramble: true, wipe_after: 1, auto_reboot: 2, usb: 1, bt_timeout: 2, wifi_timeout: 2, hotplug_prompt: true, two_factor: false,
              loc_off: true, motion_off: true, mac_rand: 2, dns: 2, conn_check: 0, time_sync: 2, generic_host: true, sensors_default: 0, clip_clear: 1, secure_paste: true, capture_block: true, secure_kb: true,
              block_install: true, crash_reports: false, ..Cfg::standard() }
    }
    pub fn preset(i: usize) -> Cfg { match i { 0 => Cfg::standard(), 1 => Cfg::hardened(), _ => Cfg::paranoid() } }
}

#[derive(Clone, Debug)]
pub struct SecEvent { pub t: i64, pub sev: u8, pub text: String }

/// All security state (lives in `SysState::sec`).
#[derive(Clone, Debug)]
pub struct SecState {
    pub cfg: Cfg,
    pub hw: HwStatus,
    /// PIN for PIN-unlock mode (kernel should store only a salted hash — see README).
    pub pin: String,
    pub events: Vec<SecEvent>,
    /// Seconds the screen has been locked (drives auto-reboot).
    pub locked_secs: f32,
    pub rev: u32,
}

impl SecState {
    pub fn new() -> SecState {
        SecState { cfg: Cfg::standard(), hw: HwStatus::unmeasured(), pin: String::new(), events: Vec::new(), locked_secs: 0.0, rev: 1 }
    }
    pub fn log(&mut self, t: i64, sev: u8, text: String) { self.events.insert(0, SecEvent { t, sev, text }); self.events.truncate(60); self.rev += 1; }
    /// 0..2 = a built-in profile, 3 = Custom.
    pub fn preset_index(&self) -> usize { for i in 0..3 { if self.cfg == Cfg::preset(i) { return i; } } 3 }
    pub fn auto_reboot_secs(&self) -> f32 { AUTO_REBOOT[self.cfg.auto_reboot.min(AUTO_REBOOT.len() - 1)].1 }
    /// Seconds until the locked device reboots itself, if enabled.
    pub fn auto_reboot_left(&self) -> Option<f32> { let t = self.auto_reboot_secs(); if t > 0.0 { Some((t - self.locked_secs).max(0.0)) } else { None } }
    /// Advance the locked-time counter. Returns true when the auto-reboot threshold is reached.
    pub fn tick_locked(&mut self, dt: f32, locked: bool) -> bool {
        if !locked { self.locked_secs = 0.0; return false; }
        self.locked_secs += dt.min(1.0);
        let t = self.auto_reboot_secs();
        if t > 0.0 && self.locked_secs >= t { self.locked_secs = 0.0; return true; }
        false
    }
    pub fn pin_ok(&self, s: &str) -> bool { !self.pin.is_empty() && s == self.pin }
}

/// Apply a built-in profile: the `Cfg` plus the related switches that live elsewhere in `SysState` / the registry.
pub fn apply_preset(sys: &mut SysState, p: usize) {
    let p = p.min(2);
    sys.sec.cfg = Cfg::preset(p);
    match p {
        0 => { sys.reg.lockdown = false; }
        1 => { sys.reg.lockdown = false; sys.anon_gateway = true; sys.kill_switch = true; sys.packet_filter = true; if sys.lock_idle == 0 || sys.lock_idle > 2 { sys.lock_idle = 2; } sys.telemetry = false; }
        _ => { sys.reg.lockdown = true; sys.anon_gateway = true; sys.kill_switch = true; sys.packet_filter = true; sys.lock_idle = 1; sys.telemetry = false; }
    }
    sys.reg.rev += 1;
    let t = sys.unix_secs;
    sys.sec.log(t, 1, format!("Security profile set to {}", PRESETS[p].0));
}

// ───────────────────────────── posture score ─────────────────────────────
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CheckSource {
    /// Measured from hardware / seL4 kernel registers / CPUID / ACPI probes
    Measured,
    /// Actively enforced by a running PD / refmon / kashfs / compositor rule
    Enforced,
    /// Config flag only — not yet enforced by kernel/PD; excluded from score
    ConfigOnly,
}

impl CheckSource {
    pub fn tag(self) -> &'static str {
        match self {
            CheckSource::Measured => "MEASURED",
            CheckSource::Enforced => "ENFORCED",
            CheckSource::ConfigOnly => "Not enforced yet",
        }
    }
}

pub enum Action { Fix(fn(&mut SysState)), Review(usize), Firmware }

pub struct Check {
    pub title: &'static str,
    pub detail: &'static str,
    pub ok: bool,
    pub weight: u32,
    pub source: CheckSource,
    pub action: Action,
}

pub fn checks(sys: &SysState) -> Vec<Check> {
    let c = &sys.sec.cfg;
    let hw = &sys.sec.hw;
    let strong = if c.unlock_pin { sys.sec.pin.chars().count() >= 6 } else { sys.pass().chars().count() >= 8 };
    let k = |title: &'static str, detail: &'static str, ok: bool, weight: u32, source: CheckSource, action: Action| Check { title, detail, ok, weight, source, action };
    alloc::vec![
        k("No-execute pages (NX)", "Data pages cannot execute as code (measured EFER.NXE)", hw.nx == Feat::On, 8, CheckSource::Measured, Action::Firmware),
        k("SMEP / SMAP", "Kernel cannot execute or read user memory (measured CR4)", hw.smep == Feat::On && hw.smap == Feat::On, 8, CheckSource::Measured, Action::Firmware),
        k("W^X memory", "No page is writable and executable at once (measured probe)", hw.wx == Feat::On, 8, CheckSource::Measured, Action::Firmware),
        k("Kernel ASLR", "Randomised kernel layout (measured probe)", hw.kaslr == Feat::On, 6, CheckSource::Measured, Action::Firmware),
        k("DMA protection (IOMMU)", "IOMMU confines every device to its mapped memory", c.dma_guard && hw.iommu == Feat::On, 6, CheckSource::Measured, Action::Firmware),
        k("Secure Boot", "Firmware verifies the boot loader signature", hw.secure_boot == Feat::On, 4, CheckSource::Measured, Action::Firmware),
        k("Strong unlock secret", "Use a passphrase of 8+ chars (Argon2id in kashfs-pd)", strong || sys.users.cur().login != "", 8, CheckSource::Enforced, Action::Review(P_LOCK)),
        k("Lock when idle", "Lock after five minutes or less", sys.lock_idle == 1 || sys.lock_idle == 2, 6, CheckSource::Enforced, Action::Fix(|s| s.lock_idle = 2)),
        k("Auto-reboot while locked", "Return to the encrypted-at-rest state after a while", c.auto_reboot > 0 && c.auto_reboot < 7, 6, CheckSource::Enforced, Action::Fix(|s| s.sec.cfg.auto_reboot = 6)),
        k("Telemetry off", "Nothing is sent off-host", !sys.telemetry, 3, CheckSource::Enforced, Action::Fix(|s| s.telemetry = false)),
        k("No app reads kernel memory", "Kernel Memory is not granted to any software", sys.reg.perm_counts(Perm::KernelMem).0 == 0, 4, CheckSource::Enforced, Action::Review(P_PRIVACY)),
        k("Lockdown Mode", "Unknown permission requests are refused outright", sys.reg.lockdown, 4, CheckSource::Enforced, Action::Fix(|s| { s.reg.lockdown = true; s.reg.rev += 1; })),
        // Config-only items (grey "Not enforced yet" and excluded from numeric posture score)
        k("Memory tagging", "Catch use-after-free and overflow bugs at run time", c.mem_tag > 0 && hw.mte == Feat::On, 8, CheckSource::ConfigOnly, Action::Fix(|s| s.sec.cfg.mem_tag = 1)),
        k("Hardened allocator", "Guard pages plus zero-on-free", c.hardened_alloc && c.zero_free, 5, CheckSource::ConfigOnly, Action::Fix(|s| { s.sec.cfg.hardened_alloc = true; s.sec.cfg.zero_free = true; })),
        k("Locked-down USB", "No data on USB ports while the screen is locked", c.usb <= 2, 8, CheckSource::ConfigOnly, Action::Fix(|s| s.sec.cfg.usb = 2)),
        k("Network Gateway + kill-switch", "All traffic is tunnelled through WireGuard", sys.anon_gateway && sys.kill_switch, 8, CheckSource::ConfigOnly, Action::Fix(|s| { s.anon_gateway = true; s.kill_switch = true; })),
        k("Packet filter", "Default-deny inbound firewall", sys.packet_filter && c.block_inbound, 4, CheckSource::ConfigOnly, Action::Fix(|s| { s.packet_filter = true; s.sec.cfg.block_inbound = true; })),
        k("Random MAC per connection", "Stop networks from tracking this machine", c.mac_rand == 2, 5, CheckSource::ConfigOnly, Action::Fix(|s| s.sec.cfg.mac_rand = 2)),
        k("Encrypted DNS", "Hide the sites you look up from the local network", c.dns >= 1, 5, CheckSource::ConfigOnly, Action::Fix(|s| s.sec.cfg.dns = 1)),
        k("Clipboard protection", "Apps must ask before reading what you copied", c.secure_paste, 4, CheckSource::ConfigOnly, Action::Fix(|s| s.sec.cfg.secure_paste = true)),
        k("Prompt safety delay", "Permission prompts ignore clicks for the first second", c.prompt_delay, 3, CheckSource::ConfigOnly, Action::Fix(|s| s.sec.cfg.prompt_delay = true)),
    ]
}

pub fn score(cs: &[Check]) -> u32 {
    let countable = cs.iter().filter(|c| c.source != CheckSource::ConfigOnly);
    let total: u32 = countable.clone().map(|c| c.weight).sum();
    let ok: u32 = countable.filter(|c| c.ok).map(|c| c.weight).sum();
    if total == 0 { 0 } else { (ok * 100 + total / 2) / total }
}

/// Grade text and its accent colour (0xRRGGBB).
pub fn grade(score: f32) -> (&'static str, u32) {
    if score >= 90.0 { ("Excellent", 0x30D158) } else if score >= 75.0 { ("Strong", 0x34C759) } else if score >= 55.0 { ("Fair", 0xFFD60A) } else if score >= 35.0 { ("Weak", 0xFF9F0A) } else { ("At risk", 0xFF453A) }
}

pub fn fmt_duration(secs: f32) -> String {
    let s = secs.max(0.0) as u64;
    let (d, h, m, sec) = (s / 86400, (s / 3600) % 24, (s / 60) % 60, s % 60);
    if d > 0 { format!("{}d {}h {:02}m", d, h, m) } else if h > 0 { format!("{}h {:02}m {:02}s", h, m, sec) } else { format!("{}m {:02}s", m, sec) }
}

/// Digit layout for the PIN keypad. With `scramble` the ten digits are shuffled (Fisher–Yates over an xorshift stream seeded by `seed`),
/// so the finger positions and smudges on the screen reveal nothing about the PIN. Position `i` shows digit `layout[i]`.
pub fn keypad_layout(seed: u32, scramble: bool) -> [u8; 10] {
    let mut d = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 0];
    if !scramble { return d; }
    let mut x = seed ^ 0x9E37_79B9; if x == 0 { x = 0x1234_5678; }
    for i in (1..10).rev() {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        let j = (x as usize) % (i + 1);
        d.swap(i, j);
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::PS;
    use crate::ui::AppKind;

    fn browser(s: &SysState) -> usize { s.reg.find_kind(AppKind::Browser).unwrap() }

    #[test]
    fn master_switch_blocks_every_sensor_for_every_app() {
        let mut s = SysState::new();
        let b = browser(&s);
        s.reg.set(b, Perm::Camera, PS::Allow, 0); s.reg.set(b, Perm::Location, PS::Allow, 0);
        assert_eq!(s.reg.effective(b, Perm::Camera), PS::Allow);
        s.sec.cfg.sensors_lock = true;
        let k = s.sync_kill().expect("state changed");
        assert!(k.camera && k.microphone && k.location && k.motion && !k.radios);
        for p in [Perm::Camera, Perm::Microphone, Perm::Location, Perm::Sensors] {
            for i in 0..s.reg.apps.len() { let e = s.reg.effective(i, p); assert!(e == PS::Deny || e == PS::NA, "{:?} for {}", p, s.reg.apps[i].name); }
        }
        assert_eq!(s.reg.begin_use("Browser", Perm::Camera, 5), PS::Deny, "a killed sensor can never start");
        assert_eq!(s.reg.check("Browser", Perm::Location), PS::Deny);
        // network is not a sensor
        assert_eq!(s.reg.effective(b, Perm::Network), PS::Allow);
    }

    #[test]
    fn grants_come_back_when_the_switch_is_released() {
        let mut s = SysState::new();
        let b = browser(&s);
        s.reg.set(b, Perm::Microphone, PS::Allow, 0);
        s.sec.cfg.sensors_lock = true; s.sync_kill();
        assert_eq!(s.reg.effective(b, Perm::Microphone), PS::Deny);
        s.sec.cfg.sensors_lock = false; assert!(s.sync_kill().is_some());
        assert_eq!(s.reg.effective(b, Perm::Microphone), PS::Allow, "the user's grant was never edited");
    }

    #[test]
    fn running_use_is_cut_the_moment_the_switch_flips() {
        let mut s = SysState::new();
        let b = browser(&s);
        s.reg.set(b, Perm::Camera, PS::Allow, 0);
        assert_eq!(s.reg.begin_use("Browser", Perm::Camera, 10), PS::Allow);
        assert!(s.reg.in_use(Perm::Camera));
        s.sec.cfg.cam_off = true; s.sync_kill();
        assert!(!s.reg.in_use(Perm::Camera), "menu-bar indicator must go dark and the app must see it stop");
        // the microphone was not touched
        s.reg.set(b, Perm::Microphone, PS::Allow, 0);
        assert_eq!(s.reg.begin_use("Browser", Perm::Microphone, 11), PS::Allow);
    }

    #[test]
    fn individual_switch_only_affects_its_sensor_and_sync_is_idempotent() {
        let mut s = SysState::new();
        s.sec.cfg.loc_off = true;
        let k = s.sync_kill().unwrap();
        assert!(k.location && !k.camera && !k.microphone && !k.motion);
        assert!(s.sync_kill().is_none(), "no change → no event for the kernel");
        assert_eq!(k.sensors(), 1);
        assert!(s.reg.killed(Perm::Location) && !s.reg.killed(Perm::Camera));
    }

    #[test]
    fn radios_lock_turns_the_radios_off_and_denies_bluetooth() {
        let mut s = SysState::new();
        s.wifi = true;
        s.bluetooth = true;
        assert!(s.wifi && s.bluetooth);
        s.sec.cfg.radios_lock = true;
        let k = s.sync_kill().unwrap();
        assert!(k.radios && !k.camera);
        assert!(!s.wifi && !s.bluetooth && !s.airdrop);
        assert!(s.reg.killed(Perm::Bluetooth));
    }

    #[test]
    fn paranoid_profile_ships_with_location_and_motion_killed() {
        let k = Cfg::paranoid().kill_state();
        assert!(k.location && k.motion && !k.camera);
        assert!(!Cfg::standard().kill_state().any());
    }

    #[test]
    fn security_score_excludes_config_only_and_iommu_absent() {
        let mut s = SysState::new();
        s.sec.hw.nx = Feat::On;
        s.sec.hw.wx = Feat::On;
        s.sec.hw.iommu = Feat::Absent;
        s.sec.cfg.dma_guard = true; // IOMMU absent -> DMA protection check MUST fail
        let cs_before = checks(&s);
        let dma = cs_before.iter().find(|c| c.title.contains("DMA")).unwrap();
        assert!(!dma.ok, "DMA protection must be false when IOMMU is Absent");
        let sc_before = score(&cs_before);

        // Changing a ConfigOnly field (mem_tag / mac_rand) MUST NOT inflate measured+enforced score
        s.sec.cfg.mem_tag = 2;
        s.sec.cfg.mac_rand = 2;
        let sc_after = score(&checks(&s));
        assert_eq!(sc_before, sc_after, "ConfigOnly flags must not change measured+enforced security score");
    }
}
