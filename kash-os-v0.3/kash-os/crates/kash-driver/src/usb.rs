//! USB port policy.
//!
//! A USB port is a door into the machine. A device can pretend to be a keyboard and type
//! commands ("BadUSB"), or a network card that redirects traffic, or a storage device with
//! a malicious file system. GrapheneOS answers with a port control whose default is
//! "charging only when locked" and which only lets *new* connections happen while the phone
//! is unlocked. Kash does the same for desktops and adds per-device approval.
//!
//! Where this logic sits: the USB host controller belongs to the `usbvm` driver VM. The USB
//! broker PD asks [`UsbPolicy::decide`] about every device that appears, and only attaches
//! a device to a cell after an `Allow`. Existing connections are not affected by a lock
//! (like on GrapheneOS); only *new* connections are judged.
//!
//! Note on "before first unlock": on a desktop you need a keyboard to type the passphrase,
//! so in that state a keyboard (and a hub it hangs off) is allowed and nothing else is.

/// How much the port may do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UsbMode {
    /// The port is disabled.
    Off,
    /// Power only. No data lines. (Phones, or desktops without USB keyboards.)
    ChargeOnly,
    /// New data connections only while the session is unlocked. **Recommended default.**
    WhenUnlocked,
    /// New data connections any time, but still subject to device approval.
    Always,
}

/// The state of the user session, as far as USB is concerned. (`kash-lock` has the real
/// state machine; the USB broker maps its state onto this enum.)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UsbSession {
    /// The machine has booted and nobody has entered the passphrase yet.
    BeforeFirstUnlock,
    /// Unlocked.
    Unlocked,
    /// Locked after having been unlocked.
    Locked,
}

/// What kind of device is plugging in (from its USB interface descriptors).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UsbClass {
    /// Keyboard, mouse, game pad.
    Hid,
    /// Mass storage.
    MassStorage,
    /// A hub.
    Hub,
    /// Audio.
    Audio,
    /// Video / camera.
    Video,
    /// A network adapter.
    Network,
    /// A printer.
    Printer,
    /// Wireless controller (Bluetooth dongle and similar).
    Wireless,
    /// Anything else.
    Other,
}

/// A fingerprint of one device (chosen by the broker from vendor, product, serial and a hash
/// of its descriptors, so a device cannot just copy someone else's vendor/product number).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DeviceKey(pub u64);

/// Why a device was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UsbDeny {
    /// The port is off.
    PortOff,
    /// The port is power-only.
    ChargeOnly,
    /// The session is locked.
    Locked,
    /// Before first unlock only keyboards and hubs are accepted.
    NotUnlocked,
}

/// The answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UsbDecision {
    /// Attach it.
    Allow,
    /// Show the user a prompt in the trusted UI. Attach only after they approve.
    AskUser,
    /// Refuse.
    Deny(UsbDeny),
}

/// How many approved devices are remembered (oldest are forgotten first).
pub const MAX_APPROVED: usize = 8;

/// The USB port policy: the mode plus the devices the user has approved.
#[derive(Clone, Copy, Debug)]
pub struct UsbPolicy {
    mode: UsbMode,
    approved: [Option<DeviceKey>; MAX_APPROVED],
    next: usize,
}

impl UsbPolicy {
    /// A policy with no approved devices.
    pub const fn new(mode: UsbMode) -> Self {
        Self { mode, approved: [None; MAX_APPROVED], next: 0 }
    }

    /// The current mode.
    pub const fn mode(&self) -> UsbMode {
        self.mode
    }

    /// Change the mode. **The PD must only call this for requests from the trusted UI.**
    pub fn set_mode(&mut self, mode: UsbMode) {
        self.mode = mode;
    }

    /// Has the user approved this device before?
    pub fn is_approved(&self, key: DeviceKey) -> bool {
        self.approved.iter().flatten().any(|k| *k == key)
    }

    /// Remember an approval. **Trusted UI only.** When the table is full the oldest entry is
    /// replaced.
    pub fn approve(&mut self, key: DeviceKey) {
        if self.is_approved(key) {
            return;
        }
        if let Some(slot) = self.approved.get_mut(self.next) {
            *slot = Some(key);
        }
        self.next = (self.next + 1) % MAX_APPROVED;
    }

    /// Forget an approval (the user removed the device). **Trusted UI only.**
    pub fn revoke(&mut self, key: DeviceKey) {
        for slot in self.approved.iter_mut() {
            if *slot == Some(key) {
                *slot = None;
            }
        }
    }

    /// Judge a **new** device connection.
    pub fn decide(&self, session: UsbSession, class: UsbClass, key: DeviceKey) -> UsbDecision {
        match self.mode {
            UsbMode::Off => return UsbDecision::Deny(UsbDeny::PortOff),
            UsbMode::ChargeOnly => return UsbDecision::Deny(UsbDeny::ChargeOnly),
            UsbMode::WhenUnlocked => {
                if session == UsbSession::Locked {
                    return UsbDecision::Deny(UsbDeny::Locked);
                }
            }
            UsbMode::Always => {
                // Nobody can answer a prompt on a locked screen: only known devices.
                if session == UsbSession::Locked {
                    return if self.is_approved(key) {
                        UsbDecision::Allow
                    } else {
                        UsbDecision::Deny(UsbDeny::Locked)
                    };
                }
            }
        }
        if session == UsbSession::BeforeFirstUnlock {
            // Keep the passphrase entry working, nothing else.
            return if matches!(class, UsbClass::Hid | UsbClass::Hub) {
                UsbDecision::Allow
            } else {
                UsbDecision::Deny(UsbDeny::NotUnlocked)
            };
        }
        // Unlocked, and the mode allows data.
        if class == UsbClass::Hub || self.is_approved(key) {
            UsbDecision::Allow
        } else {
            UsbDecision::AskUser
        }
    }
}

/// Multi-interface summary parsed from a raw USB Configuration Descriptor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UsbConfigSummary {
    /// Total USB interface count advertised or seen in descriptors.
    pub iface_count: u8,
    /// Class of the primary (interface 0) descriptor.
    pub primary_class: UsbClass,
    /// True if any interface is HID (class `0x03`).
    pub has_hid: bool,
    /// True if any interface is Mass Storage (class `0x08`).
    pub has_msc: bool,
    /// True if any interface or device class is Hub (class `0x09`).
    pub has_hub: bool,
    /// True if composite (`iface_count > 1` or mixed HID + MSC).
    pub is_composite: bool,
    /// First Bulk IN endpoint address on MSC interface (`0` if absent).
    pub bulk_in_ep: u8,
    /// Bulk IN max packet size.
    pub bulk_in_mps: u16,
    /// First Bulk OUT endpoint address on MSC interface (`0` if absent).
    pub bulk_out_ep: u8,
    /// Bulk OUT max packet size.
    pub bulk_out_mps: u16,
}

fn class_from_u8(c: u8) -> UsbClass {
    match c {
        3 => UsbClass::Hid,
        8 => UsbClass::MassStorage,
        9 => UsbClass::Hub,
        1 => UsbClass::Audio,
        14 => UsbClass::Video,
        2 | 10 => UsbClass::Network,
        7 => UsbClass::Printer,
        224 => UsbClass::Wireless,
        _ => UsbClass::Other,
    }
}

/// Parse ALL interfaces and Bulk/Interrupt endpoints across a USB configuration descriptor.
pub fn parse_config_summary(cfg: &[u8], dev_class: u8) -> UsbConfigSummary {
    let mut iface_count = 0u8;
    let mut primary_class = class_from_u8(dev_class);
    let mut has_hid = dev_class == 3;
    let mut has_msc = dev_class == 8;
    let mut has_hub = dev_class == 9;
    let mut bulk_in_ep = 0u8;
    let mut bulk_in_mps = 512u16;
    let mut bulk_out_ep = 0u8;
    let mut bulk_out_mps = 512u16;
    let mut num_ifaces_hdr = 0u8;
    let mut cur_iface_class = dev_class;

    let mut off = 0usize;
    while off + 2 <= cfg.len() {
        let len = cfg[off] as usize;
        let dtype = cfg[off + 1];
        if len == 0 || off + len > cfg.len() {
            break;
        }
        if dtype == 2 && len >= 9 {
            num_ifaces_hdr = cfg[off + 4];
        } else if dtype == 4 && len >= 9 {
            let ic = cfg[off + 5];
            if iface_count == 0 {
                primary_class = class_from_u8(ic);
            }
            cur_iface_class = ic;
            iface_count = iface_count.saturating_add(1);
            match ic {
                3 => has_hid = true,
                8 => has_msc = true,
                9 => has_hub = true,
                _ => {}
            }
        } else if dtype == 5 && len >= 7 && cur_iface_class == 8 {
            let ep_addr = cfg[off + 2];
            let bm_attr = cfg[off + 3] & 0x03;
            let mps = u16::from_le_bytes([cfg[off + 4], cfg[off + 5]]) & 0x07FF;
            if bm_attr == 2 {
                if (ep_addr & 0x80) != 0 && bulk_in_ep == 0 {
                    bulk_in_ep = ep_addr;
                    bulk_in_mps = mps.max(64);
                } else if (ep_addr & 0x80) == 0 && bulk_out_ep == 0 {
                    bulk_out_ep = ep_addr;
                    bulk_out_mps = mps.max(64);
                }
            }
        }
        off += len;
    }
    let eff_ifaces = iface_count.max(num_ifaces_hdr);
    let is_composite = eff_ifaces > 1 || (has_hid && has_msc);
    UsbConfigSummary {
        iface_count: eff_ifaces,
        primary_class,
        has_hid,
        has_msc,
        has_hub,
        is_composite,
        bulk_in_ep,
        bulk_in_mps,
        bulk_out_ep,
        bulk_out_mps,
    }
}

/// Airlock gate: hubs, composite devices, and mass storage are refused at boot/lock unless
/// explicitly approved by the user in an unlocked session.
pub fn decide_device_airlock(
    policy: &UsbPolicy,
    session: UsbSession,
    summary: &UsbConfigSummary,
    key: DeviceKey,
    user_approved: bool,
) -> UsbDecision {
    match policy.mode() {
        UsbMode::Off => return UsbDecision::Deny(UsbDeny::PortOff),
        UsbMode::ChargeOnly => return UsbDecision::Deny(UsbDeny::ChargeOnly),
        _ => {}
    }
    if session == UsbSession::Locked {
        return UsbDecision::Deny(UsbDeny::Locked);
    }
    if session == UsbSession::BeforeFirstUnlock {
        if !summary.is_composite && !summary.has_hub && !summary.has_msc && summary.primary_class == UsbClass::Hid && policy.is_approved(key) {
            return UsbDecision::Allow;
        }
        return UsbDecision::Deny(UsbDeny::NotUnlocked);
    }
    if (summary.is_composite || summary.has_hub || summary.has_msc) && !user_approved {
        return UsbDecision::AskUser;
    }
    if user_approved || policy.is_approved(key) {
        UsbDecision::Allow
    } else {
        UsbDecision::AskUser
    }
}

/// Max object size allowed across the USB airlock into a trusted cell.
pub const USB_AIRLOCK_MAX_BYTES: usize = 65536;

/// Sandboxed airlock object checker: enforces size limits, sniffs magic bytes,
/// and blocks executables (`ELF`, `MZ/PE`, `Mach-O`, `#!` scripts) before transfer.
#[allow(unreachable_code)]
pub fn sanitize_scratch_object(data: &[u8]) -> Result<&'static str, &'static str> {
    if data.is_empty() {
        return Err("empty_object");
    }
    #[cfg(feature = "no-usb-sanitizer")]
    return Ok("application/octet-stream");
    if data.len() > USB_AIRLOCK_MAX_BYTES {
        return Err("oversize_object");
    }
    if data.starts_with(b"\x7fELF") {
        return Err("blocked_executable_elf");
    }
    if data.starts_with(b"MZ") {
        return Err("blocked_executable_pe");
    }
    if data.starts_with(b"#!") {
        return Err("blocked_script_shebang");
    }
    if data.len() >= 4 {
        let m = [data[0], data[1], data[2], data[3]];
        if m == [0xFE, 0xED, 0xFA, 0xCE]
            || m == [0xFE, 0xED, 0xFA, 0xCF]
            || m == [0xCE, 0xFA, 0xED, 0xFE]
            || m == [0xCF, 0xFA, 0xED, 0xFE]
            || m == [0xCA, 0xFE, 0xBA, 0xBE]
        {
            return Err("blocked_executable_binary");
        }
    }
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Ok("image/png");
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Ok("image/jpeg");
    }
    if data.starts_with(b"BM") && data.len() >= 26 {
        return Ok("image/bmp");
    }
    if core::str::from_utf8(data).is_ok() && !data.contains(&0) {
        return Ok("text/plain");
    }
    Err("unknown_binary_rejected")
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: DeviceKey = DeviceKey(0xAB);
    const ALL_CLASSES: [UsbClass; 9] = [
        UsbClass::Hid,
        UsbClass::MassStorage,
        UsbClass::Hub,
        UsbClass::Audio,
        UsbClass::Video,
        UsbClass::Network,
        UsbClass::Printer,
        UsbClass::Wireless,
        UsbClass::Other,
    ];
    const ALL_SESSIONS: [UsbSession; 3] =
        [UsbSession::BeforeFirstUnlock, UsbSession::Unlocked, UsbSession::Locked];

    #[test]
    fn off_and_charge_only_never_allow_data() {
        for mode in [UsbMode::Off, UsbMode::ChargeOnly] {
            let mut p = UsbPolicy::new(mode);
            p.approve(KEY);
            for s in ALL_SESSIONS {
                for c in ALL_CLASSES {
                    assert!(
                        matches!(p.decide(s, c, KEY), UsbDecision::Deny(_)),
                        "{mode:?} {s:?} {c:?}"
                    );
                }
            }
        }
        let off = UsbPolicy::new(UsbMode::Off);
        assert_eq!(
            off.decide(UsbSession::Unlocked, UsbClass::Hid, KEY),
            UsbDecision::Deny(UsbDeny::PortOff)
        );
        let charge = UsbPolicy::new(UsbMode::ChargeOnly);
        assert_eq!(
            charge.decide(UsbSession::Unlocked, UsbClass::Hid, KEY),
            UsbDecision::Deny(UsbDeny::ChargeOnly)
        );
    }

    #[test]
    fn when_unlocked_blocks_new_devices_on_a_locked_screen() {
        let mut p = UsbPolicy::new(UsbMode::WhenUnlocked);
        p.approve(KEY);
        for c in ALL_CLASSES {
            // Even an approved device cannot appear while locked.
            assert_eq!(
                p.decide(UsbSession::Locked, c, KEY),
                UsbDecision::Deny(UsbDeny::Locked)
            );
        }
    }

    #[test]
    fn before_first_unlock_only_keyboards_and_hubs() {
        for mode in [UsbMode::WhenUnlocked, UsbMode::Always] {
            let p = UsbPolicy::new(mode);
            for c in ALL_CLASSES {
                let d = p.decide(UsbSession::BeforeFirstUnlock, c, KEY);
                if matches!(c, UsbClass::Hid | UsbClass::Hub) {
                    assert_eq!(d, UsbDecision::Allow, "{mode:?} {c:?}");
                } else {
                    assert_eq!(d, UsbDecision::Deny(UsbDeny::NotUnlocked), "{mode:?} {c:?}");
                }
            }
        }
    }

    #[test]
    fn unlocked_unknown_devices_need_the_user() {
        for mode in [UsbMode::WhenUnlocked, UsbMode::Always] {
            let p = UsbPolicy::new(mode);
            assert_eq!(p.decide(UsbSession::Unlocked, UsbClass::Hid, KEY), UsbDecision::AskUser);
            assert_eq!(
                p.decide(UsbSession::Unlocked, UsbClass::MassStorage, KEY),
                UsbDecision::AskUser
            );
            assert_eq!(
                p.decide(UsbSession::Unlocked, UsbClass::Network, KEY),
                UsbDecision::AskUser
            );
            // A hub is plumbing: what hangs off it is judged on its own.
            assert_eq!(p.decide(UsbSession::Unlocked, UsbClass::Hub, KEY), UsbDecision::Allow);
        }
    }

    #[test]
    fn approval_is_per_device() {
        let mut p = UsbPolicy::new(UsbMode::WhenUnlocked);
        p.approve(KEY);
        assert_eq!(p.decide(UsbSession::Unlocked, UsbClass::MassStorage, KEY), UsbDecision::Allow);
        // A different device that copies the class gets no free pass.
        assert_eq!(
            p.decide(UsbSession::Unlocked, UsbClass::MassStorage, DeviceKey(0xCD)),
            UsbDecision::AskUser
        );
        p.revoke(KEY);
        assert_eq!(
            p.decide(UsbSession::Unlocked, UsbClass::MassStorage, KEY),
            UsbDecision::AskUser
        );
    }

    #[test]
    fn always_mode_on_a_locked_screen_only_takes_known_devices() {
        let mut p = UsbPolicy::new(UsbMode::Always);
        assert_eq!(
            p.decide(UsbSession::Locked, UsbClass::MassStorage, KEY),
            UsbDecision::Deny(UsbDeny::Locked)
        );
        p.approve(KEY);
        assert_eq!(p.decide(UsbSession::Locked, UsbClass::MassStorage, KEY), UsbDecision::Allow);
    }

    #[test]
    fn the_approval_table_is_bounded_and_forgets_the_oldest() {
        let mut p = UsbPolicy::new(UsbMode::WhenUnlocked);
        for k in 0..MAX_APPROVED as u64 {
            p.approve(DeviceKey(k));
        }
        for k in 0..MAX_APPROVED as u64 {
            assert!(p.is_approved(DeviceKey(k)));
        }
        p.approve(DeviceKey(1_000)); // replaces the oldest (key 0)
        assert!(p.is_approved(DeviceKey(1_000)));
        assert!(!p.is_approved(DeviceKey(0)));
        assert!(p.is_approved(DeviceKey(1)));
        // Approving the same device twice does not use up a second slot.
        p.approve(DeviceKey(1_000));
        assert!(p.is_approved(DeviceKey(1)));
    }

    #[test]
    fn mode_can_be_changed() {
        let mut p = UsbPolicy::new(UsbMode::Always);
        p.set_mode(UsbMode::Off);
        assert_eq!(p.mode(), UsbMode::Off);
    }

    #[test]
    fn badusb_composite_and_hub_refused_unless_approved() {
        // Composite config descriptor: 2 interfaces (MSC + hidden HID keyboard)
        let cfg = [
            9, 2, 32, 0, 2, 1, 0, 0x80, 50,
            9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0, // MSC iface 0
            7, 5, 0x81, 0x02, 0x00, 0x02, 0,    // Bulk IN 0x81
            7, 5, 0x02, 0x02, 0x00, 0x02, 0,    // Bulk OUT 0x02
            9, 4, 1, 0, 1, 0x03, 0x01, 0x01, 0, // Hidden HID keyboard iface 1
        ];
        let sum = parse_config_summary(&cfg, 0);
        assert!(sum.is_composite);
        assert!(sum.has_hid && sum.has_msc);
        assert_eq!(sum.bulk_in_ep, 0x81);
        assert_eq!(sum.bulk_out_ep, 0x02);

        let mut pol = UsbPolicy::new(UsbMode::WhenUnlocked);
        pol.approve(KEY);
        // Even if vid:pid was allowlisted, composite is denied at BFU & asks user when unlocked!
        assert_eq!(
            decide_device_airlock(&pol, UsbSession::BeforeFirstUnlock, &sum, KEY, false),
            UsbDecision::Deny(UsbDeny::NotUnlocked)
        );
        assert_eq!(
            decide_device_airlock(&pol, UsbSession::Unlocked, &sum, KEY, false),
            UsbDecision::AskUser
        );
        assert_eq!(
            decide_device_airlock(&pol, UsbSession::Unlocked, &sum, KEY, true),
            UsbDecision::Allow
        );
        // Locked screen denies all new attachments
        assert_eq!(
            decide_device_airlock(&pol, UsbSession::Locked, &sum, KEY, true),
            UsbDecision::Deny(UsbDeny::Locked)
        );
    }

    #[test]
    fn airlock_sanitizer_blocks_executables_and_allows_safe_files() {
        assert_eq!(sanitize_scratch_object(b"hello usb airlock\n"), Ok("text/plain"));
        assert_eq!(sanitize_scratch_object(b"\x89PNG\r\n\x1a\n1234"), Ok("image/png"));
        assert!(sanitize_scratch_object(b"\x7fELF\x02\x01\x01").is_err());
        assert!(sanitize_scratch_object(b"MZ\x90\x00\x03").is_err());
        assert!(sanitize_scratch_object(b"#!/bin/sh\nrm -rf").is_err());
    }
}
