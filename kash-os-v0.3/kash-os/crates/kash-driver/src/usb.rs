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
}
