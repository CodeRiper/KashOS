//! Isolated Application Cell ABI (`kash-app-abi`).
//!
//! Defines the capability-isolated surface shared frame header, input ring slots,
//! UI<->App wire messages, permission tokens, and bounded media decoders (`BMP`, `PNG`, `JPEG`).
//! Strictly `#![no_std]` and `#![forbid(unsafe_code)]` with zero panic paths.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod media;
pub mod surface;

pub use surface::*;

/// Isolated application virtual base address for a cell's private shared surface frame.
pub const APP_SURFACE_VADDR: usize = 0x3800_0000;
/// Base virtual region in `ui-pd` where up to `MAX_ACTIVE_APP_SLOTS` open app surfaces are mapped.
pub const UI_APP_SURF_BASE: usize = 0x3A00_0000;
/// Stride per open app surface slot (`2 MiB`).
pub const APP_SURF_SLOT_STRIDE: usize = 0x0020_0000;
/// Maximum simultaneously running GUI app cell windows.
pub const MAX_ACTIVE_APP_SLOTS: usize = 8;

/// Built-in / packaged `.kapp` application kind & seL4 endpoint badge identifier.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum AppIdKind {
    Terminal = 10,
    Files = 11,
    Settings = 12,
    Browser = 13,
    Notes = 15,
    Calculator = 16,
    Photos = 17,
    ActivityMonitor = 18,
    About = 19,
}

impl AppIdKind {
    /// Convert a numeric badge into an `AppIdKind`.
    pub fn from_badge(badge: usize) -> Option<Self> {
        match badge {
            10 => Some(Self::Terminal),
            11 => Some(Self::Files),
            12 => Some(Self::Settings),
            13 => Some(Self::Browser),
            15 => Some(Self::Notes),
            16 => Some(Self::Calculator),
            17 => Some(Self::Photos),
            18 => Some(Self::ActivityMonitor),
            19 => Some(Self::About),
            _ => None,
        }
    }

    /// Canonical `.kapp` manifest `app_id`.
    pub const fn app_id(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Files => "files",
            Self::Settings => "settings",
            Self::Browser => "browser",
            Self::Notes => "notes",
            Self::Calculator => "calculator",
            Self::Photos => "photos",
            Self::ActivityMonitor => "monitor",
            Self::About => "about",
        }
    }

    /// Display title shown in trusted compositor window chrome.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Terminal => "Terminal",
            Self::Files => "Files",
            Self::Settings => "Settings",
            Self::Browser => "Browser",
            Self::Notes => "Notes",
            Self::Calculator => "Calculator",
            Self::Photos => "Photos",
            Self::ActivityMonitor => "Activity Monitor",
            Self::About => "About KashOS",
        }
    }

    /// Parse canonical `app_id` string into `AppIdKind`.
    pub fn from_app_id(id: &str) -> Option<Self> {
        let short = id.strip_prefix("com.kashos.").unwrap_or(id);
        match short {
            "terminal" => Some(Self::Terminal),
            "files" => Some(Self::Files),
            "settings" => Some(Self::Settings),
            "browser" => Some(Self::Browser),
            "notes" => Some(Self::Notes),
            "calculator" => Some(Self::Calculator),
            "photos" => Some(Self::Photos),
            "monitor" | "activitymonitor" => Some(Self::ActivityMonitor),
            "about" => Some(Self::About),
            _ => None,
        }
    }
}

/// Wire error returned when decoding untrusted `AppMsg` or surface headers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AbiErr {
    Truncated,
    UnknownTag,
    BadMagic,
    OutOfBounds,
    InvalidUtf8,
    Overflow,
}

/// Permission category encoded in `AppMsg::RequestPermission`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum AppPermTag {
    KashfsOwnZone = 1,
    NetHost = 2,
    UsbMassStorage = 3,
    Camera = 4,
    Mic = 5,
    StoragePicker = 6,
}

impl AppPermTag {
    /// Parse raw tag byte.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::KashfsOwnZone),
            2 => Some(Self::NetHost),
            3 => Some(Self::UsbMassStorage),
            4 => Some(Self::Camera),
            5 => Some(Self::Mic),
            6 => Some(Self::StoragePicker),
            _ => None,
        }
    }
}

/// IPC message decoded from an unprivileged app cell over `EP_UI` or `EP_REFMON`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AppMsg {
    Ready { app_badge: u16, w: u16, h: u16 },
    Dirty { seq: u32, x: u16, y: u16, w: u16, h: u16 },
    RequestPermission { perm: AppPermTag, host: [u8; 48], host_len: u8 },
    RequestPicker { op: u8, path: [u8; 64], path_len: u8 },
    ClipboardCopy { len: u8, bytes: [u8; 64] },
    ClipboardPasteReq,
}

pub const MSG_TAG_READY: u8 = 1;
pub const MSG_TAG_DIRTY: u8 = 2;
pub const MSG_TAG_REQ_PERM: u8 = 3;
pub const MSG_TAG_REQ_PICKER: u8 = 4;
pub const MSG_TAG_CLIP_COPY: u8 = 5;
pub const MSG_TAG_CLIP_PASTE: u8 = 6;

fn get_u16(b: &[u8], off: usize) -> Result<u16, AbiErr> {
    let s = b.get(off..off + 2).ok_or(AbiErr::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn get_u32(b: &[u8], off: usize) -> Result<u32, AbiErr> {
    let s = b.get(off..off + 4).ok_or(AbiErr::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Decode and validate a canonical binary `AppMsg` from untrusted bytes.
pub fn decode_app_msg(data: &[u8]) -> Result<AppMsg, AbiErr> {
    let &tag = data.first().ok_or(AbiErr::Truncated)?;
    match tag {
        MSG_TAG_READY => {
            if data.len() < 7 {
                return Err(AbiErr::Truncated);
            }
            let app_badge = get_u16(data, 1)?;
            let w = get_u16(data, 3)?;
            let h = get_u16(data, 5)?;
            if AppIdKind::from_badge(app_badge as usize).is_none() {
                return Err(AbiErr::OutOfBounds);
            }
            if w == 0 || h == 0 || w > MAX_SURF_W as u16 || h > MAX_SURF_H as u16 {
                return Err(AbiErr::OutOfBounds);
            }
            Ok(AppMsg::Ready { app_badge, w, h })
        }
        MSG_TAG_DIRTY => {
            if data.len() < 13 {
                return Err(AbiErr::Truncated);
            }
            let seq = get_u32(data, 1)?;
            let x = get_u16(data, 5)?;
            let y = get_u16(data, 7)?;
            let w = get_u16(data, 9)?;
            let h = get_u16(data, 11)?;
            let right = x.checked_add(w).ok_or(AbiErr::Overflow)?;
            let bottom = y.checked_add(h).ok_or(AbiErr::Overflow)?;
            if right as usize > MAX_SURF_W || bottom as usize > MAX_SURF_H {
                return Err(AbiErr::OutOfBounds);
            }
            Ok(AppMsg::Dirty { seq, x, y, w, h })
        }
        MSG_TAG_REQ_PERM => {
            if data.len() < 3 {
                return Err(AbiErr::Truncated);
            }
            let perm = AppPermTag::from_u8(*data.get(1).ok_or(AbiErr::Truncated)?)
                .ok_or(AbiErr::UnknownTag)?;
            let hlen = *data.get(2).ok_or(AbiErr::Truncated)? as usize;
            if hlen > 48 || data.len() < 3 + hlen {
                return Err(AbiErr::OutOfBounds);
            }
            let slice = data.get(3..3 + hlen).ok_or(AbiErr::Truncated)?;
            if core::str::from_utf8(slice).is_err() {
                return Err(AbiErr::InvalidUtf8);
            }
            let mut host = [0u8; 48];
            host[..hlen].copy_from_slice(slice);
            Ok(AppMsg::RequestPermission { perm, host, host_len: hlen as u8 })
        }
        MSG_TAG_REQ_PICKER => {
            if data.len() < 3 {
                return Err(AbiErr::Truncated);
            }
            let op = *data.get(1).ok_or(AbiErr::Truncated)?;
            let plen = *data.get(2).ok_or(AbiErr::Truncated)? as usize;
            if plen > 64 || data.len() < 3 + plen {
                return Err(AbiErr::OutOfBounds);
            }
            let slice = data.get(3..3 + plen).ok_or(AbiErr::Truncated)?;
            if core::str::from_utf8(slice).is_err() {
                return Err(AbiErr::InvalidUtf8);
            }
            let mut path = [0u8; 64];
            path[..plen].copy_from_slice(slice);
            Ok(AppMsg::RequestPicker { op, path, path_len: plen as u8 })
        }
        MSG_TAG_CLIP_COPY => {
            if data.len() < 2 {
                return Err(AbiErr::Truncated);
            }
            let clen = *data.get(1).ok_or(AbiErr::Truncated)? as usize;
            if clen > 64 || data.len() < 2 + clen {
                return Err(AbiErr::OutOfBounds);
            }
            let slice = data.get(2..2 + clen).ok_or(AbiErr::Truncated)?;
            if core::str::from_utf8(slice).is_err() {
                return Err(AbiErr::InvalidUtf8);
            }
            let mut bytes = [0u8; 64];
            bytes[..clen].copy_from_slice(slice);
            Ok(AppMsg::ClipboardCopy { len: clen as u8, bytes })
        }
        MSG_TAG_CLIP_PASTE => Ok(AppMsg::ClipboardPasteReq),
        _ => Err(AbiErr::UnknownTag),
    }
}

/// Encode an `AppMsg` into `out`, returning the written byte count.
pub fn encode_app_msg(msg: &AppMsg, out: &mut [u8]) -> Result<usize, AbiErr> {
    match *msg {
        AppMsg::Ready { app_badge, w, h } => {
            if out.len() < 7 {
                return Err(AbiErr::Truncated);
            }
            out[0] = MSG_TAG_READY;
            out[1..3].copy_from_slice(&app_badge.to_le_bytes());
            out[3..5].copy_from_slice(&w.to_le_bytes());
            out[5..7].copy_from_slice(&h.to_le_bytes());
            Ok(7)
        }
        AppMsg::Dirty { seq, x, y, w, h } => {
            if out.len() < 13 {
                return Err(AbiErr::Truncated);
            }
            out[0] = MSG_TAG_DIRTY;
            out[1..5].copy_from_slice(&seq.to_le_bytes());
            out[5..7].copy_from_slice(&x.to_le_bytes());
            out[7..9].copy_from_slice(&y.to_le_bytes());
            out[9..11].copy_from_slice(&w.to_le_bytes());
            out[11..13].copy_from_slice(&h.to_le_bytes());
            Ok(13)
        }
        AppMsg::RequestPermission { perm, ref host, host_len } => {
            let hlen = (host_len as usize).min(48);
            if out.len() < 3 + hlen {
                return Err(AbiErr::Truncated);
            }
            out[0] = MSG_TAG_REQ_PERM;
            out[1] = perm as u8;
            out[2] = hlen as u8;
            out[3..3 + hlen].copy_from_slice(&host[..hlen]);
            Ok(3 + hlen)
        }
        AppMsg::RequestPicker { op, ref path, path_len } => {
            let plen = (path_len as usize).min(64);
            if out.len() < 3 + plen {
                return Err(AbiErr::Truncated);
            }
            out[0] = MSG_TAG_REQ_PICKER;
            out[1] = op;
            out[2] = plen as u8;
            out[3..3 + plen].copy_from_slice(&path[..plen]);
            Ok(3 + plen)
        }
        AppMsg::ClipboardCopy { len, ref bytes } => {
            let clen = (len as usize).min(64);
            if out.len() < 2 + clen {
                return Err(AbiErr::Truncated);
            }
            out[0] = MSG_TAG_CLIP_COPY;
            out[1] = clen as u8;
            out[2..2 + clen].copy_from_slice(&bytes[..clen]);
            Ok(2 + clen)
        }
        AppMsg::ClipboardPasteReq => {
            if out.is_empty() {
                return Err(AbiErr::Truncated);
            }
            out[0] = MSG_TAG_CLIP_PASTE;
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_msg_roundtrip_and_bounds() {
        let mut buf = [0u8; 96];
        let m = AppMsg::Dirty { seq: 42, x: 10, y: 20, w: 100, h: 50 };
        let n = encode_app_msg(&m, &mut buf).unwrap();
        assert_eq!(decode_app_msg(&buf[..n]), Ok(m));

        let bad_oob = AppMsg::Dirty { seq: 1, x: 800, y: 0, w: 200, h: 10 };
        let n2 = encode_app_msg(&bad_oob, &mut buf).unwrap();
        assert_eq!(decode_app_msg(&buf[..n2]), Err(AbiErr::OutOfBounds));
    }
}
