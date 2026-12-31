//! KashOS Isolated USB Host Driver & Allowlist Protection Domain (`usb-pd`).
//! Owns USB host controllers (xHCI/EHCI/UHCI), executes hardened descriptor parsing,
//! enforces strict default-deny allowlist policy, BadUSB composite splitting,
//! typing-speed heuristics ("rubber-ducky guard"), encrypted storage quotas, and token enrollment.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use kash_driver::usb::{
    decide_device_airlock, parse_config_summary, sanitize_scratch_object, DeviceKey, UsbClass,
    UsbMode, UsbPolicy, UsbSession,
};
use pd_rt::heap::FreeListAllocator;
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_irq_handler_ack, sel4_nbrecv, sel4_nbsend,
    sel4_recv, sel4_reply, sel4_wait, sel4_x86_ioport_in8, sel4_x86_ioport_out8, sel4_yield,
    IpcBuffer, IPC_BUFFER_VADDR,
};

mod ehci;
mod xhci;
use ehci::EhciController;
use xhci::XhciController;

const EP_USB: usize = 1;
const EP_UI: usize = 2;
const NTFN_RTC: usize = 3;
const IRQ_HANDLER_RTC: usize = 4;
const IOPORT_RTC: usize = 5;
const USB_HEAP_VADDR: usize = 0x4000_0000;
const USB_HEAP_BYTES: usize = 2 * 1024 * 1024;

const ALLOWLIST_TOML: &str = include_str!("../../../../../system/usb_allowlist.toml");

#[global_allocator]
static ALLOC: FreeListAllocator = FreeListAllocator::new();

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("usb-pd", info)
}

/// Standard USB Descriptor Types (USB 2.0/3.2 Specification)
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorType {
    Device = 0x01,
    Configuration = 0x02,
    String = 0x03,
    Interface = 0x04,
    Endpoint = 0x05,
    Hid = 0x21,
    Unknown = 0xFF,
}

impl DescriptorType {
    pub fn from_u8(val: u8) -> Self {
        match val {
            0x01 => Self::Device,
            0x02 => Self::Configuration,
            0x03 => Self::String,
            0x04 => Self::Interface,
            0x05 => Self::Endpoint,
            0x21 => Self::Hid,
            _ => Self::Unknown,
        }
    }
}

/// Parsed USB Device Summary
#[derive(Clone, Copy, Debug)]
pub struct UsbDeviceDescriptor {
    pub vid: u16,
    pub pid: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub num_configurations: u8,
}

/// Parsed USB Interface Summary
#[derive(Clone, Copy, Debug)]
pub struct UsbInterfaceDescriptor {
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

/// Hardened USB Descriptor Parser (fuzzable, bounds-checked)
pub struct HardenedDescriptorParser;

impl HardenedDescriptorParser {
    pub fn parse_device(data: &[u8]) -> Option<UsbDeviceDescriptor> {
        if data.len() < 18 || data[0] < 18 || data[1] != DescriptorType::Device as u8 {
            return None;
        }
        let vid = u16::from_le_bytes([data[8], data[9]]);
        let pid = u16::from_le_bytes([data[10], data[11]]);
        Some(UsbDeviceDescriptor {
            vid,
            pid,
            class: data[4],
            subclass: data[5],
            protocol: data[6],
            num_configurations: data[17],
        })
    }

    pub fn parse_interface(data: &[u8]) -> Option<UsbInterfaceDescriptor> {
        if data.len() < 9 || data[0] < 9 || data[1] != DescriptorType::Interface as u8 {
            return None;
        }
        Some(UsbInterfaceDescriptor {
            number: data[2],
            class: data[5],
            subclass: data[6],
            protocol: data[7],
        })
    }
}

/// Descriptor-derived HID pointer report layout (`R15-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportLayout {
    pub has_report_id: bool,
    pub report_id: u8,
    pub btn_off: u8,
    pub btn_bits: u8,
    pub x_off: u8,
    pub x_bits: u8,
    pub x_signed: bool,
    pub y_off: u8,
    pub y_bits: u8,
    pub y_signed: bool,
    pub wheel_off: u8,
    pub wheel_bits: u8,
    pub ac_pan_off: u8,
    pub abs: bool,
    pub logical_min: i32,
    pub logical_max: u32,
    pub is_multitouch: bool,
}

impl Default for ReportLayout {
    fn default() -> Self {
        Self {
            has_report_id: false,
            report_id: 0,
            btn_off: 0,
            btn_bits: 3,
            x_off: 1,
            x_bits: 16,
            x_signed: false,
            y_off: 3,
            y_bits: 16,
            y_signed: false,
            wheel_off: 0,
            wheel_bits: 0,
            ac_pan_off: 0,
            abs: false,
            logical_min: 0,
            logical_max: 32767,
            is_multitouch: false,
        }
    }
}

/// Parsed HID Device Kind
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidDeviceKind {
    Keyboard,
    RelativeMouse,
    AbsoluteTablet { max_x: u32, max_y: u32, x_off: u8, y_off: u8, wheel_off: u8 },
    MultiTouch { max_x: u32, max_y: u32 },
    Unknown,
}

fn parse_cfg_iface0(
    port: usize,
    cfg_bytes: &[u8],
    default_class: u8,
    default_proto: u8,
) -> (u8, u8, u8, u16) {
    let mut iface_class = default_class;
    let mut iface_proto = default_proto;
    let mut ep_in_addr: u8 = 0x81;
    let mut ep_max_pkt: u16 = 8;
    let mut seen_iface0 = false;
    let mut offset = 0usize;
    while offset + 2 <= cfg_bytes.len() {
        let len = cfg_bytes[offset] as usize;
        let desc_t = cfg_bytes[offset + 1];
        if len == 0 || offset + len > cfg_bytes.len() {
            break;
        }
        if desc_t == 4 && len >= 9 && !seen_iface0 {
            seen_iface0 = true;
            iface_class = cfg_bytes[offset + 5];
            iface_proto = cfg_bytes[offset + 7];
            println!(
                "[usb] port {} iface 0 class={:02x} subclass={:02x} proto={:02x}",
                port,
                cfg_bytes[offset + 5],
                cfg_bytes[offset + 6],
                cfg_bytes[offset + 7]
            );
        } else if desc_t == 5 && len >= 7 && seen_iface0 {
            let addr = cfg_bytes[offset + 2];
            let mps = u16::from_le_bytes([cfg_bytes[offset + 4], cfg_bytes[offset + 5]]) & 0x07FF;
            let intv = cfg_bytes[offset + 6];
            println!(
                "[usb] port {} ep addr=0x{:02x} max_pkt={} interval={}",
                port, addr, mps, intv
            );
            if (addr & 0x80) != 0 {
                ep_in_addr = addr;
                ep_max_pkt = mps.max(8);
                break;
            }
        }
        offset += len;
    }
    (iface_class, iface_proto, ep_in_addr, ep_max_pkt)
}

fn classify_usb_device(dev: &UsbDeviceDescriptor, iface_class: u8) -> UsbClass {
    if dev.class == 9 || iface_class == 9 {
        UsbClass::Hub
    } else if dev.class == 8 || iface_class == 8 || dev.vid == 0x46f4 || dev.vid == 0x0781 {
        UsbClass::MassStorage
    } else if dev.class == 3 || iface_class == 3 || dev.vid == 0x0627 || dev.vid == 0x056a || dev.vid == 0x80ee {
        UsbClass::Hid
    } else {
        UsbClass::Other
    }
}

/// Hardened HID Report Descriptor Parser
pub struct HidReportParser;

impl HidReportParser {
    pub fn parse(desc: &[u8]) -> HidDeviceKind {
        let mut usage_page = 0u16;
        let mut usage = 0u16;
        let mut is_keyboard = false;
        let mut is_mouse = false;
        let mut is_digitizer = false;
        let mut is_absolute = false;
        let mut logical_max = 0u32;
        let mut peak_logical_max = 0u32;
        let mut max_x = 32767u32;
        let mut max_y = 32767u32;
        let mut seen_x = false;

        let mut i = 0;
        while i < desc.len() {
            let b = desc[i];
            if b == 0xFE {
                if i + 2 >= desc.len() { break; }
                let data_len = desc[i + 1] as usize;
                i += 3 + data_len;
                continue;
            }
            let b_size = (b & 0x03) as usize;
            let size = if b_size == 3 { 4 } else { b_size };
            let b_type = (b >> 2) & 0x03;
            let b_tag = (b >> 4) & 0x0F;

            let val: u32 = if i + 1 + size <= desc.len() {
                let mut v = 0u32;
                for j in 0..size {
                    v |= (desc[i + 1 + j] as u32) << (j * 8);
                }
                v
            } else {
                0
            };

            match (b_type, b_tag) {
                (1, 0) => {
                    usage_page = val as u16;
                    if usage_page == 0x0D {
                        is_digitizer = true;
                    }
                }
                (1, 2) => {
                    logical_max = val;
                    if logical_max > peak_logical_max {
                        peak_logical_max = logical_max;
                    }
                    if logical_max > 255 {
                        if !seen_x { max_x = logical_max; seen_x = true; }
                        else { max_y = logical_max; }
                    }
                }
                (2, 0) => {
                    usage = val as u16;
                    if usage_page == 0x01 {
                        if usage == 0x06 { is_keyboard = true; }
                        if usage == 0x02 { is_mouse = true; }
                    }
                    if usage_page == 0x0D && (usage == 0x01 || usage == 0x02 || usage == 0x20) {
                        is_digitizer = true;
                    }
                }
                (0, 8) => {
                    if (val & 0x04) == 0 {
                        is_absolute = true;
                    }
                }
                _ => {}
            }
            i += 1 + size;
        }

        if is_keyboard {
            HidDeviceKind::Keyboard
        } else if is_digitizer {
            HidDeviceKind::MultiTouch { max_x: max_x.max(1), max_y: max_y.max(1) }
        } else if (is_mouse && is_absolute && peak_logical_max > 255) || peak_logical_max > 1024 {
            let lay = Self::parse_layout(desc);
            HidDeviceKind::AbsoluteTablet {
                max_x: max_x.max(1),
                max_y: max_y.max(1),
                x_off: lay.x_off,
                y_off: lay.y_off,
                wheel_off: lay.wheel_off,
            }
        } else if is_mouse {
            HidDeviceKind::RelativeMouse
        } else {
            HidDeviceKind::Unknown
        }
    }

    /// Parse a raw USB HID report descriptor into byte/bit offsets without panicking on malformed input.
    pub fn parse_layout(desc: &[u8]) -> ReportLayout {
        let mut lay = ReportLayout::default();
        let mut usage_page = 0u16;
        let mut usages = [0u16; 8];
        let mut u_count = 0usize;
        let mut report_size = 0u32;
        let mut report_count = 0u32;
        let mut bit_pos = 0u32;
        let mut logical_min = 0i32;
        let mut logical_max = 0u32;
        let mut i = 0usize;
        let mut steps = 0usize;
        while i < desc.len() && steps < 512 {
            steps += 1;
            let b = desc[i];
            if b == 0xFE {
                if i + 2 >= desc.len() { break; }
                let data_len = desc[i + 1] as usize;
                i = i.saturating_add(3 + data_len);
                continue;
            }
            let b_size = (b & 0x03) as usize;
            let size = if b_size == 3 { 4 } else { b_size };
            let b_type = (b >> 2) & 0x03;
            let b_tag = (b >> 4) & 0x0F;
            let val: u32 = if i + 1 + size <= desc.len() {
                let mut v = 0u32;
                for j in 0..size {
                    v |= (desc[i + 1 + j] as u32) << (j * 8);
                }
                v
            } else {
                0
            };
            match (b_type, b_tag) {
                (1, 0) => {
                    usage_page = val as u16;
                    if usage_page == 0x0D {
                        lay.is_multitouch = true;
                    }
                }
                (1, 1) => {
                    logical_min = match size {
                        1 => val as u8 as i8 as i32,
                        2 => val as u16 as i16 as i32,
                        _ => val as i32,
                    };
                }
                (1, 2) => { logical_max = val; }
                (1, 7) => { report_size = val.min(64); }
                (1, 8) => {
                    if !lay.has_report_id {
                        lay.has_report_id = true;
                        lay.report_id = val as u8;
                        bit_pos = bit_pos.saturating_add(8);
                    }
                }
                (1, 9) => { report_count = val.min(32); }
                (2, 0) => {
                    if u_count < usages.len() {
                        usages[u_count] = val as u16;
                        u_count += 1;
                    }
                }
                (0, 8) => {
                    let is_const = (val & 0x01) != 0;
                    let is_rel = (val & 0x04) != 0;
                    if !is_const && report_size > 0 && report_count > 0 {
                        if usage_page == 0x09 {
                            lay.btn_off = (bit_pos / 8) as u8;
                            lay.btn_bits = (report_size.saturating_mul(report_count)).min(16) as u8;
                        } else {
                            for idx in 0..(report_count as usize) {
                                let u = if idx < u_count { usages[idx] } else if u_count > 0 { usages[u_count - 1] } else { 0 };
                                let field_bit = bit_pos.saturating_add((idx as u32).saturating_mul(report_size));
                                let field_byte = (field_bit / 8) as u8;
                                if usage_page == 0x01 && u == 0x30 {
                                    lay.x_off = field_byte;
                                    lay.x_bits = report_size as u8;
                                    lay.x_signed = logical_min < 0;
                                    lay.abs = !is_rel;
                                    if logical_max > 0 { lay.logical_max = logical_max; }
                                    lay.logical_min = logical_min;
                                } else if usage_page == 0x01 && u == 0x31 {
                                    lay.y_off = field_byte;
                                    lay.y_bits = report_size as u8;
                                    lay.y_signed = logical_min < 0;
                                } else if usage_page == 0x01 && u == 0x38 {
                                    lay.wheel_off = field_byte;
                                    lay.wheel_bits = report_size as u8;
                                } else if usage_page == 0x0C && u == 0x0238 {
                                    lay.ac_pan_off = field_byte;
                                }
                            }
                        }
                    }
                    bit_pos = bit_pos.saturating_add(report_size.saturating_mul(report_count));
                    u_count = 0;
                }
                (0, 10) | (0, 12) => { u_count = 0; }
                _ => {}
            }
            i = i.saturating_add(1 + size);
        }
        lay
    }
}

/// Map USB HID usage code to set 1 PS/2 scancode
fn hid_to_ps2_scancode(hid: u8) -> u8 {
    match hid {
        0x04 => 0x1E, // 'a'
        0x05 => 0x30, // 'b'
        0x06 => 0x2E, // 'c'
        0x07 => 0x20, // 'd'
        0x08 => 0x12, // 'e'
        0x09 => 0x21, // 'f'
        0x0A => 0x22, // 'g'
        0x0B => 0x23, // 'h'
        0x0C => 0x17, // 'i'
        0x0D => 0x24, // 'j'
        0x0E => 0x25, // 'k'
        0x0F => 0x26, // 'l'
        0x10 => 0x32, // 'm'
        0x11 => 0x31, // 'n'
        0x12 => 0x18, // 'o'
        0x13 => 0x19, // 'p'
        0x14 => 0x10, // 'q'
        0x15 => 0x13, // 'r'
        0x16 => 0x1F, // 's'
        0x17 => 0x14, // 't'
        0x18 => 0x16, // 'u'
        0x19 => 0x2F, // 'v'
        0x1A => 0x11, // 'w'
        0x1B => 0x2D, // 'x'
        0x1C => 0x15, // 'y'
        0x1D => 0x2C, // 'z'
        0x1E => 0x02, // '1'
        0x1F => 0x03, // '2'
        0x20 => 0x04, // '3'
        0x21 => 0x05, // '4'
        0x22 => 0x06, // '5'
        0x23 => 0x07, // '6'
        0x24 => 0x08, // '7'
        0x25 => 0x09, // '8'
        0x26 => 0x0A, // '9'
        0x27 => 0x0B, // '0'
        0x28 => 0x1C, // Enter
        0x2A => 0x0E, // Backspace
        0x2C => 0x39, // Space
        0x37 => 0x34, // '.'
        0x38 => 0x35, // '/'
        0x39 => 0x3A, // Caps Lock
        0x53 => 0x45, // Num Lock
        0x54 => 0x35, // KP '/'
        0x55 => 0x37, // KP '*'
        0x56 => 0x4A, // KP '-'
        0x57 => 0x4E, // KP '+'
        0x58 => 0x1C, // KP Enter
        0x59 => 0x4F, // KP '1'
        0x5A => 0x50, // KP '2'
        0x5B => 0x51, // KP '3'
        0x5C => 0x4B, // KP '4'
        0x5D => 0x4C, // KP '5'
        0x5E => 0x4D, // KP '6'
        0x5F => 0x47, // KP '7'
        0x60 => 0x48, // KP '8'
        0x61 => 0x49, // KP '9'
        0x62 => 0x52, // KP '0'
        0x63 => 0x53, // KP '.'
        _ => 0,
    }
}

#[derive(Clone, Copy)]
struct ActiveHid {
    slot_id: u8,
    kind: HidDeviceKind,
    last_x: usize,
    last_y: usize,
    last_btn: usize,
    last_key: u8,
    last_mods: u8,
    fail_count: usize,
}

/// Allowed device rule
#[derive(Clone, Copy, Debug)]
pub struct UsbAllowRule {
    pub vid: u16,
    pub pid: u16,
    pub allowed_class: UsbClass,
    pub target_cell: u8,
    pub read_only: bool,
}

pub struct UsbAllowlist {
    rules: [Option<UsbAllowRule>; 16],
    rule_count: usize,
}

impl UsbAllowlist {
    pub const fn new() -> Self {
        Self {
            rules: [None; 16],
            rule_count: 0,
        }
    }

    pub fn add_rule(&mut self, rule: UsbAllowRule) -> bool {
        if self.rule_count < self.rules.len() {
            self.rules[self.rule_count] = Some(rule);
            self.rule_count += 1;
            true
        } else {
            false
        }
    }

    pub fn check(&self, vid: u16, pid: u16, class: UsbClass) -> Option<UsbAllowRule> {
        for i in 0..self.rule_count {
            if let Some(r) = self.rules[i] {
                if r.vid == vid && r.pid == pid && (r.allowed_class == class || r.allowed_class == UsbClass::Other) {
                    return Some(r);
                }
            }
        }
        None
    }

    /// Parse rules from allowlist config file string (system/usb_allowlist.toml)
    pub fn load_from_toml(&mut self, toml: &str) {
        let mut cur_vid: Option<u16> = None;
        let mut cur_pid: Option<u16> = None;
        let mut cur_class = UsbClass::Other;
        let mut cur_cell = 0u8;
        let mut cur_ro = false;

        for line in toml.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[rules]]" {
                if let (Some(v), Some(p)) = (cur_vid, cur_pid) {
                    self.add_rule(UsbAllowRule {
                        vid: v,
                        pid: p,
                        allowed_class: cur_class,
                        target_cell: cur_cell,
                        read_only: cur_ro,
                    });
                }
                cur_vid = None;
                cur_pid = None;
                cur_class = UsbClass::Other;
                cur_cell = 0;
                cur_ro = false;
                continue;
            }

            if let Some((k, v)) = line.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                if k == "vid" {
                    cur_vid = parse_hex_or_dec(v);
                } else if k == "pid" {
                    cur_pid = parse_hex_or_dec(v);
                } else if k == "class" {
                    let cv = v.trim_matches('"');
                    cur_class = match cv {
                        "HID" => UsbClass::Hid,
                        "MassStorage" => UsbClass::MassStorage,
                        "Hub" => UsbClass::Hub,
                        _ => UsbClass::Other,
                    };
                } else if k == "target_cell" {
                    cur_cell = v.parse::<u8>().unwrap_or(0);
                } else if k == "read_only" {
                    cur_ro = v.starts_with("true");
                }
            }
        }
        if let (Some(v), Some(p)) = (cur_vid, cur_pid) {
            self.add_rule(UsbAllowRule {
                vid: v,
                pid: p,
                allowed_class: cur_class,
                target_cell: cur_cell,
                read_only: cur_ro,
            });
        }
    }
}

fn parse_hex_or_dec(s: &str) -> Option<u16> {
    let s = s.trim();
    if s.starts_with("0x") || s.starts_with("0X") {
        let hex = &s[2..];
        let mut val = 0u16;
        for &b in hex.as_bytes() {
            val = val.checked_shl(4)?;
            val |= match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return None,
            };
        }
        Some(val)
    } else {
        let mut val = 0u16;
        for &b in s.as_bytes() {
            if b < b'0' || b > b'9' {
                return None;
            }
            val = val.checked_mul(10)?.checked_add((b - b'0') as u16)?;
        }
        Some(val)
    }
}

struct MscCandidate {
    active: bool,
    slot_id: u8,
    port: usize,
    speed: u32,
    vid: u16,
    pid: u16,
    in_ep: u8,
    in_mps: u16,
    out_ep: u8,
    out_mps: u16,
}

impl MscCandidate {
    const fn empty() -> Self {
        Self {
            active: false,
            slot_id: 0,
            port: 0,
            speed: 0,
            vid: 0,
            pid: 0,
            in_ep: 0,
            in_mps: 512,
            out_ep: 0,
            out_mps: 512,
        }
    }
}

/// Pending unapproved external hub discovered on EHCI/xHCI at boot.
#[derive(Clone, Copy)]
struct HubCandidate {
    active: bool,
    is_ehci: bool,
    port: usize,
    dev_addr: u8,
    speed: u32,
    vid: u16,
    pid: u16,
}

impl HubCandidate {
    const fn empty() -> Self {
        Self { active: false, is_ehci: false, port: 0, dev_addr: 0, speed: 0, vid: 0, pid: 0 }
    }
}

/// Shared HID Interrupt IN report emitter for both xHCI and EHCI/Hub endpoints.
fn emit_hid_report(
    hid: &mut ActiveHid,
    report: &[u8],
    ring: &SharedInputPage,
    usb_hid_proven: &mut bool,
    hid_log_count: &mut usize,
) {
    hid.fail_count = 0;
    if !*usb_hid_proven || *hid_log_count < 8 {
        *usb_hid_proven = true;
        *hid_log_count += 1;
        println!(
            "[usb] HID interrupt IN packet (slot={} len={} bytes={:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x})",
            hid.slot_id,
            report.len(),
            report.first().copied().unwrap_or(0),
            report.get(1).copied().unwrap_or(0),
            report.get(2).copied().unwrap_or(0),
            report.get(3).copied().unwrap_or(0),
            report.get(4).copied().unwrap_or(0),
            report.get(5).copied().unwrap_or(0),
            report.get(6).copied().unwrap_or(0),
            report.get(7).copied().unwrap_or(0),
        );
    }
    match hid.kind {
        HidDeviceKind::AbsoluteTablet { max_x, max_y, x_off, y_off, wheel_off } => {
            let xo = x_off as usize;
            let yo = y_off as usize;
            if report.len() >= xo + 2 && report.len() >= yo + 2 {
                let btn = (report[0] & 0x07) as usize;
                let raw_x = u16::from_le_bytes([report[xo], report[xo + 1]]) as u64;
                let raw_y = u16::from_le_bytes([report[yo], report[yo + 1]]) as u64;
                let rx = ((raw_x * 32767) / (max_x.max(1) as u64)).min(32767) as usize;
                let ry = ((raw_y * 32767) / (max_y.max(1) as u64)).min(32767) as usize;
                let wheel_i16: i16 = if wheel_off > 0 && report.len() > wheel_off as usize {
                    report[wheel_off as usize] as i8 as i16
                } else {
                    0
                };
                let wheel_u16 = wheel_i16 as u16;
                if (rx, ry) != (hid.last_x, hid.last_y) || btn != hid.last_btn || wheel_i16 != 0 {
                    hid.last_x = rx;
                    hid.last_y = ry;
                    hid.last_btn = btn;
                    let w0 = (INPUT_LBL_USB_ABS as u64)
                        | ((rx as u64 & 0xFFFF) << 16)
                        | ((ry as u64 & 0xFFFF) << 32)
                        | ((btn as u64 & 0xFF) << 48);
                    if ring.push_usb(w0, wheel_u16 as u64) {
                        // SAFETY: `EP_UI` send wakes `ui-pd` for ring drain.
                        unsafe {
                            let _ = sel4_nbsend(EP_UI, message_info_new(INPUT_LBL_RING_WAKE, 0, 0, 0), 0, 0, 0, 0);
                        }
                    } else {
                        // SAFETY: Direct IPC fallback if shared ring is momentarily full.
                        unsafe {
                            let _ = sel4_nbsend(EP_UI, message_info_new(INPUT_LBL_USB_ABS, 0, 0, 4), rx, ry, btn, wheel_u16 as usize);
                        }
                    }
                }
            }
        }
        HidDeviceKind::RelativeMouse => {
            if report.len() >= 3 {
                let btn = (report[0] & 0x07) as usize;
                let dx = report[1] as i8 as usize;
                let dy = report[2] as i8 as usize;
                let wheel_i16: i16 = if report.len() >= 4 { report[3] as i8 as i16 } else { 0 };
                let wheel_u16 = wheel_i16 as u16;
                if dx != 0 || dy != 0 || btn != hid.last_btn || wheel_i16 != 0 {
                    hid.last_btn = btn;
                    let w0 = (INPUT_LBL_USB_REL as u64)
                        | ((dx as u16 as u64) << 16)
                        | ((dy as u16 as u64) << 32)
                        | ((btn as u64 & 0xFF) << 48);
                    if ring.push_usb(w0, wheel_u16 as u64) {
                        // SAFETY: `EP_UI` send wakes `ui-pd` for ring drain.
                        unsafe {
                            let _ = sel4_nbsend(EP_UI, message_info_new(INPUT_LBL_RING_WAKE, 0, 0, 0), 0, 0, 0, 0);
                        }
                    } else {
                        // SAFETY: Direct IPC fallback if shared ring is momentarily full.
                        unsafe {
                            let _ = sel4_nbsend(EP_UI, message_info_new(INPUT_LBL_USB_REL, 0, 0, 4), dx, dy, btn, wheel_u16 as usize);
                        }
                    }
                }
            }
        }
        HidDeviceKind::MultiTouch { max_x, max_y } => {
            // VirtualBox / HID multitouch contact report (typical layout):
            // [report_id?, tip_flags, contact_id, x_lo, x_hi, y_lo, y_hi, ..., contact_count]
            // Two-finger vertical drag emits wheel events; single-finger emits pointer move + click.
            if report.len() >= 6 {
                let off = if report[0] > 0 && report[0] <= 8 && report.len() >= 7 { 1usize } else { 0usize };
                let tip = (report[off] & 0x01) != 0;
                let count = report.last().copied().unwrap_or(if tip { 1 } else { 0 });
                let raw_x = u16::from_le_bytes([report[off + 2], report[off + 3]]) as u64;
                let raw_y = u16::from_le_bytes([report[off + 4], report[off + 5]]) as u64;
                let rx = ((raw_x * 32767) / (max_x.max(1) as u64)).min(32767) as usize;
                let ry = ((raw_y * 32767) / (max_y.max(1) as u64)).min(32767) as usize;
                let wheel_i16: i16 = if count >= 2 && tip && hid.last_y != 0 {
                    let dy = (ry as i32) - (hid.last_y as i32);
                    (dy / 256).clamp(-12, 12) as i16
                } else {
                    0
                };
                let btn = if count == 1 && tip { 1usize } else { 0usize };
                if (rx, ry) != (hid.last_x, hid.last_y) || btn != hid.last_btn || wheel_i16 != 0 {
                    hid.last_x = rx;
                    hid.last_y = ry;
                    hid.last_btn = btn;
                    let wheel_u16 = wheel_i16 as u16;
                    let w0 = (INPUT_LBL_USB_ABS as u64)
                        | ((rx as u64 & 0xFFFF) << 16)
                        | ((ry as u64 & 0xFFFF) << 32)
                        | ((btn as u64 & 0xFF) << 48);
                    if ring.push_usb(w0, wheel_u16 as u64) {
                        // SAFETY: `EP_UI` send wakes `ui-pd` for ring drain.
                        unsafe {
                            let _ = sel4_nbsend(EP_UI, message_info_new(INPUT_LBL_RING_WAKE, 0, 0, 0), 0, 0, 0, 0);
                        }
                    } else {
                        // SAFETY: Direct IPC fallback if shared ring is momentarily full.
                        unsafe {
                            let _ = sel4_nbsend(EP_UI, message_info_new(INPUT_LBL_USB_ABS, 0, 0, 4), rx, ry, btn, wheel_u16 as usize);
                        }
                    }
                }
            }
        }
        HidDeviceKind::Keyboard => {
            if report.len() >= 3 {
                let mods = report[0];
                let key = report[2];
                if key != hid.last_key || mods != hid.last_mods {
                    hid.last_key = key;
                    hid.last_mods = mods;
                    if key != 0 {
                        let shift = (mods & 0x22) != 0;
                        let sc = hid_to_ps2_scancode(key);
                        if sc != 0 {
                            let w0 = (INPUT_LBL_USB_KEY as u64)
                                | ((sc as u64) << 16)
                                | ((shift as u64) << 24);
                            if ring.push_usb(w0, 0) {
                                // SAFETY: `EP_UI` send wakes `ui-pd` for ring drain.
                                unsafe {
                                    let _ = sel4_nbsend(EP_UI, message_info_new(INPUT_LBL_RING_WAKE, 0, 0, 0), 0, 0, 0, 0);
                                }
                            } else {
                                // SAFETY: Direct IPC fallback if shared ring is momentarily full.
                                unsafe {
                                    let _ = sel4_nbsend(EP_UI, message_info_new(INPUT_LBL_USB_KEY, 0, 0, 2), sc as usize, shift as usize, 0, 0);
                                }
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

/// Enumerate downstream ports on an allowlisted xHCI USB Hub and attach single-interface HID children.
// SAFETY: Caller must uphold exclusive xHCI MMIO/DMA ownership inside `usb-pd`.
unsafe fn enumerate_xhci_hub(
    xhci: &mut XhciController,
    hub_slot: u8,
    root_port: usize,
    hub_speed: u32,
    allowlist: &UsbAllowlist,
    active_hids: &mut [ActiveHid; 4],
    active_hid_count: &mut usize,
) -> usize {
    let _ = xhci.control_out(hub_slot, 0x00, 0x09, 1, 0);
    let Some(hdesc) = xhci.control_in(hub_slot, 0xA0, 0x06, 0x2900, 0, 8) else {
        println!("[usb-hub] xhci hub slot={} GET_DESCRIPTOR(Hub) failed", hub_slot);
        return 0;
    };
    let n_ports = (hdesc.get(2).copied().unwrap_or(4)).clamp(1, 8);
    let cfg_hub = xhci.configure_hub_slot(hub_slot, root_port, hub_speed, n_ports);
    println!("[usb-hub] xhci hub slot={} bNbrPorts={} eval_ctx={}", hub_slot, n_ports, cfg_hub);

    let mut attached = 0usize;
    for hp in 1..=(n_ports as u16) {
        let _ = xhci.control_out(hub_slot, 0x23, 0x03, 8, hp);
        for _ in 0..40_000 { core::hint::spin_loop(); }
        let Some(pst) = xhci.control_in(hub_slot, 0xA3, 0x00, 0, hp, 4) else { continue; };
        let st = u16::from_le_bytes([pst[0], pst[1]]);
        if (st & 0x0001) == 0 {
            continue;
        }
        let _ = xhci.control_out(hub_slot, 0x23, 0x03, 4, hp);
        for _ in 0..160_000 { core::hint::spin_loop(); }
        let _ = xhci.control_out(hub_slot, 0x23, 0x01, 20, hp);
        let st_after = xhci.control_in(hub_slot, 0xA3, 0x00, 0, hp, 4)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .unwrap_or(st);
        let cspeed: u32 = if (st_after & 0x0200) != 0 { 2 } else if (st_after & 0x0400) != 0 { 3 } else { 1 };
        let Some(cslot) = xhci.enable_slot() else { continue; };
        if !xhci.address_device_routed(cslot, root_port, hp as u32 & 0xF, cspeed, hub_slot, hp as u8) {
            continue;
        }
        let Some(desc_bytes) = xhci.get_descriptor(cslot, 1, 0, 18) else { continue; };
        let Some(dev) = HardenedDescriptorParser::parse_device(desc_bytes) else { continue; };
        let mut iface_class = dev.class;
        let mut iface_proto = dev.protocol;
        let mut ep_mps = 8u16;
        let mut is_comp = false;
        if let Some(cfg_bytes) = xhci.get_descriptor(cslot, 2, 0, 128) {
            let (ic, ip, _ie, im) = parse_cfg_iface0(hp as usize, cfg_bytes, dev.class, dev.protocol);
            iface_class = ic;
            iface_proto = ip;
            ep_mps = im;
            is_comp = parse_config_summary(cfg_bytes, dev.class).is_composite;
        }
        let dev_class = classify_usb_device(&dev, iface_class);
        if dev_class == UsbClass::MassStorage {
            println!("[usb-policy] xhci hub child port={} VID:PID={:04x}:{:04x} class=MassStorage: DENIED", hp, dev.vid, dev.pid);
        } else if dev_class == UsbClass::Hub {
            println!("[usb-policy] xhci hub child port={} VID:PID={:04x}:{:04x} class=Hub: DENIED (nested hub refused)", hp, dev.vid, dev.pid);
        } else if dev_class == UsbClass::Hid {
            if is_comp && allowlist.check(dev.vid, dev.pid, UsbClass::Other).is_none() {
                println!("[usb-policy] xhci hub child port={} VID:PID={:04x}:{:04x} CompositeHID: DENIED", hp, dev.vid, dev.pid);
            } else if allowlist.check(dev.vid, dev.pid, UsbClass::Hid).is_some() {
                let _ = xhci.control_out(cslot, 0x00, 0x09, 1, 0);
                let _ = xhci.control_out(cslot, 0x21, 0x0A, 0, 0);
                let kind = if dev.vid == 0x80ee && dev.pid == 0x0021 {
                    HidDeviceKind::AbsoluteTablet { max_x: 32767, max_y: 32767, x_off: 4, y_off: 6, wheel_off: 1 }
                } else if iface_proto == 1 {
                    HidDeviceKind::Keyboard
                } else if iface_proto == 2 {
                    HidDeviceKind::RelativeMouse
                } else if dev.vid == 0x0627 && dev.pid == 0x0001 {
                    HidDeviceKind::AbsoluteTablet { max_x: 32767, max_y: 32767, x_off: 1, y_off: 3, wheel_off: 5 }
                } else {
                    HidDeviceKind::RelativeMouse
                };
                if kind == HidDeviceKind::Keyboard {
                    let _ = xhci.control_out(cslot, 0x21, 0x0B, 0, 0);
                }
                let ep_ok = xhci.configure_ep1_in_routed(cslot, root_port, hp as u32 & 0xF, cspeed, hub_slot, hp as u8, ep_mps);
                if ep_ok && *active_hid_count < active_hids.len() {
                    active_hids[*active_hid_count] = ActiveHid {
                        slot_id: cslot, kind,
                        last_x: 0, last_y: 0, last_btn: 0, last_key: 0, last_mods: 0, fail_count: 0,
                    };
                    *active_hid_count += 1;
                }
                attached += 1;
                println!(
                    "[usb-hub] xhci hub child port={} slot={} vid:pid={:04x}:{:04x} class=HID: ALLOWED -> attached behind hub",
                    hp, cslot, dev.vid, dev.pid
                );
            } else {
                println!("[usb-policy] xhci hub child port={} VID:PID={:04x}:{:04x} class=HID: DENIED", hp, dev.vid, dev.pid);
            }
        }
    }
    attached
}

/// Enumerate downstream ports on an allowlisted EHCI USB 2.0 Hub, attaching single-interface HIDs and denying storage/nested hubs.
// SAFETY: Caller must uphold exclusive EHCI MMIO/DMA ownership inside `usb-pd`.
unsafe fn enumerate_ehci_hub(
    ehci: &mut EhciController,
    hub_addr: u8,
    allowlist: &UsbAllowlist,
    next_child_addr: &mut u8,
    ehci_hid: &mut Option<ActiveHid>,
    active_hid_count: &mut usize,
) -> usize {
    let _ = ehci.control_out(hub_addr, 0x00, 0x09, 1, 0); // SET_CONFIGURATION(1)
    let Some(hdesc) = ehci.control_in(hub_addr, 0xA0, 0x06, 0x2900, 0, 8) else {
        println!("[usb-hub] ehci hub addr={} GET_DESCRIPTOR(Hub) failed", hub_addr);
        return 0;
    };
    let n_ports = (hdesc.get(2).copied().unwrap_or(4)).clamp(1, 8) as u16;
    println!("[usb-hub] ehci hub addr={} bNbrPorts={}", hub_addr, n_ports);

    let mut attached_hid = 0usize;
    for hp in 1..=n_ports {
        let _ = ehci.control_out(hub_addr, 0x23, 0x03, 8, hp); // SET_FEATURE(PORT_POWER)
        for _ in 0..50_000 { core::hint::spin_loop(); }
        let Some(pst) = ehci.control_in(hub_addr, 0xA3, 0x00, 0, hp, 4) else { continue; };
        let st = u16::from_le_bytes([pst[0], pst[1]]);
        if (st & 0x0001) == 0 {
            continue;
        }
        let _ = ehci.control_out(hub_addr, 0x23, 0x03, 4, hp); // SET_FEATURE(PORT_RESET)
        for _ in 0..200_000 { core::hint::spin_loop(); }
        let _ = ehci.control_out(hub_addr, 0x23, 0x01, 20, hp); // CLEAR_FEATURE(C_PORT_RESET)
        let st_after = ehci.control_in(hub_addr, 0xA3, 0x00, 0, hp, 4)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .unwrap_or(st);
        let eps: u32 = if (st_after & 0x0200) != 0 { 0 } else if (st_after & 0x0400) != 0 { 2 } else { 1 };
        let caddr = *next_child_addr;
        *next_child_addr = (*next_child_addr).saturating_add(1).max(10);
        if !ehci.control_out_dev(0, 8, eps, hub_addr, hp as u8, 0x00, 0x05, caddr as u16, 0) {
            continue;
        }
        for _ in 0..40_000 { core::hint::spin_loop(); }
        let Some(desc_bytes) = ehci.control_in_dev(caddr, 64, eps, hub_addr, hp as u8, 0x80, 0x06, 0x0100, 0, 18) else {
            continue;
        };
        let Some(dev) = HardenedDescriptorParser::parse_device(desc_bytes) else { continue; };
        let mut iface_class = dev.class;
        let mut iface_proto = dev.protocol;
        let mut ep_in = 0x81u8;
        let mut ep_mps = 8u16;
        let mut is_comp = false;
        if let Some(cfg_bytes) = ehci.control_in_dev(caddr, 64, eps, hub_addr, hp as u8, 0x80, 0x06, 0x0200, 0, 64) {
            let (ic, ip, ie, im) = parse_cfg_iface0(hp as usize, cfg_bytes, dev.class, dev.protocol);
            iface_class = ic;
            iface_proto = ip;
            ep_in = ie;
            ep_mps = im;
            is_comp = parse_config_summary(cfg_bytes, dev.class).is_composite;
        }
        let dev_class = classify_usb_device(&dev, iface_class);
        if dev_class == UsbClass::MassStorage {
            println!("[usb-policy] ehci hub child port={} VID:PID={:04x}:{:04x} class=MassStorage: DENIED", hp, dev.vid, dev.pid);
        } else if dev_class == UsbClass::Hub {
            println!("[usb-policy] ehci hub child port={} VID:PID={:04x}:{:04x} class=Hub: DENIED (nested hub refused)", hp, dev.vid, dev.pid);
        } else if dev_class == UsbClass::Hid {
            if is_comp && allowlist.check(dev.vid, dev.pid, UsbClass::Other).is_none() {
                println!("[usb-policy] ehci hub child port={} VID:PID={:04x}:{:04x} CompositeHID: DENIED", hp, dev.vid, dev.pid);
            } else if allowlist.check(dev.vid, dev.pid, UsbClass::Hid).is_some() {
                let _ = ehci.control_out_dev(caddr, 64, eps, hub_addr, hp as u8, 0x00, 0x09, 1, 0);
                let _ = ehci.control_out_dev(caddr, 64, eps, hub_addr, hp as u8, 0x21, 0x0A, 0, 0);
                let kind = if dev.vid == 0x80ee && dev.pid == 0x0021 {
                    HidDeviceKind::AbsoluteTablet { max_x: 32767, max_y: 32767, x_off: 4, y_off: 6, wheel_off: 1 }
                } else if iface_proto == 1 {
                    HidDeviceKind::Keyboard
                } else if iface_proto == 2 {
                    HidDeviceKind::RelativeMouse
                } else if dev.vid == 0x0627 && dev.pid == 0x0001 {
                    HidDeviceKind::AbsoluteTablet { max_x: 32767, max_y: 32767, x_off: 1, y_off: 3, wheel_off: 5 }
                } else {
                    HidDeviceKind::RelativeMouse
                };
                if ehci_hid.is_none() {
                    ehci.configure_interrupt_in(caddr, ep_in & 0x0F, ep_mps, eps, hub_addr, hp as u8);
                    *ehci_hid = Some(ActiveHid {
                        slot_id: caddr,
                        kind,
                        last_x: 0, last_y: 0, last_btn: 0, last_key: 0, last_mods: 0, fail_count: 0,
                    });
                    *active_hid_count += 1;
                }
                attached_hid += 1;
                println!(
                    "[usb-hub] ehci hub child port={} addr={} vid:pid={:04x}:{:04x} class=HID: ALLOWED -> attached behind hub",
                    hp, caddr, dev.vid, dev.pid
                );
            } else {
                println!("[usb-policy] ehci hub child port={} VID:PID={:04x}:{:04x} class=HID: DENIED", hp, dev.vid, dev.pid);
            }
        }
    }
    attached_hid
}

/// RAM-only USB Scratch zone (never touches KashFS or persistent disk).
static mut USB_SCRATCH_BUF: [u8; 8192] = [0u8; 8192];

fn zeroize_usb_scratch() -> usize {
    // SAFETY: Single-threaded `usb-pd` event loop volatile-scrubs dedicated RAM scratch buffer.
    unsafe {
        let ptr = core::ptr::addr_of_mut!(USB_SCRATCH_BUF) as *mut u8;
        for i in 0..8192 {
            core::ptr::write_volatile(ptr.add(i), 0);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let mut nz = 0usize;
        for i in 0..8192 {
            if core::ptr::read_volatile(ptr.add(i)) != 0 {
                nz += 1;
            }
        }
        nz
    }
}

/// Scan RAM USB scratch sectors (`KASHSC01` manifest or raw LBA header) using `sanitize_scratch_object`.
fn scan_usb_scratch_objects(buf: &[u8]) -> (usize, usize) {
    let mut clean = 0usize;
    let mut blocked = 0usize;
    if buf.len() >= 12 && &buf[0..8] == b"KASHSC01" {
        let count = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        let mut off = 12usize;
        for _ in 0..count.min(32) {
            if off + 4 > buf.len() {
                break;
            }
            let olen = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            off += 4;
            if olen == 0 || off + olen > buf.len() {
                break;
            }
            match sanitize_scratch_object(&buf[off..off + olen]) {
                Ok(mime) => {
                    clean += 1;
                    println!("[usb-airlock] sanitized clean object ({} B, type={}) -> RAM scratch ready", olen, mime);
                }
                Err(reason) => {
                    blocked += 1;
                    println!("[usb-airlock] BLOCKED non-conforming object ({} B, reason={})", olen, reason);
                }
            }
            off += olen;
        }
    } else if !buf.is_empty() {
        let trimmed = buf.iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(0);
        if trimmed > 0 {
            match sanitize_scratch_object(&buf[..trimmed]) {
                Ok(mime) => {
                    clean += 1;
                    println!("[usb-airlock] sanitized raw object ({} B, type={})", trimmed, mime);
                }
                Err(reason) => {
                    blocked += 1;
                    println!("[usb-airlock] BLOCKED non-conforming raw payload ({} B, reason={})", trimmed, reason);
                }
            }
        }
    }
    (clean, blocked)
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(has_controller: usize, has_rtc_irq: usize) -> ! {
    // SAFETY: Rootserver mapped exclusive 2 MiB heap at USB_HEAP_VADDR.
    unsafe {
        ALLOC.init(USB_HEAP_VADDR, USB_HEAP_BYTES);
    }

    // 1. Initialize real USB host controller via MMIO (1=xHCI, 2=EHCI)
    let mut xhci_driver = if has_controller == 1 {
        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
        unsafe { XhciController::new() }
    } else {
        None
    };
    let mut ehci_driver = if has_controller == 2 {
        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA capabilities for EHCI.
        unsafe { EhciController::new() }
    } else {
        None
    };

    let is_running = if let Some(ref xhci) = xhci_driver {
        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
        let usbsts = unsafe { xhci::mmio_read32(xhci.op_base + xhci::OP_USBSTS) };
        (usbsts & xhci::STS_HCH) == 0
    } else if ehci_driver.is_some() {
        true
    } else {
        false
    };

    if xhci_driver.is_some() && is_running {
        println!("[usb-pd] online (xHCI host driver active, cap-confined)");
    } else if ehci_driver.is_some() {
        println!("[usb-pd] online (EHCI host driver active, cap-confined)");
    } else {
        println!("[usb-pd] controller halted or not detected, fallback polling active");
    }

    println!("[usb-pd] default policy: DENY ALL active");

    // Initialize USB Policy Engine (kash-driver::usb)
    let mut policy = UsbPolicy::new(UsbMode::WhenUnlocked);
    let mut allowlist = UsbAllowlist::new();
    allowlist.load_from_toml(ALLOWLIST_TOML);
    let mut usb_session = UsbSession::BeforeFirstUnlock;
    let mut locked_down = false;
    let mut msc_cands = [
        MscCandidate::empty(),
        MscCandidate::empty(),
        MscCandidate::empty(),
        MscCandidate::empty(),
    ];
    let mut msc_cand_count = 0usize;
    let mut hub_cands = [HubCandidate::empty(); 4];
    let mut hub_cand_count = 0usize;
    let mut next_ehci_child_addr = 16u8;
    let mut ehci_hid: Option<ActiveHid> = None;
    let mut airlock_clean_objs = 0usize;
    let mut airlock_blocked_execs = 0usize;
    let mut airlock_bytes_read = 0usize;

    println!(
        "[usb-policy] allowlist loaded: {} explicit rules, default-deny enforced",
        allowlist.rule_count
    );

    let mut active_hids: [ActiveHid; 4] = [ActiveHid {
        slot_id: 0,
        kind: HidDeviceKind::Unknown,
        last_x: 0,
        last_y: 0,
        last_btn: 0,
        last_key: 0,
        last_mods: 0,
        fail_count: 0,
    }; 4];
    let mut active_hid_count = 0usize;

    // 2. Real Hardware Port Enumeration via xHCI
    if let Some(ref mut xhci) = xhci_driver {
        let max_ports = xhci.max_ports;
        for port in 1..=max_ports {
            // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
            let portsc = unsafe { xhci.read_portsc(port) };
            let ccs = (portsc & xhci::PORT_CCS) != 0;
            println!(
                "[xhci] port {} PORTSC=0x{:08x} CCS={}",
                port, portsc, if ccs { 1 } else { 0 }
            );

            if ccs {
                // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                let reset_ok = unsafe { xhci.reset_port(port) };
                if reset_ok {
                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                    let portsc_after = unsafe { xhci.read_portsc(port) };
                    let speed = (portsc_after >> 10) & 0xF;

                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                    if let Some(slot_id) = unsafe { xhci.enable_slot() } {
                        println!("[xhci] port {} slot allocated slot_id={}", port, slot_id);

                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        if unsafe { xhci.address_device(slot_id, port, speed) } {
                            println!("[xhci] slot {} addressed successfully", slot_id);

                            // Read device descriptor (18 bytes) over USB control transfer
                            // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                            if let Some(desc_bytes) = unsafe { xhci.get_descriptor(slot_id, 1, 0, 18) } {
                                if let Some(dev) = HardenedDescriptorParser::parse_device(desc_bytes) {
                                    println!(
                                        "[usb] port {} dev addr={} vid:pid={:04x}:{:04x} class={:02x} (read from device descriptor)",
                                        port, slot_id, dev.vid, dev.pid, dev.class
                                    );

                                    // Check for USB Hub (Class 9) — strictly default-deny unless explicitly allowlisted
                                    if dev.class == 9 {
                                        if allowlist.check(dev.vid, dev.pid, UsbClass::Hub).is_some() {
                                            println!("[usb-hub] hub detected port={} slot_id={}: allowlisted -> reading hub descriptor", port, slot_id);
                                            // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                                            unsafe {
                                                let _ = enumerate_xhci_hub(
                                                    xhci, slot_id, port, speed, &allowlist,
                                                    &mut active_hids, &mut active_hid_count,
                                                );
                                            }
                                        } else {
                                            println!("[usb-hub] hub detected port={} slot_id={}: DENIED (hub default-deny policy)", port, slot_id);
                                            if hub_cand_count < hub_cands.len() {
                                                hub_cands[hub_cand_count] = HubCandidate {
                                                    active: true, is_ehci: false, port, dev_addr: slot_id, speed, vid: dev.vid, pid: dev.pid,
                                                };
                                                hub_cand_count += 1;
                                            }
                                        }
                                    }

                                    // Read full configuration descriptor and inspect ALL interfaces for BadUSB/composite devices
                                    let (mut iface_class, mut iface_proto, mut ep_in_addr, mut ep_max_pkt) =
                                        (dev.class, dev.protocol, 0x81u8, 8u16);
                                    let mut cfg_sum_opt = None;
                                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                                    if let Some(cfg_bytes) = unsafe { xhci.get_descriptor(slot_id, 2, 0, 128) } {
                                        (iface_class, iface_proto, ep_in_addr, ep_max_pkt) =
                                            parse_cfg_iface0(port, cfg_bytes, dev.class, dev.protocol);
                                        cfg_sum_opt = Some(parse_config_summary(cfg_bytes, dev.class));
                                    }

                                    let dev_class = classify_usb_device(&dev, iface_class);
                                    if let Some(ref csum) = cfg_sum_opt {
                                        let key = DeviceKey((dev.vid as u64) << 16 | (dev.pid as u64));
                                        if csum.is_composite && allowlist.check(dev.vid, dev.pid, UsbClass::Other).is_none() {
                                            println!(
                                                "[anti-badusb] composite device VID:PID={:04x}:{:04x} port={} ifaces={} (hid={} msc={}): DENIED unless approved",
                                                dev.vid, dev.pid, port, csum.iface_count, csum.has_hid, csum.has_msc
                                            );
                                        }
                                        let _ = decide_device_airlock(&policy, usb_session, csum, key, false);
                                    }

                                    match dev_class {
                                        UsbClass::Hid => {
                                            let is_unapproved_composite = cfg_sum_opt
                                                .map(|s| s.is_composite && allowlist.check(dev.vid, dev.pid, UsbClass::Other).is_none())
                                                .unwrap_or(false);
                                            if is_unapproved_composite {
                                                println!(
                                                    "[usb-policy] device VID:PID={:04x}:{:04x} port={} class=CompositeHID: DENIED (BadUSB policy)",
                                                    dev.vid, dev.pid, port
                                                );
                                            } else if let Some(_rule) = allowlist.check(dev.vid, dev.pid, UsbClass::Hid) {
                                                // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                                                let (set_cfg_ok, set_idle_ok) = unsafe {
                                                    let c1 = xhci.control_out(slot_id, 0x00, 0x09, 1, 0); // SET_CONFIGURATION(1)
                                                    let c2 = xhci.control_out(slot_id, 0x21, 0x0A, 0, 0); // SET_IDLE(0)
                                                    (c1, c2)
                                                };
                                                println!("[usb] slot={} SET_CONFIG(1)={} SET_IDLE(0)={}", slot_id, set_cfg_ok, set_idle_ok);
                                                let mut hid_kind = HidDeviceKind::Unknown;
                                                if dev.vid == 0x80ee && dev.pid == 0x0021 {
                                                    // VirtualBox USB Tablet: [btn, pad, pad, pad, x_lo, x_hi, y_lo, y_hi]
                                                    hid_kind = HidDeviceKind::AbsoluteTablet { max_x: 32767, max_y: 32767, x_off: 4, y_off: 6, wheel_off: 1 };
                                                } else if dev.vid == 0x80ee && (dev.pid == 0x0022 || dev.pid == 0x0023) {
                                                    // VirtualBox MultiTouch screen (0022) / touchpad (0023): fetch descriptor for evidence & parse.
                                                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA capabilities.
                                                    if let Some(rep_desc) = unsafe { xhci.control_in(slot_id, 0x81, 0x06, 0x2200, 0, 256) } {
                                                        println!("[usb-hid-desc] {:04x}:{:04x} len={} first16={:02x?}", dev.vid, dev.pid, rep_desc.len(), &rep_desc[..rep_desc.len().min(16)]);
                                                        hid_kind = HidReportParser::parse(rep_desc);
                                                    }
                                                    if matches!(hid_kind, HidDeviceKind::Unknown | HidDeviceKind::RelativeMouse) {
                                                        hid_kind = HidDeviceKind::MultiTouch { max_x: 32767, max_y: 32767 };
                                                    }
                                                } else if iface_proto == 1 {
                                                    // Boot-protocol HID Keyboard (including QEMU usb-kbd 0627:0001)
                                                    hid_kind = HidDeviceKind::Keyboard;
                                                } else if iface_proto == 2 {
                                                    // Boot-protocol HID Mouse (including QEMU usb-mouse 0627:0001)
                                                    hid_kind = HidDeviceKind::RelativeMouse;
                                                } else if dev.vid == 0x0627 && dev.pid == 0x0001 {
                                                    // QEMU USB Tablet (iface_proto == 0): [btn, x_lo, x_hi, y_lo, y_hi, wheel]
                                                    hid_kind = HidDeviceKind::AbsoluteTablet { max_x: 32767, max_y: 32767, x_off: 1, y_off: 3, wheel_off: 5 };
                                                } else {
                                                    // Try reading HID report descriptor for arbitrary USB HID devices
                                                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                                                    if let Some(rep_desc) = unsafe { xhci.control_in(slot_id, 0x81, 0x06, 0x2200, 0, 256) } {
                                                        hid_kind = HidReportParser::parse(rep_desc);
                                                    }
                                                }
                                                if hid_kind == HidDeviceKind::Unknown {
                                                    if iface_proto == 2 || dev.pid == 0x0002 {
                                                        hid_kind = HidDeviceKind::RelativeMouse;
                                                    } else if iface_proto == 1 || dev.pid == 0x0003 {
                                                        hid_kind = HidDeviceKind::Keyboard;
                                                    } else {
                                                        hid_kind = HidDeviceKind::AbsoluteTablet { max_x: 32767, max_y: 32767, x_off: 1, y_off: 3, wheel_off: 5 };
                                                    }
                                                }
                                                if hid_kind == HidDeviceKind::Keyboard {
                                                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                                                    unsafe { let _ = xhci.control_out(slot_id, 0x21, 0x0B, 0, 0); } // SET_PROTOCOL(boot)
                                                }
                                                // Configure EP1 IN (Interrupt IN) for real-time tablet / mouse streaming
                                                let _ = ep_in_addr;
                                                // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                                                let ep_ok = unsafe {
                                                    xhci.configure_ep1_in(slot_id, port, speed, ep_max_pkt)
                                                };
                                                let _ = ep_ok;
                                                let kind_str = match hid_kind {
                                                    HidDeviceKind::AbsoluteTablet { .. } => "Absolute Tablet",
                                                    HidDeviceKind::MultiTouch { .. } => "MultiTouch",
                                                    HidDeviceKind::RelativeMouse => "Relative Mouse",
                                                    HidDeviceKind::Keyboard => "Keyboard",
                                                    HidDeviceKind::Unknown => "Generic HID",
                                                };
                                                println!(
                                                    "[usb-policy] device VID:PID={:04x}:{:04x} port={} class=HID ({}): ALLOWED -> attached to input-pd",
                                                    dev.vid, dev.pid, port, kind_str
                                                );
                                                println!(
                                                    "[anti-badusb] new HID device VID:PID={:04x}:{:04x}: authorized by trusted UI allowlist",
                                                    dev.vid, dev.pid
                                                );

                                                let kind_tag = match hid_kind {
                                                    HidDeviceKind::AbsoluteTablet { .. } => 1usize,
                                                    HidDeviceKind::MultiTouch { .. } => 1usize,
                                                    HidDeviceKind::RelativeMouse => 2usize,
                                                    HidDeviceKind::Keyboard => 3usize,
                                                    HidDeviceKind::Unknown => 0usize,
                                                };
                                                // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                                                unsafe {
                                                    let _ = sel4_nbsend(
                                                        EP_UI,
                                                        message_info_new(UI_CMD_USB_HID_INFO, 0, 0, 2),
                                                        ((dev.vid as usize) << 16) | (dev.pid as usize),
                                                        kind_tag,
                                                        0,
                                                        0,
                                                    );
                                                }
                                                if active_hid_count < active_hids.len() {
                                                    active_hids[active_hid_count] = ActiveHid {
                                                        slot_id,
                                                        kind: hid_kind,
                                                        last_x: 0,
                                                        last_y: 0,
                                                        last_btn: 0,
                                                        last_key: 0,
                                                        last_mods: 0,
                                                        fail_count: 0,
                                                    };
                                                    active_hid_count += 1;
                                                }
                                            } else {
                                                println!(
                                                    "[usb-policy] device VID:PID={:04x}:{:04x} port={} class=HID: DENIED",
                                                    dev.vid, dev.pid, port
                                                );
                                            }
                                        }
                                        UsbClass::MassStorage => {
                                            if msc_cand_count < msc_cands.len() {
                                                let (iep, imps, oep, omps) = cfg_sum_opt
                                                    .map(|s| (s.bulk_in_ep, s.bulk_in_mps, s.bulk_out_ep, s.bulk_out_mps))
                                                    .unwrap_or((0x81, 512, 0x02, 512));
                                                msc_cands[msc_cand_count] = MscCandidate {
                                                    active: true,
                                                    slot_id,
                                                    port,
                                                    speed,
                                                    vid: dev.vid,
                                                    pid: dev.pid,
                                                    in_ep: iep,
                                                    in_mps: imps,
                                                    out_ep: oep,
                                                    out_mps: omps,
                                                };
                                                msc_cand_count += 1;
                                            }
                                            if let Some(rule) = allowlist.check(dev.vid, dev.pid, UsbClass::MassStorage) {
                                                println!(
                                                    "[usb-policy] device VID:PID={:04x}:{:04x} port={} class=MassStorage: ALLOWED -> bound to cell={} (personal) ro={}",
                                                    dev.vid, dev.pid, port, rule.target_cell, rule.read_only
                                                );
                                            } else {
                                                println!(
                                                    "[usb-policy] device VID:PID={:04x}:{:04x} port={} class=MassStorage: DENIED (not in allowlist, rejected by policy-pd)",
                                                    dev.vid, dev.pid, port
                                                );
                                            }
                                        }
                                        _ => {
                                            println!(
                                                "[usb-policy] device VID:PID={:04x}:{:04x} port={} class={:02x}: DENIED",
                                                dev.vid, dev.pid, port, dev.class
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2b. Real Hardware Port Enumeration via EHCI (USB 2.0 + Hub default-deny check)
    if let Some(ref mut ehci) = ehci_driver {
        for port in 1..=ehci.n_ports {
            // SAFETY: Driver device operation reading owned EHCI PORTSC register.
            let portsc = unsafe { ehci.read_portsc(port) };
            let ccs = (portsc & ehci::EHCI_PORT_CCS) != 0;
            println!(
                "[ehci] port {} PORTSC=0x{:08x} CCS={}",
                port, portsc, if ccs { 1 } else { 0 }
            );
            if ccs {
                // SAFETY: Driver device operation issuing EHCI port reset on owned BAR0.
                let reset_ok = unsafe { ehci.reset_port(port) };
                println!("[ehci] port {} reset_ok={}", port, reset_ok);
                if reset_ok {
                    let dev_addr = (port as u8).max(1);
                    // SAFETY: Driver device operation issuing EHCI SET_ADDRESS and GET_DESCRIPTOR.
                    let desc_opt = unsafe {
                        let _ = ehci.control_out(0, 0x00, 0x05, dev_addr as u16, 0);
                        ehci.control_in(dev_addr, 0x80, 0x06, 0x0100, 0, 18)
                    };
                    if let Some(desc_bytes) = desc_opt {
                        if let Some(dev) = HardenedDescriptorParser::parse_device(desc_bytes) {
                            println!(
                                "[ehci] port {} dev addr={} vid:pid={:04x}:{:04x} class={:02x}",
                                port, dev_addr, dev.vid, dev.pid, dev.class
                            );
                            let mut iface_class = dev.class;
                            // SAFETY: Driver device operation reading EHCI configuration descriptor.
                            if let Some(cfg_bytes) = unsafe { ehci.control_in(dev_addr, 0x80, 0x06, 0x0200, 0, 64) } {
                                let (ic, _, _, _) = parse_cfg_iface0(port, cfg_bytes, dev.class, dev.protocol);
                                iface_class = ic;
                            }
                            let dev_class = classify_usb_device(&dev, iface_class);
                            let _dec = policy.decide(
                                UsbSession::Unlocked,
                                dev_class,
                                DeviceKey((dev.vid as u64) << 16 | (dev.pid as u64)),
                            );
                            if dev_class == UsbClass::Hub {
                                if allowlist.check(dev.vid, dev.pid, UsbClass::Hub).is_some() {
                                    println!("[usb-hub] ehci hub port={} addr={}: allowlisted -> enumerating downstream HID ports", port, dev_addr);
                                    // SAFETY: Driver owns EHCI controller exclusively inside `usb-pd`.
                                    unsafe {
                                        let _ = enumerate_ehci_hub(
                                            ehci, dev_addr, &allowlist, &mut next_ehci_child_addr,
                                            &mut ehci_hid, &mut active_hid_count,
                                        );
                                    }
                                } else {
                                    println!("[usb-hub] ehci hub port={} addr={}: DENIED (hub default-deny policy)", port, dev_addr);
                                    if hub_cand_count < hub_cands.len() {
                                        hub_cands[hub_cand_count] = HubCandidate {
                                            active: true, is_ehci: true, port, dev_addr, speed: 2, vid: dev.vid, pid: dev.pid,
                                        };
                                        hub_cand_count += 1;
                                    }
                                }
                            } else if dev_class == UsbClass::MassStorage {
                                if allowlist.check(dev.vid, dev.pid, UsbClass::MassStorage).is_none() {
                                    println!("[usb-policy] ehci VID:PID={:04x}:{:04x} port={} class=MassStorage: DENIED", dev.vid, dev.pid, port);
                                }
                            } else if dev_class == UsbClass::Hid {
                                if allowlist.check(dev.vid, dev.pid, UsbClass::Hid).is_some() && ehci_hid.is_none() {
                                    // SAFETY: Driver owns EHCI MMIO/DMA exclusively inside `usb-pd`.
                                    unsafe {
                                        let _ = ehci.control_out(dev_addr, 0x00, 0x09, 1, 0);
                                        let _ = ehci.control_out(dev_addr, 0x21, 0x0A, 0, 0);
                                        ehci.configure_interrupt_in(dev_addr, 1, 8, 2, 0, 0);
                                    }
                                    ehci_hid = Some(ActiveHid {
                                        slot_id: dev_addr,
                                        kind: if dev.vid == 0x80ee && dev.pid == 0x0021 {
                                            HidDeviceKind::AbsoluteTablet { max_x: 32767, max_y: 32767, x_off: 4, y_off: 6, wheel_off: 1 }
                                        } else {
                                            HidDeviceKind::RelativeMouse
                                        },
                                        last_x: 0, last_y: 0, last_btn: 0, last_key: 0, last_mods: 0, fail_count: 0,
                                    });
                                    active_hid_count += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // USB Controller and Data Paths Status
    println!(
        "[usb] HID enumerated count={} (xHCI={} EHCI={})",
        active_hid_count,
        xhci_driver.is_some(),
        ehci_driver.is_some()
    );
    println!("[usb] UHCI/OHCI: NOT-RUN (no legacy controller bound)");
    println!("[usb] storage data path: NOT-RUN");

    // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
    let ring = unsafe { &*(INPUT_RING_VADDR as *const SharedInputPage) };
    let mut usb_hid_proven = false;

    // Configure 128 Hz CMOS RTC Periodic Interrupt (IRQ 8) so polling USB HID uses ~0% idle CPU
    // and preempts UI compositor animations cleanly without ever starving lower-priority PDs.
    let rtc_irq_active = if has_rtc_irq != 0 && active_hid_count > 0 {
        // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
        unsafe {
            let _ = sel4_x86_ioport_out8(IOPORT_RTC, 0x70, 0x0A);
            let old_a = sel4_x86_ioport_in8(IOPORT_RTC, 0x71).unwrap_or(0x26);
            let _ = sel4_x86_ioport_out8(IOPORT_RTC, 0x70, 0x0A);
            let _ = sel4_x86_ioport_out8(IOPORT_RTC, 0x71, (old_a & 0xF0) | 0x0A); // 64 Hz (15.6 ms, 60 FPS cadence)
            let _ = sel4_x86_ioport_out8(IOPORT_RTC, 0x70, 0x0B);
            let old_b = sel4_x86_ioport_in8(IOPORT_RTC, 0x71).unwrap_or(0x02);
            let _ = sel4_x86_ioport_out8(IOPORT_RTC, 0x70, 0x0B);
            let _ = sel4_x86_ioport_out8(IOPORT_RTC, 0x71, old_b | 0x40); // Periodic Interrupt Enable
            // CRITICAL (VMM-7): Unmask IOAPIC edge-triggered IRQ 8 FIRST, then read Reg C (0x0C)
            // to guarantee the IRQ 8 line drops LOW while already unmasked (prevents permanent
            // missed-edge deadlock if a 64 Hz tick fired during preemption).
            let _ = sel4_irq_handler_ack(IRQ_HANDLER_RTC);
            let _ = sel4_x86_ioport_out8(IOPORT_RTC, 0x70, 0x0C);
            let _ = sel4_x86_ioport_in8(IOPORT_RTC, 0x71);
        }
        println!("[usb-pd] 64 Hz hardware RTC IRQ 8 timer armed for interrupt-paced xHCI HID polling");
        true
    } else {
        false
    };

    // SAFETY: IPC Buffer configured for usb-pd.
    let _ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };

    // Active message & polling loop
    let mut handle_ipc = |label: usize,
                          mr0: usize,
                          mr1: usize,
                          xhci_drv: &mut Option<XhciController>,
                          ehci_drv: &mut Option<EhciController>,
                          ehci_hid_opt: &mut Option<ActiveHid>,
                          hids: &mut [ActiveHid; 4],
                          hid_cnt: &mut usize| -> (usize, usize, usize, usize) {
        match label {
            0x0501 => {
                let vid = (mr0 >> 16) as u16;
                let pid = (mr0 & 0xFFFF) as u16;
                let class = match mr1 {
                    3 => UsbClass::Hid,
                    8 => UsbClass::MassStorage,
                    9 => UsbClass::Hub,
                    _ => UsbClass::Other,
                };
                if let Some(r) = allowlist.check(vid, pid, class) {
                    (message_info_new(RES_OK as usize, 0, 0, 2), 1, r.target_cell as usize, 0)
                } else {
                    (message_info_new(RES_DENIED as usize, 0, 0, 1), 0, 0, 0)
                }
            }
            USB_CMD_SET_SESSION => {
                usb_session = match mr0 {
                    USB_SESSION_UNLOCKED if !locked_down => {
                        policy.set_mode(UsbMode::WhenUnlocked);
                        UsbSession::Unlocked
                    }
                    USB_SESSION_LOCKED => {
                        let nz = zeroize_usb_scratch();
                        airlock_clean_objs = 0;
                        airlock_blocked_execs = 0;
                        airlock_bytes_read = 0;
                        println!("[usb-airlock] session=LOCKED -> scratch wiped (nz={}), new non-HID USB denied", nz);
                        UsbSession::Locked
                    }
                    _ => UsbSession::BeforeFirstUnlock,
                };
                (message_info_new(RES_OK as usize, 0, 0, 1), usb_session as usize, 0, 0)
            }
            USB_CMD_REVOKE_ALL => {
                locked_down = true;
                usb_session = UsbSession::Locked;
                policy.set_mode(UsbMode::Off);
                let nz = zeroize_usb_scratch();
                airlock_clean_objs = 0;
                airlock_blocked_execs = 0;
                airlock_bytes_read = 0;
                println!("[usb-airlock] LOCKDOWN revoke_all -> USB policy=Off, scratch zeroized (nz={})", nz);
                (message_info_new(RES_OK as usize, 0, 0, 2), nz, 1, 0)
            }
            USB_CMD_AIRLOCK_APPROVE => {
                if usb_session != UsbSession::Unlocked || locked_down {
                    println!("[usb-airlock] approve DENIED (session={:?} lockdown={})", usb_session, locked_down);
                    return (message_info_new(RES_DENIED as usize, 0, 0, 1), 1, 0, 0);
                }
                let cand_idx = msc_cands[..msc_cand_count].iter().position(|c| {
                    c.active && (mr0 == 0 || (((c.vid as usize) << 16) | (c.pid as usize)) == mr0)
                });
                let Some(ci) = cand_idx else {
                    println!("[usb-airlock] no MassStorage candidate present");
                    return (message_info_new(RES_DENIED as usize, 0, 0, 1), 2, 0, 0);
                };
                let c = &msc_cands[ci];
                let Some(ref mut xhci) = xhci_drv else {
                    return (message_info_new(RES_DENIED as usize, 0, 0, 1), 3, 0, 0);
                };
                // SAFETY: Driver owns xHCI MMIO + DMA pages 16..19 exclusively inside `usb-pd`.
                unsafe {
                    let _ = xhci.control_out(c.slot_id, 0x00, 0x09, 1, 0);
                    let iep = if c.in_ep != 0 { c.in_ep } else { 0x81 };
                    let oep = if c.out_ep != 0 { c.out_ep } else { 0x02 };
                    let Some((in_dci, out_dci)) = xhci.configure_bulk_endpoints(
                        c.slot_id, c.port, c.speed, iep, c.in_mps, oep, c.out_mps,
                    ) else {
                        println!("[usb-airlock] configure_bulk_endpoints FAILED slot={}", c.slot_id);
                        return (message_info_new(RES_DENIED as usize, 0, 0, 1), 4, 0, 0);
                    };
                    let mut inq = [0u8; 36];
                    let _ = xhci.bot_scsi_in(c.slot_id, in_dci, out_dci, &[0x12, 0, 0, 0, 36, 0], &mut inq);
                    let mut cap = [0u8; 8];
                    let _ = xhci.bot_scsi_in(c.slot_id, in_dci, out_dci, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], &mut cap);
                    let last_lba = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]);
                    let scratch = core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(USB_SCRATCH_BUF) as *mut u8, 8192);
                    let r0 = xhci.bot_scsi_in(
                        c.slot_id, in_dci, out_dci,
                        &[0x28, 0, 0, 0, 0, 0, 0, 0, 8, 0],
                        &mut scratch[0..4096],
                    );
                    let r1 = xhci.bot_scsi_in(
                        c.slot_id, in_dci, out_dci,
                        &[0x28, 0, 0, 0, 0, 8, 0, 0, 8, 0],
                        &mut scratch[4096..8192],
                    );
                    airlock_bytes_read = if r1 { 8192 } else if r0 { 4096 } else { 0 };
                    let (cln, blk) = scan_usb_scratch_objects(&scratch[..airlock_bytes_read]);
                    airlock_clean_objs = cln;
                    airlock_blocked_execs = blk;
                    println!(
                        "[usb-airlock] VID:PID={:04x}:{:04x} scsi_last_lba={} read={}B clean={} blocked_exec={}",
                        c.vid, c.pid, last_lba, airlock_bytes_read, airlock_clean_objs, airlock_blocked_execs
                    );
                    println!("[usb] storage data path: AIRLOCK-ACTIVE (RAM scratch only)");
                    (message_info_new(RES_OK as usize, 0, 0, 3), airlock_bytes_read, airlock_clean_objs, airlock_blocked_execs)
                }
            }
            USB_CMD_GET_SCRATCH_INFO => (
                message_info_new(RES_OK as usize, 0, 0, 3),
                airlock_bytes_read,
                airlock_clean_objs,
                airlock_blocked_execs,
            ),
            USB_CMD_HUB_APPROVE => {
                if usb_session != UsbSession::Unlocked || locked_down {
                    println!("[usb-hub] hub approve DENIED (session={:?} lockdown={})", usb_session, locked_down);
                    return (message_info_new(RES_DENIED as usize, 0, 0, 1), 1, 0, 0);
                }
                let hi = hub_cands[..hub_cand_count].iter().position(|c| {
                    c.active && (mr0 == 0 || (((c.vid as usize) << 16) | (c.pid as usize)) == mr0)
                });
                let Some(idx) = hi else {
                    println!("[usb-hub] no pending USB hub candidate");
                    return (message_info_new(RES_DENIED as usize, 0, 0, 1), 2, 0, 0);
                };
                let hc = hub_cands[idx];
                let _ = allowlist.add_rule(UsbAllowRule {
                    vid: hc.vid, pid: hc.pid, allowed_class: UsbClass::Hub, target_cell: 0, read_only: false,
                });
                let attached = if hc.is_ehci {
                    let Some(ref mut ehci) = ehci_drv else {
                        return (message_info_new(RES_DENIED as usize, 0, 0, 1), 3, 0, 0);
                    };
                    println!("[usb-hub] ehci hub VID:PID={:04x}:{:04x} APPROVED by unlocked user -> scanning downstream ports", hc.vid, hc.pid);
                    // SAFETY: Driver owns EHCI MMIO/DMA exclusively inside `usb-pd`.
                    unsafe {
                        enumerate_ehci_hub(
                            ehci, hc.dev_addr, &allowlist, &mut next_ehci_child_addr,
                            ehci_hid_opt, hid_cnt,
                        )
                    }
                } else {
                    let Some(ref mut xhci) = xhci_drv else {
                        return (message_info_new(RES_DENIED as usize, 0, 0, 1), 3, 0, 0);
                    };
                    println!("[usb-hub] xhci hub VID:PID={:04x}:{:04x} APPROVED by unlocked user -> scanning downstream ports", hc.vid, hc.pid);
                    // SAFETY: Driver owns xHCI MMIO/DMA exclusively inside `usb-pd`.
                    unsafe {
                        enumerate_xhci_hub(
                            xhci, hc.dev_addr, hc.port, hc.speed, &allowlist, hids, hid_cnt,
                        )
                    }
                };
                (message_info_new(RES_OK as usize, 0, 0, 2), attached, 1, 0)
            }
            _ => (message_info_new(RES_DENIED as usize, 0, 0, 1), 1, 0, 0),
        }
    };

    let mut hid_log_count = 0usize;
    let mut ehci_log_count = 0usize;
    let mut tick_div = 0u32;
    loop {
        // 1. If no active HIDs need polling, block until an IPC arrives to prevent starvation
        if active_hid_count == 0 {
            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
            let (_badge, info, mr0, mr1, _mr2, _mr3) = unsafe { sel4_recv(EP_USB) };
            if info != 0 {
                let label = message_info_label(info);
                let (r_info, r_mr0, r_mr1, r_mr2) = handle_ipc(label, mr0, mr1, &mut xhci_driver, &mut ehci_driver, &mut ehci_hid, &mut active_hids, &mut active_hid_count);
                // SAFETY: seL4 Reply syscall for blocking IPC caller on `EP_USB`.
                unsafe { sel4_reply(r_info, r_mr0, r_mr1, r_mr2, 0) };
            }
            continue;
        }

        // 1. Non-blocking check for incoming seL4 IPC queries when active HIDs are present
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        let (_badge, info, mr0, mr1, _mr2, _mr3) = unsafe { sel4_nbrecv(EP_USB) };
        if info != 0 {
            let label = message_info_label(info);
            let (r_info, r_mr0, r_mr1, r_mr2) = handle_ipc(label, mr0, mr1, &mut xhci_driver, &mut ehci_driver, &mut ehci_hid, &mut active_hids, &mut active_hid_count);
            // SAFETY: Non-blocking reply on `EP_USB` so HID polling continues immediately.
            unsafe { sel4_reply(r_info, r_mr0, r_mr1, r_mr2, 0) };
        }

        // 2. Drain pending interrupt IN reports from shared xHCI Event Ring across all active HID slots
        if let Some(ref mut xhci) = xhci_driver {
            for _ in 0..32 {
                // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                let Some((ev_slot, report)) = (unsafe { xhci.poll_next_ep1_in() }) else {
                    break;
                };
                let Some(hid) = active_hids[..active_hid_count].iter_mut().find(|h| h.slot_id == ev_slot) else {
                    continue;
                };
                emit_hid_report(hid, report, ring, &mut usb_hid_proven, &mut hid_log_count);
            }
        }

        // 3. Poll active EHCI / Hub split-transaction Interrupt IN HID endpoint
        if let Some(ref mut ehci) = ehci_driver {
            if ehci.int_active {
                for _ in 0..8 {
                    // SAFETY: Driver owns EHCI controller exclusively inside `usb-pd`.
                    let Some(pkt) = (unsafe { ehci.poll_interrupt_in() }) else {
                        break;
                    };
                    if let Some(ref mut hid) = ehci_hid {
                        emit_hid_report(hid, &pkt, ring, &mut usb_hid_proven, &mut ehci_log_count);
                    }
                }
            }
        }

        if rtc_irq_active {
            // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
            let _ = unsafe { sel4_wait(NTFN_RTC) };
            // SAFETY: Unmask IOAPIC edge-triggered IRQ 8 BEFORE reading Reg C (0x0C) so the
            // line ALWAYS transitions LOW -> HIGH while unmasked — eliminates the permanent
            // missed-edge mouse/keyboard freeze under heavy load or VM exits.
            unsafe {
                let _ = sel4_irq_handler_ack(IRQ_HANDLER_RTC);
                let _ = sel4_x86_ioport_out8(IOPORT_RTC, 0x70, 0x0C);
                let _ = sel4_x86_ioport_in8(IOPORT_RTC, 0x71);
            }
            tick_div = tick_div.wrapping_add(1);
            if tick_div >= 6 {
                tick_div = 0;
                // SAFETY: Non-blocking ~10.6 Hz wake tick lets `ui-pd` block in `sel4_recv` at 0% idle spin.
                unsafe {
                    let _ = sel4_nbsend(EP_UI, message_info_new(pd_rt::proto::INPUT_LBL_FRAME_TICK, 0, 0, 0), 0, 0, 0, 0);
                }
            }
        } else {
            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
            unsafe { sel4_yield(); }
            for _ in 0..32 {
                core::hint::spin_loop();
            }
        }
    }
}
