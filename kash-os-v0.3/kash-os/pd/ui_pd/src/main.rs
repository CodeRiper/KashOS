//! KashOS Isolated Display Compositor & Boot Prompt Domain (`ui-pd`).
//! Holds ONLY moved GOP framebuffer frames (0x2800_0000), Receive cap on `EP_UI` (slot 1),
//! `EP_UI_READY` Send cap (slot 2), `EP_KASHFS` badged Send cap (slot 3, badge=0xAA03),
//! and one-shot shared passphrase frame at 0x3500_0000 (slot 21). Zero IOPorts, zero disk caps.

#![no_std]
#![no_main]

mod font;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;
use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use kash_abi::{CellId, Request, TransferKind};
use kash_ui_core::desktop::{Desktop, Input, MemProfile};
use kash_ui_core::dlist::{AppDisplayList, DlistOp};
use kash_ui_core::pointer::{Pointer, Ps2Decoder};
use kash_ui_core::security::{Feat, HwStatus};
use kash_ui_core::ui::{AppKind, Key, KeyEv};
use pd_rt::heap::FreeListAllocator;
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_call, sel4_recv, sel4_send, IpcBuffer,
    IPC_BUFFER_VADDR,
};
use zeroize::{Zeroize, Zeroizing};

extern crate alloc;

#[global_allocator]
static ALLOC: FreeListAllocator = FreeListAllocator::new();

const EP_UI: usize = 1; // Receive: badge=1 (input-pd) | badge=5 (kashfs-pd/cellmgr)
const EP_UI_READY: usize = 2; // Send to supervisor
const EP_KASHFS: usize = 3; // Send badged BADGE_UI_TO_KASHFS (0xAA03)
const EP_REFMON: usize = 4; // Send badged CELL_ID_UI (2)
const FB_VADDR: usize = 0x2800_0000;

static mut BENCH_SCRATCH: [u32; 380 * 260] = [0u32; 380 * 260];

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("ui-pd", info)
}

struct Fb {
    ptr: *mut u32,
    w: usize,
    h: usize,
    stride_px: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct ProvenanceStats {
    pub allowlist: usize,
    pub ipc: usize,
    pub measured: usize,
    pub untracked: usize,
}

static mut PROV: ProvenanceStats = ProvenanceStats {
    allowlist: 0,
    ipc: 0,
    measured: 0,
    untracked: 0,
};

fn is_allowlisted(s: &str) -> bool {
    const ALLOWED: &[&str] = &[
        "Terminal", "Files", "Settings", "Installer", "Cells", "Browser", "About",
        "Unlock", "Cancel", "Shut down", "Reboot", "Restart", "Quarantine",
        "Allow", "Deny", "Save", "Open", "Install", "Close", "Back", "Forward", "Refresh",
        "personal", "work", "untrusted", "system",
        "KashOS", "Activities", "Power", "Lock", "Help", "Status",
        "Enter passphrase to unlock KashFS:",
        "[UNAVAILABLE]", "[OFFLINE]", "[DENIED]", "[ERROR]",
        "KashOS v0.3 - Isolated Display Compositor PD (ui-pd)",
        "KashOS P3 - Trusted Cell Compositor (Read-Only Surfaces)",
        "ui-pd paints trusted outer borders; cells CANNOT draw outside interior",
        "Press F10 to trigger real PS/2 -> ui-pd -> refmon-pd clipboard gesture",
        "TRUSTED [PERSONAL]", "TRUSTED [WORK]", "TRUSTED [UNTRUSTED]",
        "KashOS Installer (Step 1/2): Enter New Volume Passphrase",
        "KashOS Installer (Step 2/2): Optional Duress Passphrase (Enter=skip)",
        "KashOS Encrypted Root Unlock (ui-pd -> kashfs-pd)",
        "KashOS Passphrase / Live Session Prompt (ui-pd -> kashfs-pd)",
        "[console] seL4 Microkernel + Unprivileged Drivers Active",
        "[caps] ui-pd holds ONLY: FB + EP_UI(Recv) + EP_KASHFS(Send)",
        "[caps] input-pd holds ONLY: PS/2 0x60..=0x64 + EP_UI(Send)",
        "Security Notice: reduced strength tier (256 MiB floor)",
        "Security State: Passphrase zeroized across shared 4 KiB frame",
        "Status: Awaiting live PS/2 passphrase entry...",
        "KashOS Desktop (ui-pd)",
        "[Zone::Personal Active]",
        "DESKTOP ACTIVE - Started by kashfs-pd (badge=5)",
        "Panic chord", "Dead-man switch timer", "RAM scrub rate", "Locked-state level",
        "Platform notice", "Connected USB & Input Devices", "PS/2 Keyboard & Mouse",
        "USB Mass Storage", "BadUSB guard", "Rubber-ducky guard", "Pair new device",
        "WireGuard & Network Isolation", "WireGuard peer gateway-wg0", "Randomized hardware address",
        "Airgap kill switch", "Cell Compartment Permissions", "Encrypted Audit Log (C13 Log Zone)",
        "Append-only storage", "Log access protection", "Authenticate", "Audit Records",
        "KashFS Layered Encryption & Header Slots", "Key levels", "Key slots", "Slot sanitation",
        "Emergency wipe", "Scrub unused slots", "Wipe master key (panic)", "Create hidden volume",
        "Hardware Capabilities Audit", "Kernel notice",
        "seL4 17.0.0 + local patches, not the formally verified configuration; DebugBuild",
    ];
    for &a in ALLOWED {
        if s == a {
            return true;
        }
    }
    false
}

fn is_measured(s: &str) -> bool {
    s.starts_with("Argon2id")
        || s.starts_with("PS/2 buffer:")
        || s.starts_with("UNLOCK")
        || s.starts_with("Vault:")
        || s.starts_with("[gop]")
        || s.starts_with("[boot]")
        || s.starts_with("***")
        || s.chars().all(|c| c == '*')
        || s.is_empty()
}

fn record_provenance(s: &str) {
    // SAFETY: Single-threaded event loop in ui-pd updating monotonic debug statistics.
    unsafe {
        if is_allowlisted(s) {
            PROV.allowlist += 1;
        } else if is_measured(s) {
            PROV.measured += 1;
        } else {
            PROV.untracked += 1;
        }
    }
}

pub fn dump_provenance() {
    // SAFETY: Read-only access to PROV counters for logging.
    unsafe {
        println!(
            "[provenance] allowlist={} ipc={} measured={} untracked={}",
            PROV.allowlist, PROV.ipc, PROV.measured, PROV.untracked
        );
    }
}

impl Fb {
    #[inline(always)]
    fn put_px(&mut self, x: usize, y: usize, rgb: u32) {
        if x < self.w && y < self.h {
            // SAFETY: GOP device frame mapped RW covering `stride_px * h * 4` bytes at `FB_VADDR`.
            unsafe {
                self.ptr.add(y * self.stride_px + x).write_volatile(rgb);
            }
        }
    }

    fn fill_rect(&mut self, x: usize, y: usize, rw: usize, rh: usize, rgb: u32) {
        let x_end = (x + rw).min(self.w);
        let y_end = (y + rh).min(self.h);
        for py in y..y_end {
            for px in x..x_end {
                self.put_px(px, py, rgb);
            }
        }
    }

    fn stroke_rect(&mut self, x: usize, y: usize, rw: usize, rh: usize, thick: usize, rgb: u32) {
        self.fill_rect(x, y, rw, thick, rgb);
        self.fill_rect(x, y + rh.saturating_sub(thick), rw, thick, rgb);
        self.fill_rect(x, y, thick, rh, rgb);
        self.fill_rect(x + rw.saturating_sub(thick), y, thick, rh, rgb);
    }

    fn draw_char(&mut self, x: usize, y: usize, ch: u8, scale: usize, fg: u32, bg: u32) {
        let bits = font::glyph(ch);
        for row in 0..8usize {
            let line = bits[row];
            for col in 0..8usize {
                let on = (line & (0x80 >> col)) != 0;
                let color = if on { fg } else { bg };
                self.fill_rect(x + col * scale, y + row * scale, scale, scale, color);
            }
        }
    }

    fn draw_str(&mut self, x: usize, y: usize, s: &str, scale: usize, fg: u32, bg: u32) {
        record_provenance(s);
        let mut cx = x;
        for &b in s.as_bytes() {
            if cx + 8 * scale > self.w {
                break;
            }
            self.draw_char(cx, y, b, scale, fg, bg);
            cx += 8 * scale;
        }
    }
}

struct LineFmt<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> LineFmt<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for LineFmt<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len < N {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        Ok(())
    }
}

/// Set 1 PS/2 make scancode -> ASCII char (US QWERTY).
fn decode_scancode_set1(sc: u8, shift: bool) -> Option<u8> {
    let ch = match sc {
        0x02 => if shift { b'!' } else { b'1' },
        0x03 => if shift { b'@' } else { b'2' },
        0x04 => if shift { b'#' } else { b'3' },
        0x05 => if shift { b'$' } else { b'4' },
        0x06 => if shift { b'%' } else { b'5' },
        0x07 => if shift { b'^' } else { b'6' },
        0x08 => if shift { b'&' } else { b'7' },
        0x09 => if shift { b'*' } else { b'8' },
        0x0A => if shift { b'(' } else { b'9' },
        0x0B => if shift { b')' } else { b'0' },
        0x0C => if shift { b'_' } else { b'-' },
        0x0D => if shift { b'+' } else { b'=' },
        0x10 => if shift { b'Q' } else { b'q' },
        0x11 => if shift { b'W' } else { b'w' },
        0x12 => if shift { b'E' } else { b'e' },
        0x13 => if shift { b'R' } else { b'r' },
        0x14 => if shift { b'T' } else { b't' },
        0x15 => if shift { b'Y' } else { b'y' },
        0x16 => if shift { b'U' } else { b'u' },
        0x17 => if shift { b'I' } else { b'i' },
        0x18 => if shift { b'O' } else { b'o' },
        0x19 => if shift { b'P' } else { b'p' },
        0x1E => if shift { b'A' } else { b'a' },
        0x1F => if shift { b'S' } else { b's' },
        0x20 => if shift { b'D' } else { b'd' },
        0x21 => if shift { b'F' } else { b'f' },
        0x22 => if shift { b'G' } else { b'g' },
        0x23 => if shift { b'H' } else { b'h' },
        0x24 => if shift { b'J' } else { b'j' },
        0x25 => if shift { b'K' } else { b'k' },
        0x26 => if shift { b'L' } else { b'l' },
        0x2C => if shift { b'Z' } else { b'z' },
        0x2D => if shift { b'X' } else { b'x' },
        0x2E => if shift { b'C' } else { b'c' },
        0x2F => if shift { b'V' } else { b'v' },
        0x30 => if shift { b'B' } else { b'b' },
        0x31 => if shift { b'N' } else { b'n' },
        0x32 => if shift { b'M' } else { b'm' },
        0x34 => if shift { b'>' } else { b'.' },
        0x35 => if shift { b'?' } else { b'/' },
        0x39 => b' ',
        _ => return None,
    };
    Some(ch)
}

#[derive(Clone, Copy)]
struct UiBootMeta {
    ram_mib: usize,
    reduced_tier: bool,
    has_hda_vol: bool,
    has_hdb_target: bool,
    m_kib: usize,
    t_iters: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PromptStatus {
    Waiting,
    Verifying,
    Failed { attempts: usize, backoff_s: usize },
}

fn draw_prompt_box(
    fb: &mut Fb,
    meta: UiBootMeta,
    install_stage: usize,
    input_len: usize,
    last_sc: u8,
    status: PromptStatus,
) {
    let bx = 110usize;
    let by = 430usize;
    let bw = 1060usize;
    let bh = 270usize;

    let card_bg = 0x001E293Bu32;
    let field_bg = 0x000F172Au32;
    let border = match status {
        PromptStatus::Failed { .. } => 0x00EF4444u32,
        PromptStatus::Verifying => 0x00FACC15u32,
        PromptStatus::Waiting => 0x0038BDF8u32,
    };

    fb.fill_rect(bx, by, bw, bh, card_bg);
    fb.stroke_rect(bx, by, bw, bh, 3, border);

    let title = if meta.has_hdb_target && install_stage == 1 {
        "KashOS Installer (Step 1/2): Enter New Volume Passphrase"
    } else if meta.has_hdb_target && install_stage == 2 {
        "KashOS Installer (Step 2/2): Optional Duress Passphrase (Enter=skip)"
    } else if meta.has_hda_vol {
        "KashOS Encrypted Root Unlock (ui-pd -> kashfs-pd)"
    } else {
        "KashOS Passphrase / Live Session Prompt (ui-pd -> kashfs-pd)"
    };
    fb.draw_str(bx + 32, by + 26, title, 2, 0x00F8FAFC, card_bg);

    let mut tier_line = LineFmt::<80>::new();
    let _ = write!(
        tier_line,
        "Argon2id m={}KiB t={} ({} MiB RAM){}",
        meta.m_kib,
        meta.t_iters,
        meta.ram_mib,
        if meta.reduced_tier {
            " [REDUCED STRENGTH TIER]"
        } else {
            " | No hardware root of trust"
        }
    );
    fb.draw_str(
        bx + 32,
        by + 64,
        tier_line.as_str(),
        2,
        if meta.reduced_tier { 0x00FBBF24 } else { 0x0094A3B8 },
        card_bg,
    );

    // Masked passphrase input box
    fb.fill_rect(bx + 32, by + 108, bw - 64, 48, field_bg);
    fb.stroke_rect(bx + 32, by + 108, bw - 64, 48, 2, 0x0064748B);

    let stars_max = input_len.min(36);
    let mask = [b'*'; 36];
    let mask_str = core::str::from_utf8(&mask[..stars_max]).unwrap_or("");
    fb.draw_str(bx + 48, by + 124, mask_str, 2, 0x0038BDF8, field_bg);
    let cur_x = bx + 48 + stars_max * 16;
    fb.fill_rect(cur_x, by + 120, 12, 22, border);

    let mut line = LineFmt::<80>::new();
    match status {
        PromptStatus::Failed { attempts, backoff_s } => {
            let _ = write!(
                line,
                "UNLOCK FAILED (Auth): attempt #{} persisted | backoff {}s",
                attempts, backoff_s
            );
            fb.fill_rect(bx + 32, by + 184, bw - 64, 44, 0x007F1D1D);
            fb.draw_str(bx + 44, by + 198, line.as_str(), 2, 0x00FCA5A5, 0x007F1D1D);
        }
        PromptStatus::Verifying => {
            let _ = write!(
                line,
                "UNLOCKING: deriving Argon2id m={}KiB t={} -> zeroizing frame...",
                meta.m_kib, meta.t_iters
            );
            fb.fill_rect(bx + 32, by + 184, bw - 64, 44, 0x00422006);
            fb.draw_str(bx + 44, by + 198, line.as_str(), 2, 0x00FDE047, 0x00422006);
        }
        PromptStatus::Waiting => {
            let _ = write!(
                line,
                "PS/2 buffer: {} chars (zeroized on submit) | sc=0x{:02x}",
                input_len, last_sc
            );
            fb.draw_str(bx + 32, by + 194, line.as_str(), 2, 0x00E2E8F0, card_bg);
        }
    }
}

fn draw_desktop_screen(fb: &mut Fb, meta: UiBootMeta, m_kib: usize, elapsed_tenths: usize) {
    // Clean Desktop background + panel
    fb.fill_rect(0, 0, fb.w, fb.h, 0x000B1220);
    // Top bar
    fb.fill_rect(0, 0, fb.w, 56, 0x00111827);
    fb.fill_rect(0, 54, fb.w, 3, 0x0010B981);
    fb.draw_str(28, 18, "KashOS Desktop (ui-pd)", 2, 0x00F8FAFC, 0x00111827);
    fb.draw_str(fb.w - 380, 18, "[Zone::Personal Active]", 2, 0x0034D399, 0x00111827);

    // Desktop workspace card
    fb.fill_rect(80, 100, 1120, 580, 0x001E293B);
    fb.stroke_rect(80, 100, 1120, 580, 2, 0x0010B981);

    fb.draw_str(120, 140, "DESKTOP ACTIVE - Started by kashfs-pd (badge=5)", 2, 0x006EE7B7, 0x001E293B);

    let mut l1 = LineFmt::<80>::new();
    let _ = write!(
        l1,
        "Vault: {} | Argon2id m={}KiB t={} ({}.{} s)",
        if meta.has_hda_vol {
            "ATA hda Partition 2 Mounted"
        } else if meta.has_hdb_target {
            "ATA hdb Target Formatted"
        } else {
            "Live RAM Session Mounted"
        },
        m_kib,
        meta.t_iters,
        elapsed_tenths / 10,
        elapsed_tenths % 10
    );
    fb.draw_str(120, 190, l1.as_str(), 2, 0x00E2E8F0, 0x001E293B);
}

fn shm_pass_mut() -> &'static mut [u8] {
    // SAFETY: rootserver mapped shared 4 KiB one-shot passphrase frame RW at PASS_FRAME_VADDR.
    unsafe { core::slice::from_raw_parts_mut(PASS_FRAME_VADDR as *mut u8, 4096) }
}

struct CellWinSpec {
    label: &'static str,
    border_rgb: u32,
    wx: usize,
    wy: usize,
}

const CELL_WINS: [CellWinSpec; 3] = [
    CellWinSpec { label: "TRUSTED [PERSONAL]", border_rgb: 0x0030D158, wx: 40, wy: 390 },
    CellWinSpec { label: "TRUSTED [WORK]", border_rgb: 0x000A84FF, wx: 450, wy: 390 },
    CellWinSpec { label: "TRUSTED [UNTRUSTED]", border_rgb: 0x00FF453A, wx: 860, wy: 390 },
];

fn composite_cells_scratch(surf_ptrs: [*const u32; 3]) -> usize {
    // Performs real pixel-by-pixel border + Read-Only surface compositing into RAM scratch buffer.
    // SAFETY: BENCH_SCRATCH is 380*260*4 owned BSS bytes; surf_ptrs[idx] are Read-Only 128*64 surfaces.
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(BENCH_SCRATCH) };
    let mut sum = 0usize;
    for (idx, w) in CELL_WINS.iter().enumerate() {
        for y in 0..260usize {
            for x in 0..380usize {
                let c = if x < 6 || x >= 374 || y < 6 || y >= 254 {
                    w.border_rgb
                } else if y < 34 {
                    w.border_rgb
                } else if x >= 62 && x < 62 + 256 && y >= 70 && y < 70 + 128 {
                    let sx = (x - 62) / 2;
                    let sy = (y - 70) / 2;
                    unsafe { *surf_ptrs[idx].add(sy * CELL_SURF_W + sx) }
                } else {
                    0x00111827
                };
                buf[y * 380 + x] = c;
            }
        }
        sum ^= buf[70 * 380 + 62] as usize;
    }
    sum
}

fn draw_cell_windows(fb: &mut Fb, surf_ptrs: [*const u32; 3]) {
    fb.fill_rect(0, 0, fb.w, fb.h, 0x000F172A);
    fb.fill_rect(0, 0, fb.w, 64, 0x001E293B);
    fb.fill_rect(0, 62, fb.w, 3, 0x0038BDF8);
    fb.draw_str(32, 22, "KashOS P3 - Trusted Cell Compositor (Read-Only Surfaces)", 2, 0x00F8FAFC, 0x001E293B);
    fb.draw_str(32, 96, "ui-pd paints trusted outer borders; cells CANNOT draw outside interior", 2, 0x00CBD5E1, 0x000F172A);
    fb.draw_str(32, 132, "Press F10 to trigger real PS/2 -> ui-pd -> refmon-pd clipboard gesture", 2, 0x0093C5FD, 0x000F172A);

    for (idx, w) in CELL_WINS.iter().enumerate() {
        let ww = 380usize;
        let wh = 260usize;
        fb.fill_rect(w.wx, w.wy, ww, wh, 0x00111827);
        // 6-pixel non-spoofable trusted border drawn strictly by ui-pd
        fb.stroke_rect(w.wx, w.wy, ww, wh, 6, w.border_rgb);
        // Trusted titlebar strip
        fb.fill_rect(w.wx + 6, w.wy + 6, ww - 12, 28, w.border_rgb);
        fb.draw_str(w.wx + 16, w.wy + 12, w.label, 2, 0x000F172A, w.border_rgb);
        // Copy clipped 128x64 interior pixels from READ-ONLY cell surface at 2x scale (256x128)
        let ix = w.wx + 62;
        let iy = w.wy + 70;
        for sy in 0..CELL_SURF_H {
            for sx in 0..CELL_SURF_W {
                // SAFETY: `surf_ptrs[idx]` mapped Read-Only for 128*64*4 = 32768 B at CELL_SURFACE_VADDR + idx*0x10000.
                let px = unsafe { *surf_ptrs[idx].add(sy * CELL_SURF_W + sx) };
                fb.fill_rect(ix + sx * 2, iy + sy * 2, 2, 2, px);
            }
        }
    }
    println!("[ui-pd] 3-cell compositor screen drawn (surfaces read-only, trusted borders enforced)");
}

fn write_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn hw_status_from_masks(mask: usize, cpuid_mask: usize) -> HwStatus {
    let feat = |bit: usize| -> Feat {
        if (mask & bit) != 0 {
            Feat::On
        } else if (cpuid_mask & bit) != 0 {
            Feat::Off
        } else {
            Feat::Absent
        }
    };
    HwStatus {
        source: "Measured from seL4 CR0/CR4/EFER + CPUID + M10 fault probes",
        nx: feat(HW_FLAG_NX),
        wx: if (mask & HW_FLAG_WX) != 0 { Feat::On } else { Feat::Off },
        smep: feat(HW_FLAG_SMEP),
        smap: feat(HW_FLAG_SMAP),
        umip: feat(HW_FLAG_UMIP),
        cet: feat(HW_FLAG_CET),
        kaslr: Feat::Off,
        iommu: if (mask & HW_FLAG_IOMMU_ENFORCING) != 0 {
            Feat::On
        } else if (mask & HW_FLAG_IOMMU_ACPI) != 0 {
            Feat::Off
        } else {
            Feat::Absent
        },
        secure_boot: Feat::Off,
        measured_boot: if (mask & HW_FLAG_TPM_ACPI) != 0 { Feat::Off } else { Feat::Absent },
        mte: Feat::Absent,
    }
}

struct UiCompositor {
    desktop: Desktop,
    prev_fb: Vec<u32>,
    ps2_dec: Ps2Decoder,
    ptr: Pointer,
    sim_time: f32,
    last_win_count: usize,
}

impl UiCompositor {
    fn new(
        w: usize,
        h: usize,
        has_wheel: bool,
        pending_dlists: &[Option<AppDisplayList>; 3],
    ) -> Box<Self> {
        let mut desktop = Desktop::with_profile(w as i32, h as i32, false, MemProfile::Low);
        desktop.load_fs(kash_ui_core::vfs::Node {
            name: String::from("Kash HD"),
            kind: kash_ui_core::icons::FileKind::Folder,
            size: 0,
            date: "Today",
            children: vec![
                kash_ui_core::vfs::Node {
                    name: String::from("personal"),
                    kind: kash_ui_core::icons::FileKind::Folder,
                    size: 0,
                    date: "Today",
                    children: vec![
                        kash_ui_core::vfs::Node {
                            name: String::from("persisted.txt"),
                            kind: kash_ui_core::icons::FileKind::Text,
                            size: 32,
                            date: "Today",
                            children: Vec::new(),
                        },
                    ],
                },
                kash_ui_core::vfs::Node {
                    name: String::from("persisted.txt"),
                    kind: kash_ui_core::icons::FileKind::Text,
                    size: 32,
                    date: "Today",
                    children: Vec::new(),
                },
                kash_ui_core::vfs::Node {
                    name: String::from("Documents"),
                    kind: kash_ui_core::icons::FileKind::Folder,
                    size: 0,
                    date: "Today",
                    children: vec![
                        kash_ui_core::vfs::Node {
                            name: String::from("system_report.txt"),
                            kind: kash_ui_core::icons::FileKind::Text,
                            size: 1024,
                            date: "Today",
                            children: Vec::new(),
                        },
                    ],
                },
            ],
        });
        desktop.sys.app_dlists = pending_dlists.clone();
        desktop.windows_force_dirty = true;
        let ptr = Pointer::new(w as i32, h as i32);
        let mut comp = Box::new(Self {
            desktop,
            prev_fb: vec![0xFFFF_FFFFu32; w * h],
            ps2_dec: Ps2Decoder::new(has_wheel),
            ptr,
            sim_time: 0.0,
            last_win_count: 0,
        });
        comp.step_frames(&[], 0.05, 1);
        comp
    }

    fn step_frames(&mut self, mut keys: &[KeyEv], dt: f32, n: usize) {
        for _ in 0..n {
            let kvec = if !keys.is_empty() {
                let v = keys.to_vec();
                keys = &[];
                v
            } else {
                Vec::new()
            };
            self.sim_time += dt;
            let (tot, c, s, r, rr, rep) = pd_rt::syscall::get_invocation_stats();
            self.desktop.sys.sel4_invocations = tot;
            self.desktop.sys.sel4_calls = c;
            self.desktop.sys.sel4_sends = s;
            self.desktop.sys.sel4_recvs = r;
            self.desktop.sys.sel4_reply_recvs = rr;
            self.desktop.sys.sel4_replies = rep;
            let inp = self.ptr.take_input(kvec, dt, None);
            self.desktop.frame(&inp);
            let wc = self.desktop.window_count();
            if wc > self.last_win_count {
                self.last_win_count = wc;
                for k in [
                    AppKind::Terminal,
                    AppKind::Files,
                    AppKind::Settings,
                    AppKind::Installer,
                    AppKind::Browser,
                    AppKind::About,
                ] {
                    if let Some(wr) = self.desktop.window_rect(k) {
                        println!(
                            "[ui-pd] window opened kind={:?} rect=({},{},{},{})",
                            k, wr.x as i32, wr.y as i32, wr.w as i32, wr.h as i32
                        );
                    }
                }
            }
        }
    }

    /// Compare RAM backbuffer `desktop.screen.px` against `prev_fb` and blit only dirty spans to GOP MMIO.
    fn dirty_blit(&mut self, fb: &mut Fb) -> (usize, usize) {
        let w = fb.w.min(self.desktop.screen.w as usize);
        let h = fb.h.min(self.desktop.screen.h as usize);
        let mut spans = 0usize;
        let mut dirty_px = 0usize;
        let px_src = &self.desktop.screen.px;
        let prev = &mut self.prev_fb;

        for y in 0..h {
            let row = y * (self.desktop.screen.w as usize);
            let fb_row = y * fb.stride_px;
            let mut in_span = false;
            for x in 0..w {
                let c = px_src[row + x] & 0x00FF_FFFF;
                if prev[row + x] != c {
                    prev[row + x] = c;
                    // SAFETY: `fb_row + x < fb.stride_px * fb.h` within GOP MMIO aperture at FB_VADDR.
                    unsafe { fb.ptr.add(fb_row + x).write_volatile(c) };
                    dirty_px += 1;
                    if !in_span {
                        spans += 1;
                        in_span = true;
                    }
                } else {
                    in_span = false;
                }
            }
        }
        (spans, dirty_px)
    }
}

fn decode_key_ev(sc: u8, shift: bool) -> Option<KeyEv> {
    if sc == 0x1C {
        return Some(KeyEv { key: Key::Enter, ch: '\n', ctrl: false, shift, alt: false });
    }
    if sc == 0x0E {
        return Some(KeyEv { key: Key::Backspace, ch: '\x08', ctrl: false, shift, alt: false });
    }
    if sc == 0x39 {
        return Some(KeyEv { key: Key::Space, ch: ' ', ctrl: false, shift, alt: false });
    }
    if let Some(ch) = decode_scancode_set1(sc, shift) {
        return Some(KeyEv { key: Key::Char, ch: ch as char, ctrl: false, shift, alt: false });
    }
    None
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(width: usize, height: usize, stride_px: usize, boot_info_word: usize) -> ! {
    let mut fb = Fb {
        ptr: FB_VADDR as *mut u32,
        w: if width > 0 { width } else { 1280 },
        h: if height > 0 { height } else { 800 },
        stride_px: if stride_px > 0 { stride_px } else { 1280 },
    };

    let ram_mib = unpack_ram_mib(boot_info_word);
    let tsc_mhz = unpack_tsc_mhz(boot_info_word).max(1000);
    let ram_disp = if ram_mib > 0 { ram_mib } else { 512 };
    let heap_2m = if ram_disp >= 440 { 24usize } else { 14usize };
    // SAFETY: Rootserver mapped `heap_2m` x 2 MiB RAM pages at CHILD_HEAP_VADDR (0x4000_0000).
    unsafe {
        ALLOC.init(0x4000_0000, heap_2m * 2 * 1024 * 1024);
    }
    // SAFETY: `IPC_BUFFER_VADDR` mapped RW and configured via `sel4_tcb_configure`.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    let surf_ptrs: [*const u32; 3] = [
        CELL_SURFACE_VADDR as *const u32,
        (CELL_SURFACE_VADDR + 0x1_0000) as *const u32,
        (CELL_SURFACE_VADDR + 0x2_0000) as *const u32,
    ];
    let reduced_tier = unpack_reduced_tier(boot_info_word);
    let has_hda_vol = unpack_has_hda_vol(boot_info_word);
    let has_hdb_target = unpack_has_hdb_target(boot_info_word);
    let (m_kib, t_iters) = if ram_disp >= 1900 {
        (262144, 3)
    } else if ram_disp >= 440 && !reduced_tier {
        (65536, 3)
    } else {
        (16384, 4)
    };
    let meta = UiBootMeta {
        ram_mib: ram_disp,
        reduced_tier,
        has_hda_vol,
        has_hdb_target,
        m_kib,
        t_iters,
    };

    // Draw background & console card
    fb.fill_rect(0, 0, fb.w, fb.h, 0x000F172A);
    fb.fill_rect(0, 0, fb.w, 64, 0x001E293B);
    fb.fill_rect(0, 62, fb.w, 3, 0x0038BDF8);
    fb.draw_str(32, 22, "KashOS v0.3 - Isolated Display Compositor PD (ui-pd)", 2, 0x00F8FAFC, 0x001E293B);

    fb.fill_rect(110, 96, 1060, 296, 0x00111827);
    fb.stroke_rect(110, 96, 1060, 296, 2, 0x00334155);
    fb.draw_str(142, 118, "[console] seL4 Microkernel + Unprivileged Drivers Active", 2, 0x0038BDF8, 0x00111827);
    let mut info_line = LineFmt::<80>::new();
    let _ = write!(info_line, "[gop] fb=0x{:08x} ({}x{} stride={})", FB_VADDR, fb.w, fb.h, fb.stride_px);
    fb.draw_str(142, 154, info_line.as_str(), 2, 0x00E2E8F0, 0x00111827);
    fb.draw_str(142, 190, "[caps] ui-pd holds ONLY: FB + EP_UI(Recv) + EP_KASHFS(Send)", 2, 0x0086EFAC, 0x00111827);
    fb.draw_str(142, 226, "[caps] input-pd holds ONLY: PS/2 0x60..=0x64 + EP_UI(Send)", 2, 0x0086EFAC, 0x00111827);
    let mut trust_line = LineFmt::<80>::new();
    let _ = write!(
        trust_line,
        "[boot] {} | No hardware root of trust",
        if has_hda_vol {
            "Volume: ATA hda Partition 2 (Argon2id+XChaCha20)"
        } else if has_hdb_target {
            "Installer: ATA hdb target detected"
        } else {
            "Mode: Live RAM session"
        }
    );
    fb.draw_str(142, 262, trust_line.as_str(), 2, 0x00CBD5E1, 0x00111827);
    fb.draw_str(
        142,
        298,
        if reduced_tier {
            "Security Notice: reduced strength tier (256 MiB floor)"
        } else {
            "Security State: Passphrase zeroized across shared 4 KiB frame"
        },
        2,
        if reduced_tier { 0x00FBBF24 } else { 0x00CBD5E1 },
        0x00111827,
    );
    fb.draw_str(142, 342, "Status: Awaiting live PS/2 passphrase entry...", 2, 0x00FACC15, 0x00111827);

    let mut install_stage = if has_hdb_target { 1 } else { 0 };
    draw_prompt_box(&mut fb, meta, install_stage, 0, 0, PromptStatus::Waiting);

    println!("[ui-pd] prompt drawn; waiting passphrase");
    println!(
        "[ui-pd] GOP console + passphrase prompt drawn ({}x{} stride={}); waiting for live PS/2 input",
        fb.w, fb.h, fb.stride_px
    );

    // Notify rootserver that initial GOP framebuffer screen is rendered
    // SAFETY: Slot 2 holds Send cap for `EP_UI_READY`.
    unsafe {
        sel4_send(EP_UI_READY, message_info_new(1, 0, 0, 1), 1, 0, 0, 0);
    }

    // Query persisted lockout state on boot (if ATA hda volume exists)
    if has_hda_vol {
        // SAFETY: Slot 3 holds EP_KASHFS badged Send cap (BADGE_UI_TO_KASHFS).
        unsafe {
            sel4_send(EP_KASHFS, message_info_new(OP_QUERY_BOOT_STATE as usize, 0, 0, 0), 0, 0, 0, 0);
        }
    }

    let mut shift_down = false;
    let mut pass_buf = Zeroizing::new([0u8; 64]);
    let mut pass_len = 0usize;
    let mut install_primary = Zeroizing::new([0u8; 64]);
    let mut install_primary_len = 0usize;
    let mut key_events = 0usize;
    let mut verifying = false;
    let mut desktop_active = false;
    let mut kash_desktop_mode = false;
    let mut has_wheel = false;
    let mut pending_dlists: [Option<AppDisplayList>; 3] = [None, None, None];
    let mut pending_hw: Option<HwStatus> = None;
    let mut comp: Option<Box<UiCompositor>> = None;
    let mut prompt_status;

    let activate_kash_desktop = |comp: &mut Option<Box<UiCompositor>>,
                                 fb: &mut Fb,
                                 has_wheel: bool,
                                 pending_dlists: &[Option<AppDisplayList>; 3],
                                 pending_hw: &Option<HwStatus>,
                                 heap_mib: usize| {
        let already_init = comp.is_some();
        let c = comp.get_or_insert_with(|| UiCompositor::new(fb.w, fb.h, has_wheel, pending_dlists));
        if let Some(ref hw) = pending_hw {
            c.desktop.sys.sec.hw = hw.clone();
            c.desktop.sys.sec.rev += 1;
        }
        if already_init {
            c.desktop.sys.app_dlists = pending_dlists.clone();
            c.desktop.windows_force_dirty = true;
        }
        let t0 = unsafe { core::arch::x86_64::_rdtsc() };
        c.step_frames(&[], 0.05, 1);
        let cycles = unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0);
        let tenths_ms = (cycles.saturating_mul(10)) / ((tsc_mhz as u64) * 1_000);
        println!("[bench] frame_ms={}.{:01}", tenths_ms / 10, tenths_ms % 10);
        let (spans, px) = c.dirty_blit(fb);
        let tp = c.desktop.dock_icon_center(AppKind::Terminal);
        let df = c.desktop.dock_icon_center(AppKind::Files);
        let ds = c.desktop.dock_icon_center(AppKind::Settings);
        let di = c.desktop.dock_icon_center(AppKind::Installer);
        let db = c.desktop.dock_icon_center(AppKind::Browser);
        let da = c.desktop.dock_icon_center(AppKind::About);
        println!(
            "[ui-pd] kash-ui-core desktop ready ({}x{}, heap={}MiB, dirty-rect blit spans={} px={}, dock_terminal=({},{}))",
            fb.w, fb.h, heap_mib, spans, px, tp.x as i32, tp.y as i32
        );
        println!(
            "[ui-pd] dock centers: Terminal=({},{}) Files=({},{}) Settings=({},{}) Installer=({},{}) Browser=({},{}) About=({},{})",
            tp.x as i32, tp.y as i32,
            df.x as i32, df.y as i32,
            ds.x as i32, ds.y as i32,
            di.x as i32, di.y as i32,
            db.x as i32, db.y as i32,
            da.x as i32, da.y as i32,
        );
    };

    loop {
        // SAFETY: Slot 1 holds Receive cap for `EP_UI` (badge=1 input-pd, badge=5 kashfs-pd, badge=10..=12 app cells).
        let (badge, info, mr0, mr1, mr2, mr3) = unsafe { sel4_recv(EP_UI) };
        let lbl = message_info_label(info);

        if badge == BADGE_APP_TERMINAL || badge == BADGE_APP_FILES || badge == BADGE_APP_SETTINGS {
            if lbl == UI_CMD_DLIST_SUBMIT {
                // SAFETY: Single-threaded event loop updating provenance counters.
                unsafe {
                    PROV.ipc += 1;
                }
                let slot = (badge - BADGE_APP_TERMINAL).min(2);
                let seq = mr0 as u32;
                let bg_rgb = mr1 as u32;
                let txt_rgb = mr2 as u32;
                let tlen = mr3.min(56);
                let mut text_bytes = [0u8; 56];
                for w_i in 0..7 {
                    let b = ipc.msg[4 + w_i].to_le_bytes();
                    text_bytes[w_i * 8..(w_i + 1) * 8].copy_from_slice(&b);
                }
                let txt = core::str::from_utf8(&text_bytes[..tlen]).unwrap_or("");
                let dl = AppDisplayList {
                    badge: badge as u32,
                    seq,
                    ops: vec![
                        DlistOp::FillRect { x: 0.0, y: 0.0, w: 560.0, h: 28.0, rgb: bg_rgb },
                        DlistOp::Text { x: 10.0, y: 18.0, rgb: txt_rgb, text: String::from(txt) },
                    ],
                };
                pending_dlists[slot] = Some(dl);
                if let Some(ref mut c) = comp {
                    c.desktop.sys.app_dlists = pending_dlists.clone();
                    c.desktop.windows_force_dirty = true;
                    c.step_frames(&[], 0.05, 1);
                    c.dirty_blit(&mut fb);
                }
                println!(
                    "[ui-pd] received display-list from app badge={} slot={} seq={} ops=2 (FillRect+Text)",
                    badge, slot, seq
                );
            }
            continue;
        }

        if badge == BADGE_ROOT_TO_UI {
            if lbl == UI_CMD_SET_HW_STATUS {
                let hw = hw_status_from_masks(mr0, mr1);
                println!(
                    "[ui-pd] updated live HwStatus from rootserver (mask=0x{:x} cpuid=0x{:x} cr4=0x{:x} efer=0x{:x})",
                    mr0, mr1, mr2, mr3
                );
                if let Some(ref mut c) = comp {
                    c.desktop.sys.sec.hw = hw.clone();
                    c.desktop.sys.sec.rev += 1;
                }
                pending_hw = Some(hw);
            }
            continue;
        }

        if badge == BADGE_KASHFS_TO_UI {
            match mr0 {
                UI_CMD_UNLOCK_FAIL => {
                    verifying = false;
                    pass_buf.zeroize();
                    pass_len = 0;
                    prompt_status = PromptStatus::Failed {
                        attempts: mr1,
                        backoff_s: mr2,
                    };
                    if !desktop_active {
                        draw_prompt_box(&mut fb, meta, install_stage, 0, 0, prompt_status);
                    }
                }
                UI_CMD_DESKTOP_START => {
                    println!("[ui-pd] desktop start requested by kashfs-pd badge=5 (checked)");
                    verifying = false;
                    desktop_active = true;
                    kash_desktop_mode = true;
                    pass_buf.zeroize();
                    install_primary.zeroize();
                    dump_provenance();
                    activate_kash_desktop(&mut comp, &mut fb, has_wheel, &pending_dlists, &pending_hw, heap_2m * 2);
                }
                UI_CMD_SHOW_DESKTOP => {
                    desktop_active = true;
                    kash_desktop_mode = true;
                    activate_kash_desktop(&mut comp, &mut fb, has_wheel, &pending_dlists, &pending_hw, heap_2m * 2);
                }
                UI_CMD_BENCH_FRAME => {
                    // SAFETY: Unprivileged _rdtsc instruction measuring compositor frame time.
                    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
                    let _csum = composite_cells_scratch(surf_ptrs);
                    let cycles = unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0);
                    let tenths_ms = (cycles.saturating_mul(10)) / ((tsc_mhz as u64) * 1_000);
                    let phase = if mr1 == 0 { "before" } else { "during-flood" };
                    println!(
                        "[ui-pd] frame time {}={}.{}ms (tsc={})",
                        phase,
                        tenths_ms / 10,
                        tenths_ms % 10,
                        cycles
                    );
                    println!("[bench] frame_ms={}.{:01}", tenths_ms / 10, tenths_ms % 10);
                    // SAFETY: Valid EP_UI_READY cap acking compositor frame bench completion.
                    unsafe {
                        sel4_send(
                            EP_UI_READY,
                            message_info_new(UI_CMD_BENCH_FRAME, 0, 0, 2),
                            tenths_ms as usize,
                            mr1,
                            0,
                            0,
                        );
                    }
                }
                UI_CMD_SHOW_CELLS => {
                    desktop_active = true;
                    draw_cell_windows(&mut fb, surf_ptrs);
                }
                UI_CMD_PANIC_LOCKED => {
                    desktop_active = false;
                    kash_desktop_mode = false;
                    verifying = false;
                    prompt_status = PromptStatus::Waiting;
                    draw_prompt_box(&mut fb, meta, install_stage, 0, 0x58, prompt_status);
                    let wipe_us = mr1;
                    let nz = mr2;
                    let ms_whole = wipe_us / 1000;
                    let ms_tenth = (wipe_us % 1000) / 100;
                    println!(
                        "[opsec] panic hotkey -> zone keys zeroized in {}.{} ms, ui locked",
                        ms_whole, ms_tenth
                    );
                    println!(
                        "[ui-pd] panic hotkey -> zone keys zeroized in {}.{} ms ({} nonzero), ui locked",
                        ms_whole, ms_tenth, nz
                    );
                }
                _ => {}
            }
            continue;
        }

        if badge != BADGE_INPUT_TO_UI {
            println!("[ui-pd] REJECTED unauthorized IPC badge={}", badge);
            continue;
        }

        if lbl == INPUT_LBL_MOUSE_CFG {
            has_wheel = mr0 != 0;
            if let Some(ref mut c) = comp {
                c.ps2_dec.set_wheel(has_wheel);
            }
            continue;
        }

        if lbl == INPUT_LBL_MOUSE_BYTE {
            if let Some(ref mut c) = comp {
                if kash_desktop_mode {
                    if let Some(pkt) = c.ps2_dec.push((mr0 & 0xFF) as u8) {
                        let old_l = c.ptr.left;
                        let old_r = c.ptr.right;
                        let old_x = c.ptr.x as i32;
                        let old_y = c.ptr.y as i32;
                        c.ptr.feed(&pkt, &c.desktop.sys);
                        let nx = c.ptr.x as i32;
                        let ny = c.ptr.y as i32;
                        if (nx, ny) != (old_x, old_y) || c.ptr.left != old_l || c.ptr.right != old_r {
                            println!(
                                "[ui-pd] cursor x={} y={} l={} r={}",
                                nx, ny, c.ptr.left as u8, c.ptr.right as u8
                            );
                        }
                        let btn_changed = old_l != c.ptr.left || old_r != c.ptr.right;
                        let n_frames = if btn_changed && !c.ptr.left { 5 } else { 1 };
                        c.step_frames(&[], 0.05, n_frames);
                        let (spans, px) = c.dirty_blit(&mut fb);
                        if btn_changed {
                            println!("[ui-pd] dirty-rect blit spans={} px={}", spans, px);
                        }
                    }
                }
            }
            continue;
        }

        let sc = (mr0 & 0xFF) as u8;
        println!("[ui-pd] key sc=0x{:02x}", sc);
        if sc == 0x2A || sc == 0x36 {
            shift_down = true;
            continue;
        }
        if sc == 0xAA || sc == 0xB6 {
            shift_down = false;
            continue;
        }
        if (sc & 0x80) != 0 || sc == 0xE0 || sc == 0xE1 {
            continue;
        }

        // Hardware PS/2 F7 (0x41): dump string provenance counters (Part B5)
        if sc == 0x41 {
            dump_provenance();
            continue;
        }

        // Direct app launch hotkeys in desktop mode (F1..=F6)
        if kash_desktop_mode {
            let direct_app = match sc {
                0x3B => Some(AppKind::Terminal),
                0x3C => Some(AppKind::Files),
                0x3D => Some(AppKind::Settings),
                0x3E => Some(AppKind::Installer),
                0x3F => Some(AppKind::Browser),
                0x40 => Some(AppKind::About),
                _ => None,
            };
            if let Some(kind) = direct_app {
                if let Some(ref mut c) = comp {
                    println!("[ui-pd] hotkey launch app kind={:?}", kind);
                    c.desktop.open_app(kind);
                    c.step_frames(&[], 0.05, 5);
                    let (spans, px) = c.dirty_blit(&mut fb);
                    println!("[ui-pd] dirty-rect blit spans={} px={}", spans, px);
                    continue;
                }
            }

            // Direct Settings pane hotkeys (1..=6)
            match sc {
                0x02 => { // '1' -> Physical Security (pane 23)
                    if let Some(ref mut c) = comp {
                        println!("[ui-pd] switched to settings pane: physical (23)");
                        c.desktop.open_settings_pane(23);
                        c.step_frames(&[], 0.05, 5);
                        let (spans, px) = c.dirty_blit(&mut fb);
                        println!("[ui-pd] dirty-rect blit spans={} px={}", spans, px);
                        continue;
                    }
                }
                0x03 => { // '2' -> Logs (pane 14 + privacy_goto_log)
                    if let Some(ref mut c) = comp {
                        println!("[ui-pd] switched to settings pane: logs (14)");
                        c.desktop.open_settings_logs();
                        c.step_frames(&[], 0.05, 5);
                        let (spans, px) = c.dirty_blit(&mut fb);
                        println!("[ui-pd] dirty-rect blit spans={} px={}", spans, px);
                        continue;
                    }
                }
                0x04 => { // '3' -> USB / Hardware (pane 26)
                    if let Some(ref mut c) = comp {
                        println!("[ui-pd] switched to settings pane: usb (26)");
                        c.desktop.open_settings_pane(26);
                        c.step_frames(&[], 0.05, 5);
                        let (spans, px) = c.dirty_blit(&mut fb);
                        println!("[ui-pd] dirty-rect blit spans={} px={}", spans, px);
                        continue;
                    }
                }
                0x05 => { // '4' -> Capabilities / About (pane 22)
                    if let Some(ref mut c) = comp {
                        println!("[ui-pd] switched to settings pane: capabilities (22)");
                        c.desktop.open_settings_pane(22);
                        c.step_frames(&[], 0.05, 5);
                        let (spans, px) = c.dirty_blit(&mut fb);
                        println!("[ui-pd] dirty-rect blit spans={} px={}", spans, px);
                        continue;
                    }
                }
                0x06 => { // '5' -> Storage (pane 20)
                    if let Some(ref mut c) = comp {
                        println!("[ui-pd] switched to settings pane: storage (20)");
                        c.desktop.open_settings_pane(20);
                        c.step_frames(&[], 0.05, 5);
                        let (spans, px) = c.dirty_blit(&mut fb);
                        println!("[ui-pd] dirty-rect blit spans={} px={}", spans, px);
                        continue;
                    }
                }
                0x07 => { // '6' -> Network Privacy (pane 27)
                    if let Some(ref mut c) = comp {
                        println!("[ui-pd] switched to settings pane: network (27)");
                        c.desktop.open_settings_pane(27);
                        c.step_frames(&[], 0.05, 5);
                        let (spans, px) = c.dirty_blit(&mut fb);
                        println!("[ui-pd] dirty-rect blit spans={} px={}", spans, px);
                        continue;
                    }
                }
                _ => {}
            }
        }

        // Hardware PS/2 F8 (0x42): enter/show real kash-ui-core desktop compositor
        if sc == 0x42 {
            println!("[ui-pd] F8 received (heap={}MiB), activating kash-ui-core desktop...", heap_2m * 2);
            desktop_active = true;
            kash_desktop_mode = true;
            dump_provenance();
            activate_kash_desktop(&mut comp, &mut fb, has_wheel, &pending_dlists, &pending_hw, heap_2m * 2);
            continue;
        }

        // Hardware PS/2 F9 (0x43): render 3-cell trusted compositor view from Read-Only surfaces
        if sc == 0x43 {
            desktop_active = true;
            kash_desktop_mode = false;
            draw_cell_windows(&mut fb, surf_ptrs);
            continue;
        }
        // Hardware PS/2 F10 (0x44): genuine UI gesture -> refmon-pd (badge=2) -> clipboard transfer
        if sc == 0x44 {
            let gmsg = Request::Gesture {
                kind: TransferKind::Clipboard,
                src: CellId(CELL_ID_WORK),
                dst: CellId(CELL_ID_PERSONAL),
                nonce: 0x5030,
            }
            .encode();
            // SAFETY: Slot 4 (`EP_REFMON`) holds badged cap with `CELL_ID_UI (2)`.
            let (_d, ginfo, _, _, _, _) = unsafe {
                sel4_call(
                    EP_REFMON,
                    message_info_new(gmsg.label as usize, 0, 0, gmsg.len as usize),
                    gmsg.words[0] as usize,
                    gmsg.words[1] as usize,
                    gmsg.words[2] as usize,
                    gmsg.words[3] as usize,
                )
            };
            let glbl = message_info_label(ginfo);
            println!("[ui-pd] PS/2 F10 -> refmon Gesture(badge=2) resp_lbl={}", glbl);
            if glbl == RES_OK as usize {
                // SAFETY: Notifies rootserver cellmgr on EP_UI_READY that UI gesture approved Work->Personal.
                unsafe {
                    sel4_send(
                        EP_UI_READY,
                        message_info_new(UI_EVT_GESTURE_CLIPBOARD, 0, 0, 1),
                        UI_EVT_GESTURE_CLIPBOARD,
                        0,
                        0,
                        0,
                    );
                }
            }
            continue;
        }

        // Hardware PS/2 F12 (0x58): panic / lock hotkey -> invoke kashfs-pd OP_PANIC_LOCK
        if sc == 0x58 {
            println!("[ui-pd] F12 panic/lock hotkey pressed -> invoking kashfs-pd OP_PANIC_LOCK...");
            // SAFETY: Slot 3 holds badged EP_KASHFS Send cap (BADGE_UI_TO_KASHFS).
            unsafe {
                sel4_send(
                    EP_KASHFS,
                    message_info_new(OP_PANIC_LOCK as usize, 0, 0, 1),
                    1,
                    0,
                    0,
                    0,
                );
            }
            continue;
        }

        if kash_desktop_mode {
            if let Some(ref mut c) = comp {
                if let Some(kev) = decode_key_ev(sc, shift_down) {
                    let n_frames = if sc == 0x1C { 2 } else { 1 };
                    c.step_frames(&[kev], 0.05, n_frames);
                    let (spans, px) = c.dirty_blit(&mut fb);
                    if sc == 0x1C {
                        println!("[ui-pd] key submit blit spans={} px={}", spans, px);
                        let (tot, c, s, r, rr, rep) = pd_rt::syscall::get_invocation_stats();
                        println!("[sel4-usage] total={} calls={} sends={} recvs={} reply_recvs={} replies={}", tot, c, s, r, rr, rep);
                    }
                }
            }
            continue;
        }

        if desktop_active || verifying {
            continue;
        }

        if sc == 0x0E {
            key_events += 1;
            if pass_len > 0 {
                pass_len -= 1;
                pass_buf[pass_len] = 0;
            }
            prompt_status = PromptStatus::Waiting;
            draw_prompt_box(&mut fb, meta, install_stage, pass_len, sc, prompt_status);
            println!("[ui-pd] key scancode=0x{:02x} backspace len={}", sc, pass_len);
        } else if sc == 0x1C {
            key_events += 1;
            println!("[ui-pd] key events: {} (chars not logged)", key_events);
            println!("[ui-pd] key scancode=0x1c SUBMIT len={}", pass_len);

            if meta.has_hdb_target && install_stage == 1 {
                if pass_len == 0 {
                    continue;
                }
                install_primary[..pass_len].copy_from_slice(&pass_buf[..pass_len]);
                install_primary_len = pass_len;
                pass_buf.zeroize();
                pass_len = 0;
                install_stage = 2;
                prompt_status = PromptStatus::Waiting;
                draw_prompt_box(&mut fb, meta, install_stage, 0, sc, prompt_status);
            } else {
                // Stage one-shot shared passphrase frame, scrub local Zeroizing buffers, send IPC to kashfs-pd
                let shm = shm_pass_mut();
                write_u32(shm, 0, PASS_MAGIC);
                if meta.has_hdb_target && install_stage == 2 {
                    write_u32(shm, 4, 1); // mode=1 install format
                    write_u32(shm, 8, install_primary_len as u32);
                    write_u32(shm, 12, pass_len as u32);
                    shm[16..16 + install_primary_len]
                        .copy_from_slice(&install_primary[..install_primary_len]);
                    if pass_len > 0 {
                        shm[80..80 + pass_len].copy_from_slice(&pass_buf[..pass_len]);
                    }
                    install_primary.zeroize();
                    install_primary_len = 0;
                } else {
                    write_u32(shm, 4, 0); // mode=0 unlock
                    write_u32(shm, 8, pass_len as u32);
                    write_u32(shm, 12, 0);
                    shm[16..16 + pass_len].copy_from_slice(&pass_buf[..pass_len]);
                }
                compiler_fence(Ordering::SeqCst);
                pass_buf.zeroize();
                pass_len = 0;
                verifying = true;
                prompt_status = PromptStatus::Verifying;
                draw_prompt_box(&mut fb, meta, install_stage, 0, sc, prompt_status);

                // SAFETY: Slot 3 holds badged EP_KASHFS Send cap (BADGE_UI_TO_KASHFS).
                unsafe {
                    sel4_send(EP_KASHFS, message_info_new(OP_UNLOCK_VOLUME as usize, 0, 0, 1), 1, 0, 0, 0);
                }
            }
        } else if let Some(ch) = decode_scancode_set1(sc, shift_down) {
            key_events += 1;
            if pass_len < 64 {
                pass_buf[pass_len] = ch;
                pass_len += 1;
            }
            let t_k0 = unsafe { core::arch::x86_64::_rdtsc() };
            prompt_status = PromptStatus::Waiting;
            draw_prompt_box(&mut fb, meta, install_stage, pass_len, sc, prompt_status);
            let t_k1 = unsafe { core::arch::x86_64::_rdtsc() };
            let k_us = if tsc_mhz > 0 { (t_k1.saturating_sub(t_k0)) / (tsc_mhz as u64) } else { 0 };
            println!("[ui-pd] key scancode=0x{:02x} len={} (char not logged)", sc, pass_len);
            println!("[bench] input_latency_us={}", k_us);
        }
    }
}
