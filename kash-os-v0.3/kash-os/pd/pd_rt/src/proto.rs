//! Shared wire opcodes and badge/slot constants for KashOS IPC domains.

pub const BADGE_REFMON_TO_POLICY: usize = 0xAA01;
pub const BADGE_REFMON_TO_KASHFS: usize = 0xAA02;

pub const CELL_ID_UI: u8 = 2;
pub const CELL_ID_PERSONAL: u8 = 3;
pub const CELL_ID_WORK: u8 = 4;
pub const CELL_ID_UNTRUSTED: u8 = 6;
pub const ACTOR_TRUSTED_UI: usize = 0xFE;

/// Standard `kash-abi` labels.
pub const OP_PING: u32 = 0x0001;
pub const OP_STATUS: u32 = 0x0002;
pub const OP_LIFECYCLE: u32 = 0x0010;
pub const OP_TRANSFER: u32 = 0x0020;
pub const OP_GESTURE: u32 = 0x0030;

/// Extended refmon <-> policy / kashfs / transfer IPC labels.
pub const OP_AUDIT_INFO: u32 = 0x0100;
pub const OP_KFS_SETUP: u32 = 0x0101;
pub const OP_KFS_PUT: u32 = 0x0102;
pub const OP_KFS_GET: u32 = 0x0103;
pub const OP_RECV_TRANSFER: u32 = 0x0104;
pub const OP_KFS_SCAN_RAW: u32 = 0x0105;
pub const OP_LOG_READ: u32 = 0x0106;
pub const OP_BLOCK_READ: u32 = 0x0107;
pub const OP_KFS_USER_SELFTEST: u32 = 0x0108;
pub const OP_POLICY_BOOT_CELLS: u32 = 0x0200;
pub const OP_POLICY_SET_PERM: u32 = 0x0210;
pub const OP_POLICY_CHECK_PERM: u32 = 0x0211;
pub const OP_POLICY_SUDO_AUTH: u32 = 0x0212;
pub const OP_POLICY_SUDO_CHECK: u32 = 0x0213;

pub const PERM_ID_NETWORK: usize = 0;
pub const PERM_ID_CAMERA: usize = 1;
pub const PERM_ID_MICROPHONE: usize = 2;
pub const PERM_ID_SENSORS: usize = 3;
pub const PERM_ID_STORAGE: usize = 4;
pub const PERM_ID_CLIPBOARD: usize = 5;

pub const PERM_STATE_DENY: usize = 0;
pub const PERM_STATE_ASK: usize = 1;
pub const PERM_STATE_ALLOW: usize = 2;

/// Canonical response labels matching `kash-abi`.
pub const RES_OK: u32 = 0;
pub const RES_STATUS: u32 = 1;
pub const RES_DENIED: u32 = 2;

/// Cell coordinator steps (`rootserver <-> cell_pd` over `EP_COORD`).
pub const CMD_DONE: usize = 0;
pub const CMD_PING: usize = 1;
pub const CMD_TRY_LIFECYCLE_STOP: usize = 2;
pub const CMD_SEND_MALFORMED: usize = 3;
pub const CMD_TRY_GESTURE: usize = 4;
pub const CMD_TRY_TRANSFER: usize = 5;
pub const CMD_RECV_TRANSFER: usize = 6;
pub const CMD_KFS_SETUP: usize = 7;
pub const CMD_KFS_PUT: usize = 8;
pub const CMD_KFS_GET: usize = 9;
pub const CMD_KFS_SCAN_RAW: usize = 10;
pub const CMD_QUERY_AUDIT: usize = 11;
pub const CMD_HOSTILE_TEST: usize = 12;

// ---------------------------------------------------------------------------
// P1 Block Storage IPC Protocol (storage-pd <-> installer-pd / kashfs-pd / supervisor)
// ---------------------------------------------------------------------------

pub const BADGE_STORAGE_INSTALLER: usize = 0xB001;
pub const BADGE_STORAGE_KASHFS: usize = 0xB002;
pub const BADGE_STORAGE_SUPERVISOR: usize = 0xB0FF;

pub const BLK_MAGIC: u32 = 0x4B42_4C4B; // "KBLK"
pub const BLK_DATA_OFFSET: usize = 64;
pub const BLK_MAX_SECTORS_PER_IPC: usize = 7; // 7 * 512 = 3584 bytes (fits inside 4096 - 64)

pub const BLK_OP_IDENTIFY: u32 = 1;
pub const BLK_OP_READ: u32 = 2;
pub const BLK_OP_WRITE: u32 = 3;
pub const BLK_OP_FLUSH: u32 = 4;
pub const BLK_OP_INFO: u32 = 5;
pub const BLK_OP_PING: u32 = 6;
pub const BLK_OP_TEST_FAULT: u32 = 7;
pub const BLK_OP_STATS: u32 = 8;
pub const BLK_OP_TEST_JOURNAL: u32 = 9;
pub const BLK_OP_TRIM: u32 = 10;
pub const BLK_OP_SANITIZE: u32 = 11;

pub const BLK_STATUS_OK: u32 = 0;
pub const BLK_STATUS_ERR_IO: u32 = 1;
pub const BLK_STATUS_ERR_DENIED: u32 = 2;
pub const BLK_STATUS_ERR_MALFORMED: u32 = 3;
pub const BLK_STATUS_ERR_NO_DEVICE: u32 = 4;

// ---------------------------------------------------------------------------
// P1 Network Driver IPC Protocol (net-pd <-> gateway-pd / supervisor)
// ---------------------------------------------------------------------------

pub const BADGE_GW_TO_NET: usize = 0xC001;
pub const BADGE_NET_SUPERVISOR: usize = 0xC0FF;

pub const NET_MAGIC: u32 = 0x4B4E_4554; // "KNET"
pub const NET_DATA_OFFSET: usize = 64;
pub const NET_MAX_FRAME_LEN: usize = 2048;

pub const NET_OP_TX_FRAME: u32 = 1;
pub const NET_OP_POLL_RX: u32 = 2;
pub const NET_OP_INIT_NIC: u32 = 3;
pub const NET_OP_GET_STATS: u32 = 4;
pub const NET_OP_PROBE: u32 = 5;
pub const NET_OP_PING: u32 = 6;
pub const NET_OP_TEST_FAULT: u32 = 7;

pub const NET_STATUS_OK: u32 = 0;
pub const NET_STATUS_NO_RX: u32 = 1;
pub const NET_STATUS_DENIED: u32 = 2;
pub const NET_STATUS_NO_NIC: u32 = 3;
pub const NET_STATUS_ERR_IO: u32 = 4;
pub const NET_STATUS_UNCONFIGURED: u32 = 5;

// ---------------------------------------------------------------------------
// P2 Unified Connected Boot Protocol (input-pd -> ui-pd -> kashfs-pd / installer-pd)
// ---------------------------------------------------------------------------

pub const BADGE_INPUT_TO_UI: usize = 1;
pub const BADGE_KASHFS_TO_UI: usize = 5;
pub const BADGE_UI_TO_KASHFS: usize = 0xAA03;

pub const PASS_FRAME_VADDR: usize = 0x3500_0000;
pub const PASS_MAGIC: u32 = 0x4B50_5744; // "KPWD"

/// Opcodes on `EP_UI` (`ui-pd` Receive cap):
/// - badge == 1 (`BADGE_INPUT_TO_UI`): mr0 = scancode
/// - badge == 5 (`BADGE_KASHFS_TO_UI`): mr0 = subcmd (`UI_CMD_*`), mr1/mr2 = args
pub const UI_MSG_INPUT_KEY: usize = 1;
pub const UI_MSG_CONTROL: usize = 2;

pub const UI_CMD_UNLOCK_FAIL: usize = 1; // mr1 = attempts, mr2 = backoff_s
pub const UI_CMD_DESKTOP_START: usize = 2; // mr1 = m_kib, mr2 = elapsed_tenths
pub const UI_CMD_PROMPT_INSTALL: usize = 3; // mr1 = stage (1=pass, 2=duress)
pub const UI_CMD_INSTALL_DONE: usize = 4; // mr1 = ok (1/0)

/// Opcodes sent from `ui-pd` (`BADGE_UI_TO_KASHFS = 0xAA03`) -> `EP_KASHFS`:
pub const OP_UNLOCK_VOLUME: u32 = 0x0110;
pub const OP_QUERY_BOOT_STATE: u32 = 0x0111;
pub const OP_PANIC_LOCK: u32 = 0x0112;
pub const OP_SCRUB_SLOTS: u32 = 0x0113;
pub const UI_CMD_SLOTS_SCRUBBED: usize = 14;

/// Persistent unlock throttle sector inside GPT unused alignment gap (LBA 34..2047).
pub const THROTTLE_LBA: u64 = 2040;
pub const KASHFS_PART_START_LBA: u64 = 262144;
/// Lazy signed `.kapp` bundle pack (`KAPPPAK1`) stored in ESP tail for on-demand ATA loading (Q3).
pub const KAPP_PAK_LBA: u64 = 200_000;
pub const KAPP_PAK_MAGIC: &[u8; 8] = b"KAPPPAK1";

/// Pack boot telemetry word into `ui-pd` / `kashfs-pd` startup registers (`arg_rcx` / `arg_rsi`).
pub const fn ui_heap_pages(ram_mib: usize) -> (usize, usize) {
    if ram_mib <= 96 {
        (0, 1280) // 5.0 MiB 4K pages (64–96 MiB low-RAM tier)
    } else if ram_mib <= 160 {
        (5, 0) // 10.0 MiB 2M pages (smooth 100–160 MiB desktop tier)
    } else if ram_mib <= 256 {
        (6, 0) // 12 MiB 2M pages
    } else if ram_mib <= 512 {
        (36, 0) // 72 MiB 2M pages (multiple concurrent 920x640 windows + glass/shadow layers)
    } else {
        (48, 0) // 96 MiB 2M pages (supports up to 2560x1600 scaling + all 9 apps open)
    }
}

pub const fn ui_heap_bytes_for_mib(ram_mib: usize) -> usize {
    let (p2m, p4k) = ui_heap_pages(ram_mib);
    p2m * 2 * 1024 * 1024 + p4k * 4096
}

pub const fn ui_heap_pages_for(ram_mib: usize, fb_w: usize, fb_h: usize) -> (usize, usize) {
    let (base_2m, base_4k) = ui_heap_pages(ram_mib);
    let ram_eff = if ram_mib > 0 { ram_mib } else { 1024 };
    if ram_eff >= 384 {
        let px = fb_w.saturating_mul(fb_h);
        if px >= 3_000_000 {
            return (if base_2m > 72 { base_2m } else { 72 }, 0);
        } else if px >= 1_800_000 {
            return (if base_2m > 44 { base_2m } else { 44 }, 0);
        }
    }
    (base_2m, base_4k)
}

pub const fn ui_heap_bytes_for(ram_mib: usize, fb_w: usize, fb_h: usize) -> usize {
    let (p2m, p4k) = ui_heap_pages_for(ram_mib, fb_w, fb_h);
    p2m * 2 * 1024 * 1024 + p4k * 4096
}

pub const fn kashfs_heap_pages(ram_mib: usize) -> (usize, usize) {
    if ram_mib <= 96 {
        (0, 384) // 1.5 MiB 4K pages
    } else {
        (1, 0) // 2.0 MiB 2M page
    }
}

pub const fn pack_boot_info_word(
    ram_mib: usize,
    tsc_mhz: usize,
    reduced: bool,
    has_hda_vol: bool,
    has_hdb_target: bool,
) -> usize {
    (ram_mib & 0xFFFF)
        | ((tsc_mhz & 0xFFFF) << 16)
        | ((reduced as usize) << 32)
        | ((has_hda_vol as usize) << 33)
        | ((has_hdb_target as usize) << 34)
}

pub const fn unpack_ram_mib(w: usize) -> usize {
    w & 0xFFFF
}

pub const fn unpack_tsc_mhz(w: usize) -> usize {
    (w >> 16) & 0xFFFF
}

pub const fn unpack_reduced_tier(w: usize) -> bool {
    ((w >> 32) & 1) != 0
}

pub const fn unpack_has_hda_vol(w: usize) -> bool {
    ((w >> 33) & 1) != 0
}

pub const fn unpack_has_hdb_target(w: usize) -> bool {
    ((w >> 34) & 1) != 0
}

// ---------------------------------------------------------------------------
// P5 Network & Per-Cell Tunnel IPC (cells -> gateway-pd -> net-pd)
// ---------------------------------------------------------------------------

pub const BADGE_SUP_TO_GW: usize = 0xAA10;
pub const BADGE_CELL_WORK_NET: usize = 0xC003;
pub const BADGE_CELL_UNTRUSTED_NET: usize = 0xC004;

pub const GW_OP_M7_RUN: usize = 1;
pub const GW_OP_P5_TUNNEL_INIT: usize = 2;
pub const GW_OP_ALLOW_CELL: usize = 3;
pub const GW_OP_CELL_DNS: usize = 4;
pub const GW_OP_CELL_HTTP_GET: usize = 5;
pub const GW_OP_NET_MAC_TEST: usize = 6;
pub const GW_OP_KS_PREPARE: usize = 7;
pub const GW_OP_TRY_TX_AFTER_KS: usize = 8;
pub const GW_OP_SET_PEER_CFG: usize = 9;
pub const GW_OP_GET_PEER_STATUS: usize = 10;
pub const GW_PEER_CFG_MAGIC: u32 = 0x5047_574B; // "KWGP" LE

pub const CMD_CELL_DNS: usize = 20;
pub const CMD_CELL_HTTP_GET: usize = 21;
pub const CMD_CELL_TRY_ALLOW_SELF: usize = 22;

pub const SLOT_CELL_GW: usize = 3;

// ---------------------------------------------------------------------------
// P3 / M8 Real Cells: Quotas, Surfaces, Disposable Amnesia & Live UI Gesture
// ---------------------------------------------------------------------------

pub const CELL_SURFACE_VADDR: usize = 0x3600_0000;
pub const CELL_ID_DISPOSABLE: u8 = 7;
pub const CELL_SURF_W: usize = 128;
pub const CELL_SURF_H: usize = 64;
pub const CELL_SURF_PAGES: usize = 8; // 128 * 64 * 4 = 32768 B (8 x 4 KiB)

pub const SLOT_CELL_ALLOC: usize = 4;
pub const OP_CELL_ALLOC_2M: usize = 0x0130;

pub const UI_CMD_BENCH_FRAME: usize = 5;
pub const UI_CMD_SHOW_CELLS: usize = 6;
pub const UI_EVT_GESTURE_CLIPBOARD: usize = 7;

pub const CMD_CELL_ALLOC_FLOOD: usize = 30;
pub const CMD_CELL_DRAW_SURFACE: usize = 31;
pub const CMD_CELL_TOUCH_DISP: usize = 32;

pub const OP_KFS_DISP_WRITE: u32 = 0x0046;
pub const OP_KFS_DISP_WIPE: u32 = 0x0047;

// ---------------------------------------------------------------------------
// P4 Real kash-ui-core Desktop Compositor, PS/2 Mouse & Display-List App Cells
// ---------------------------------------------------------------------------

pub const INPUT_LBL_KEY: usize = 1;
pub const INPUT_LBL_MOUSE_BYTE: usize = 2;
pub const INPUT_LBL_MOUSE_CFG: usize = 3;
pub const INPUT_LBL_USB_KEY: usize = 4;
pub const INPUT_LBL_USB_REL: usize = 5;
pub const INPUT_LBL_USB_ABS: usize = 6;
pub const INPUT_LBL_MOUSE_BATCH: usize = 7;
pub const INPUT_LBL_RING_WAKE: usize = 14;
pub const INPUT_LBL_FRAME_TICK: usize = 15;

pub const INPUT_RING_VADDR: usize = 0x3502_0000;
pub const INPUT_RING_MAGIC: u32 = 0x494E_5052; // "INPR"
pub const PS2_RING_CAP: usize = 128;
pub const USB_RING_CAP: usize = 120;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InputRingSlot {
    pub w0: u64,
    pub w1: u64,
}

#[repr(C)]
pub struct SharedInputPage {
    pub magic: core::sync::atomic::AtomicU32,
    pub ps2_head: core::sync::atomic::AtomicU32,
    pub ps2_tail: core::sync::atomic::AtomicU32,
    pub ps2_cfg_wheel: core::sync::atomic::AtomicU32,
    pub usb_head: core::sync::atomic::AtomicU32,
    pub usb_tail: core::sync::atomic::AtomicU32,
    pub _pad: [u32; 6],
    pub ps2_slots: [InputRingSlot; PS2_RING_CAP],
    pub usb_slots: [InputRingSlot; USB_RING_CAP],
}

impl SharedInputPage {
    /// Push a PS/2 event from `input-pd` into the lock-free ring.
    pub fn push_ps2(&self, w0: u64, w1: u64) -> bool {
        use core::sync::atomic::Ordering;
        let tail = self.ps2_tail.load(Ordering::Relaxed);
        let head = self.ps2_head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= PS2_RING_CAP as u32 {
            return false;
        }
        let idx = (tail as usize) % PS2_RING_CAP;
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        unsafe {
            let ptr = self.ps2_slots.as_ptr().add(idx) as *mut InputRingSlot;
            ptr.write_volatile(InputRingSlot { w0, w1 });
        }
        self.ps2_tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Pop a PS/2 event in `ui-pd`.
    pub fn pop_ps2(&self) -> Option<(u64, u64)> {
        use core::sync::atomic::Ordering;
        let head = self.ps2_head.load(Ordering::Relaxed);
        let tail = self.ps2_tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head as usize) % PS2_RING_CAP;
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        let slot = unsafe {
            let ptr = self.ps2_slots.as_ptr().add(idx);
            ptr.read_volatile()
        };
        self.ps2_head.store(head.wrapping_add(1), Ordering::Release);
        Some((slot.w0, slot.w1))
    }

    /// Push a USB HID event from `usb-pd` into the lock-free ring.
    pub fn push_usb(&self, w0: u64, w1: u64) -> bool {
        use core::sync::atomic::Ordering;
        let tail = self.usb_tail.load(Ordering::Relaxed);
        let head = self.usb_head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= USB_RING_CAP as u32 {
            return false;
        }
        let idx = (tail as usize) % USB_RING_CAP;
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        unsafe {
            let ptr = self.usb_slots.as_ptr().add(idx) as *mut InputRingSlot;
            ptr.write_volatile(InputRingSlot { w0, w1 });
        }
        self.usb_tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Pop a USB HID event in `ui-pd`.
    pub fn pop_usb(&self) -> Option<(u64, u64)> {
        use core::sync::atomic::Ordering;
        let head = self.usb_head.load(Ordering::Relaxed);
        let tail = self.usb_tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head as usize) % USB_RING_CAP;
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        let slot = unsafe {
            let ptr = self.usb_slots.as_ptr().add(idx);
            ptr.read_volatile()
        };
        self.usb_head.store(head.wrapping_add(1), Ordering::Release);
        Some((slot.w0, slot.w1))
    }
}

pub const UI_CMD_USB_HID_INFO: usize = 13;
pub const TELEMETRY_VADDR: usize = 0x3501_0000;
pub const TELEMETRY_MAGIC: u32 = 0x4B54_454C; // "KTEL"

pub const TEL_HW_IOMMU: u32 = 1 << 0;
pub const TEL_HW_TPM: u32 = 1 << 1;
pub const TEL_HW_VTX: u32 = 1 << 2;
pub const TEL_HW_SVM: u32 = 1 << 3;
pub const TEL_HW_AESNI: u32 = 1 << 4;
pub const TEL_HW_RDRAND: u32 = 1 << 5;
pub const TEL_HW_APIC: u32 = 1 << 6;
pub const TEL_HW_SECBOOT: u32 = 1 << 7;
pub const TEL_HW_AUDIO: u32 = 1 << 8;
pub const TEL_HW_BT: u32 = 1 << 9;
pub const TEL_HW_WIFI: u32 = 1 << 10;
pub const TEL_HW_AHCI: u32 = 1 << 11;
pub const TEL_HW_E1000: u32 = 1 << 12;
pub const TEL_HW_XHCI: u32 = 1 << 13;
pub const TEL_HW_PS2_KBD: u32 = 1 << 14;
pub const TEL_HW_PS2_MOUSE: u32 = 1 << 15;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LivePdEntry {
    pub pid: u16,
    pub tier: u8,
    pub alive: u8,
    pub caps: u16,
    pub _pad: u16,
    pub mem_kib: u32,
    pub name: [u8; 20],
}

impl LivePdEntry {
    pub const fn empty() -> Self {
        Self {
            pid: 0,
            tier: 0,
            alive: 0,
            caps: 0,
            _pad: 0,
            mem_kib: 0,
            name: [0; 20],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LiveTelemetry {
    pub magic: u32,
    pub seq: u32,
    pub ram_total_kib: u32,
    pub ram_used_kib: u32,
    pub ram_free_kib: u32,
    pub fb_w: u16,
    pub fb_h: u16,
    pub fb_bpp: u8,
    pub cpu_cores: u8,
    pub selftest_passed: u8,
    pub selftest_total: u8,
    pub hw_flags: u32,
    pub battery_pct: i16,
    pub charging: u8,
    pub disk_present: u8,
    pub nic_present: u8,
    pub nic_link_up: u8,
    pub gw_connected: u8,
    pub gw_hops: u8,
    pub disk_sectors: u64,
    pub kashfs_part_sectors: u64,
    pub kashfs_used_bytes: u64,
    pub nic_mac: [u8; 6],
    pub net_ip: [u8; 4],
    pub kashfs_slots_active: u8,
    pub kashfs_slots_total: u8,
    pub tx_pkts: u64,
    pub rx_pkts: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub boot_fp: [u64; 3],
    pub cpu_vendor: [u8; 16],
    pub cpu_model: [u8; 48],
    pub disk_model: [u8; 40],
    pub nic_name: [u8; 32],
    pub usb_hid_name: [u8; 48],
    pub pd_count: u8,
    pub _pad_pd: [u8; 7],
    pub pds: [LivePdEntry; 24],
}

impl LiveTelemetry {
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            seq: 0,
            ram_total_kib: 0,
            ram_used_kib: 0,
            ram_free_kib: 0,
            fb_w: 0,
            fb_h: 0,
            fb_bpp: 0,
            cpu_cores: 1,
            selftest_passed: 0,
            selftest_total: 0,
            hw_flags: 0,
            battery_pct: -1,
            charging: 0,
            disk_present: 0,
            nic_present: 0,
            nic_link_up: 0,
            gw_connected: 0,
            gw_hops: 0,
            disk_sectors: 0,
            kashfs_part_sectors: 0,
            kashfs_used_bytes: 0,
            nic_mac: [0; 6],
            net_ip: [0; 4],
            kashfs_slots_active: 1,
            kashfs_slots_total: 8,
            tx_pkts: 0,
            rx_pkts: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            boot_fp: [0; 3],
            cpu_vendor: [0; 16],
            cpu_model: [0; 48],
            disk_model: [0; 40],
            nic_name: [0; 32],
            usb_hid_name: [0; 48],
            pd_count: 0,
            _pad_pd: [0; 7],
            pds: [LivePdEntry::empty(); 24],
        }
    }
}

pub const UI_CMD_SHOW_DESKTOP: usize = 8;
pub const UI_CMD_DLIST_SUBMIT: usize = 9;

pub const BADGE_APP_TERMINAL: usize = 10;
pub const BADGE_APP_FILES: usize = 11;
pub const BADGE_APP_SETTINGS: usize = 12;

pub const SLOT_CELL_UI: usize = 5;
pub const CMD_APP_SEND_DLIST: usize = 33;

pub const DLIST_OP_FILL_RECT: u32 = 2;
pub const DLIST_OP_TEXT: u32 = 3;

// ---------------------------------------------------------------------------
// P6 / M10 Hardware Protections, Measured Registers & Fault Probes
// ---------------------------------------------------------------------------

pub const BADGE_ROOT_TO_UI: usize = 6;
pub const UI_CMD_SET_HW_STATUS: usize = 10;
pub const UI_CMD_SET_TIME: usize = 12;

pub const CMD_PROBE_NX: usize = 40;
pub const CMD_PROBE_GUARD: usize = 41;
pub const CMD_PROBE_WX: usize = 42;
pub const CMD_PROBE_CANARY: usize = 43;

pub const HW_FLAG_NX: usize = 1 << 0;
pub const HW_FLAG_WX: usize = 1 << 1;
pub const HW_FLAG_SMEP: usize = 1 << 2;
pub const HW_FLAG_SMAP: usize = 1 << 3;
pub const HW_FLAG_UMIP: usize = 1 << 4;
pub const HW_FLAG_CET: usize = 1 << 5;
pub const HW_FLAG_IOMMU_ENFORCING: usize = 1 << 6;
pub const HW_FLAG_IOMMU_ACPI: usize = 1 << 7;
pub const HW_FLAG_TPM_ACPI: usize = 1 << 8;
pub const HW_FLAG_PCID: usize = 1 << 9;
pub const HW_FLAG_FSGSBASE: usize = 1 << 10;
pub const HW_FLAG_NX_PROBED: usize = 1 << 11;
pub const HW_FLAG_GUARD_PROBED: usize = 1 << 12;
pub const HW_FLAG_WX_PROBED: usize = 1 << 13;
pub const HW_FLAG_CANARY_PROBED: usize = 1 << 14;

// ---------------------------------------------------------------------------
// P7 / M11 Anti-Forensics, Panic/Lock Hotkey & Multi-Domain Scrub Readback
// ---------------------------------------------------------------------------

pub const UI_CMD_PANIC_LOCKED: usize = 11; // mr1 = kfs_wipe_us, mr2 = key_nonzero
pub const CMD_OPSEC_READBACK: usize = 44; // mr1 = count_2m_pages
pub const OPSEC_READBACK_VADDR: usize = 0x0800_0000;
pub const ROOT_OPSEC_VADDR: usize = 0x80_0800_0000;

// ---------------------------------------------------------------------------
// P8 / M12 Real Applications (Terminal, Files, Settings, Browser, Updater)
// ---------------------------------------------------------------------------

pub const BADGE_APP_BROWSER: usize = 13;
pub const BADGE_UPDATER: usize = 14;

pub const CMD_APP_TERMINAL_CMD: usize = 50;
pub const TERM_CMD_CAPS: usize = 1;
pub const TERM_CMD_MEM: usize = 2;
pub const TERM_CMD_PS: usize = 3;
pub const TERM_CMD_NET: usize = 4;
pub const TERM_CMD_LOCK: usize = 5;
pub const TERM_CMD_SHUTDOWN: usize = 6;

pub const CMD_APP_FILES_CREATE: usize = 51;
pub const CMD_APP_FILES_LIST: usize = 52;
pub const CMD_APP_FILES_READ: usize = 53;
pub const CMD_APP_FILES_DELETE: usize = 54;

pub const CMD_APP_SETTINGS_KILLSWITCH: usize = 55;
pub const CMD_APP_SETTINGS_QUERY: usize = 56;

pub const CMD_APP_BROWSER_FETCH: usize = 57;
pub const CMD_UPDATER_APPLY: usize = 58;
pub const CMD_RUN_LINUX_ELF: usize = 59;
pub const LINUX_APP_HELLO: usize = 1;
pub const LINUX_APP_COREUTILS: usize = 2;
pub const LINUX_APP_NET: usize = 3;
pub const LINUX_APP_GUI: usize = 4;
pub const LINUX_APP_BUSYBOX: usize = 5;
pub const CMD_ALLOC_HARDEN_TEST: usize = 60;

pub const OP_KFS_LIST: u32 = 0x38;
pub const OP_KFS_DELETE: u32 = 0x39;

// ---------------------------------------------------------------------------
// R13-3 Strict iOS-Style App Cell Sandbox (.kapp, Surface Frames, Live CNode)
// ---------------------------------------------------------------------------

pub const BADGE_APP_NOTES: usize = 15;
pub const BADGE_APP_CALCULATOR: usize = 16;
pub const BADGE_APP_PHOTOS: usize = 17;
pub const BADGE_APP_MONITOR: usize = 18;
pub const BADGE_APP_ABOUT: usize = 19;
pub const BADGE_APP_HOSTILE: usize = 99;

pub const OP_TRANSFER_PICKER: u32 = 0x3A;

pub const SLOT_APP_SURF: usize = 6;
pub const SLOT_APP_REFMON: usize = 1;

pub const SUP_CMD_LAUNCH_APP: usize = 100;
pub const SUP_CMD_CLOSE_APP: usize = 101;
pub const SUP_CMD_GRANT_NET_CAP: usize = 102;
pub const SUP_CMD_SET_DEV_MODE: usize = 103;
pub const SUP_CMD_RUN_CAPGRAPH: usize = 104;

pub const UI_CMD_APP_SURFACE_DIRTY: usize = 20;
pub const UI_CMD_APP_REQ_PERM: usize = 21;
pub const UI_CMD_APP_CLIP_COPY: usize = 22;
pub const UI_CMD_APP_CLIP_PASTE_REQ: usize = 23;
pub const UI_CMD_APP_SHARE_SHEET: usize = 24;
pub const UI_CMD_APP_LAUNCHED: usize = 25;
pub const UI_CMD_APP_CLOSED: usize = 26;
pub const UI_CMD_APP_LAUNCH_DENIED: usize = 27;
pub const UI_CMD_APP_CLIP_GRANTED: usize = 28;

// ---------------------------------------------------------------------------
// R13-4 USB Airlock, Hardware Gate, RAM-Only Caches & Timed Encrypted Log
// ---------------------------------------------------------------------------

pub const USB_CMD_SET_SESSION: usize = 0x0502;
pub const USB_CMD_AIRLOCK_APPROVE: usize = 0x0503;
pub const USB_CMD_GET_SCRATCH_INFO: usize = 0x0504;
pub const USB_CMD_REVOKE_ALL: usize = 0x0505;
pub const USB_CMD_TICK_SEC: usize = 0x0506;
pub const USB_CMD_HUB_APPROVE: usize = 0x0507;

pub const USB_SESSION_BFU: usize = 0;
pub const USB_SESSION_UNLOCKED: usize = 1;
pub const USB_SESSION_LOCKED: usize = 2;

pub const HW_GATE_CAMERA: usize = 0;
pub const HW_GATE_MIC: usize = 1;
pub const HW_GATE_BT: usize = 2;
pub const HW_GATE_WIFI: usize = 3;
pub const HW_GATE_NFC: usize = 4;
pub const HW_GATE_USB: usize = 5;
pub const HW_GATE_NET: usize = 6;

pub const TIMED_LOG_OFF: usize = 0;
pub const TIMED_LOG_5H: usize = 1;
pub const TIMED_LOG_RAM: usize = 2;

pub const SUP_CMD_HW_GATE: usize = 105;
pub const SUP_CMD_LOCKDOWN: usize = 106;
pub const SUP_CMD_TIMED_LOG: usize = 107;
pub const SUP_CMD_USB_SESSION: usize = 108;
pub const SUP_CMD_USB_APPROVE: usize = 109;
pub const SUP_CMD_USB_SCRATCH_QUERY: usize = 110;
pub const SUP_CMD_LINK_FLAP: usize = 111;
pub const SUP_CMD_HUB_APPROVE: usize = 112;
#[cfg(feature = "selftest")]
pub const SUP_CMD_SUSPEND_SVC: usize = 113;
#[cfg(feature = "selftest")]
pub const SUSPEND_SVC_KASHFS: usize = 1;
#[cfg(feature = "selftest")]
pub const SUSPEND_SVC_REFMON: usize = 2;

pub const UI_CMD_TICK_SECS: usize = 29;
pub const UI_CMD_USB_AIRLOCK_STATE: usize = 30;
pub const UI_CMD_HW_GATE_STATE: usize = 31;
pub const UI_CMD_LOCK_NOW: usize = 32;
pub const UI_CMD_LINUX_RESULT: usize = 33;
pub const UI_CMD_DISPLAY_RESIZED: usize = 34;
/// VMM-6 live interactive Linux VM state update (`mr1=active(1/0)`, `mr2=w`, `mr3=h`).
pub const UI_CMD_LINUX_VM_STATE: usize = 35;

/// Lazy unmodified x86_64 Linux ELF pack (`LNXPAK1`) stored in ESP tail at LBA 210_000.
pub const LNX_PAK_MAGIC: &[u8; 8] = b"LNXPAK1\0";
pub const LNX_PAK_LBA: u64 = 210_000;
pub const SUP_CMD_LINUX_RUN: usize = 114;
pub const SUP_CMD_SET_DISPLAY_MODE: usize = 115;
/// VMM-6 interactive Linux VM lifecycle (`mr1=app_id`: 1=firefox-esr, 2=lynx).
pub const SUP_CMD_LINUX_VM_START: usize = 116;
pub const SUP_CMD_LINUX_VM_STOP: usize = 117;
pub const SUP_CMD_LINUX_VM_KEY: usize = 118;
pub const SUP_CMD_LINUX_VM_PTR: usize = 119;
pub const SUP_CMD_LINUX_VM_XKEY: usize = 120;
/// Read-only 4 MiB guest `simpledrm` `/dev/fb0` (1024x768x32) mapped in `ui-pd`.
pub const LINUX_FB_VADDR: usize = 0x3B00_0000;
/// Unique badge used by the interactive Linux VMM thread for `STATUS_DISK_READ` RPCs.
pub const BADGE_LVMM_DISK: usize = 0xFB01;

pub const GW_OP_LINK_FLAP: usize = 11;
pub const GW_OP_GET_LAST_MAC: usize = 12;

pub const OP_TIMED_LOG_CTL: u32 = 0x0114;

/// S3: Bound notification badge bits for non-dropping lock/wipe signaling to `kashfs-pd`.
pub const NTFN_LOCK_BIT: usize = 1 << 0;
pub const NTFN_WIPE_BIT: usize = 1 << 1;

/// S6: All Files passphrase verification via `kashfs-pd` (no hardcoded password in `ui-pd`).
pub const OP_VERIFY_ALL_FILES: u32 = 0x0115;
pub const UI_CMD_ALL_FILES_VERDICT: usize = 36; // mr1 = ok (1/0), mr2 = live_mode (1/0)



