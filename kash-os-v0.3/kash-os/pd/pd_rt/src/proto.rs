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
pub const OP_POLICY_BOOT_CELLS: u32 = 0x0200;
pub const OP_POLICY_SET_PERM: u32 = 0x0210;
pub const OP_POLICY_CHECK_PERM: u32 = 0x0211;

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

/// Persistent unlock throttle sector inside GPT unused alignment gap (LBA 34..2047).
pub const THROTTLE_LBA: u64 = 2040;
pub const KASHFS_PART_START_LBA: u64 = 262144;

/// Pack boot telemetry word into `ui-pd` / `kashfs-pd` startup registers (`arg_rcx` / `arg_rsi`).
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

pub const OP_KFS_LIST: u32 = 0x38;
pub const OP_KFS_DELETE: u32 = 0x39;

