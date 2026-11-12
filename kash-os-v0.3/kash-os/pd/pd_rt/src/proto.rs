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
pub const OP_POLICY_BOOT_CELLS: u32 = 0x0200;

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
