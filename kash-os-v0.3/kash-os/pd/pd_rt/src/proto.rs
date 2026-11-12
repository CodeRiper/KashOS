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
