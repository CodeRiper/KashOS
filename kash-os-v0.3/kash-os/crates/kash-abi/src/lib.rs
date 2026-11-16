//! # kash-abi
//!
//! The wire format for Kash inter-cell IPC.
//!
//! ## Security rules this crate enforces
//!
//! 1. **Tiny, fixed-size messages**: a label plus at most [`MAX_WORDS`] words.
//! 2. **Strict decoding**: unknown opcodes, wrong lengths, out-of-range values and
//!    non-zero "unused" words are all rejected. Nothing is truncated or "fixed up".
//! 3. **Canonical encoding**: `encode(decode(m)) == m` for every message that decodes.
//!    Two different byte patterns can never mean the same request. This removes a whole
//!    class of parser-differential bugs.
//! 4. **Requests never name their sender.** The sender is the seL4 channel the call
//!    arrived on. The kernel enforces that; a compromised cell cannot forge it.
//! 5. **No allocation, no `unsafe`, no panics.**

#![no_std]
#![forbid(unsafe_code)]

pub mod dlist;
pub use dlist::*;

/// Maximum number of data words in one message.
pub const MAX_WORDS: usize = 4;

/// Identifies a cell (an isolated compartment).
///
/// IDs are assigned at build time in the policy. A cell can never choose or change
/// its own ID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct CellId(pub u8);

/// A raw IPC message: a label plus up to [`MAX_WORDS`] data words.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Message {
    /// Operation code (requests) or result code (responses).
    pub label: u32,
    /// Number of meaningful words in `words`.
    pub len: u8,
    /// Data words. In canonical form every word at index `>= len` is zero.
    pub words: [u64; MAX_WORDS],
}

impl Message {
    /// A message with no data words.
    pub const fn new0(label: u32) -> Self {
        Self { label, len: 0, words: [0, 0, 0, 0] }
    }
    /// A message with one data word.
    pub const fn new1(label: u32, a: u64) -> Self {
        Self { label, len: 1, words: [a, 0, 0, 0] }
    }
    /// A message with two data words.
    pub const fn new2(label: u32, a: u64, b: u64) -> Self {
        Self { label, len: 2, words: [a, b, 0, 0] }
    }
    /// A message with three data words.
    pub const fn new3(label: u32, a: u64, b: u64, c: u64) -> Self {
        Self { label, len: 3, words: [a, b, c, 0] }
    }
    /// A message with four data words.
    pub const fn new4(label: u32, a: u64, b: u64, c: u64, d: u64) -> Self {
        Self { label, len: 4, words: [a, b, c, d] }
    }

    fn check_canonical(&self) -> Result<(), DecodeError> {
        let len = usize::from(self.len);
        if len > MAX_WORDS {
            return Err(DecodeError::BadLength);
        }
        if self.words.iter().skip(len).any(|&w| w != 0) {
            return Err(DecodeError::Reserved);
        }
        Ok(())
    }

    fn expect_len(&self, n: u8) -> Result<(), DecodeError> {
        if self.len == n {
            Ok(())
        } else {
            Err(DecodeError::BadLength)
        }
    }

    fn word(&self, i: usize) -> u64 {
        self.words.get(i).copied().unwrap_or(0)
    }
}

/// Why a message could not be decoded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecodeError {
    /// The label is not a known operation.
    UnknownLabel,
    /// The number of words is wrong for this operation.
    BadLength,
    /// A value is out of range (for example an unknown enum value).
    BadValue,
    /// A word that must be zero is not zero.
    Reserved,
}

// ---------------------------------------------------------------------------
// Small enums that travel on the wire
// ---------------------------------------------------------------------------

/// What to do to a cell.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LifecycleAction {
    /// Boot a stopped cell.
    Start = 0,
    /// Halt a cell. Its RAM is wiped before it can start again.
    Stop = 1,
    /// Halt, wipe, and boot again from a clean template.
    Reset = 2,
}

impl LifecycleAction {
    /// Wire encoding.
    pub const fn as_word(self) -> u64 {
        self as u64
    }
    /// Strict decoding: `None` if the value is not a valid action.
    pub const fn from_word(w: u64) -> Option<Self> {
        match w {
            0 => Some(Self::Start),
            1 => Some(Self::Stop),
            2 => Some(Self::Reset),
            _ => None,
        }
    }
}

/// What kind of data a cross-cell transfer carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransferKind {
    /// Clipboard text or data.
    Clipboard = 0,
    /// A file.
    File = 1,
    /// A URL to open in another cell.
    Url = 2,
}

impl TransferKind {
    /// Wire encoding.
    pub const fn as_word(self) -> u64 {
        self as u64
    }
    /// Strict decoding.
    pub const fn from_word(w: u64) -> Option<Self> {
        match w {
            0 => Some(Self::Clipboard),
            1 => Some(Self::File),
            2 => Some(Self::Url),
            _ => None,
        }
    }
}

/// Life-cycle state of a cell.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CellState {
    /// Not running. RAM may still need wiping before the next start.
    Stopped = 0,
    /// Booting.
    Starting = 1,
    /// Running.
    Running = 2,
    /// Being halted.
    Stopping = 3,
}

impl CellState {
    /// Wire encoding.
    pub const fn as_word(self) -> u64 {
        self as u64
    }
    /// Strict decoding.
    pub const fn from_word(w: u64) -> Option<Self> {
        match w {
            0 => Some(Self::Stopped),
            1 => Some(Self::Starting),
            2 => Some(Self::Running),
            3 => Some(Self::Stopping),
            _ => None,
        }
    }
}

/// Why a request was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DenyCode {
    /// The named cell does not exist.
    NoSuchCell = 0,
    /// The policy does not allow this.
    NotPermitted = 1,
    /// The cell is in the wrong state for this request.
    BadState = 2,
    /// No fresh, matching user gesture was found.
    NoUserGesture = 3,
    /// The user gesture was too old.
    GestureExpired = 4,
    /// The transfer is larger than the policy allows.
    TooLarge = 5,
    /// Too many attempts in a short time.
    RateLimited = 6,
    /// This request is not allowed on this channel.
    WrongChannel = 7,
    /// A fixed-size table is full.
    Busy = 8,
    /// The message could not be decoded.
    Malformed = 9,
}

impl DenyCode {
    /// Wire encoding.
    pub const fn as_word(self) -> u64 {
        self as u64
    }
    /// Strict decoding.
    pub const fn from_word(w: u64) -> Option<Self> {
        match w {
            0 => Some(Self::NoSuchCell),
            1 => Some(Self::NotPermitted),
            2 => Some(Self::BadState),
            3 => Some(Self::NoUserGesture),
            4 => Some(Self::GestureExpired),
            5 => Some(Self::TooLarge),
            6 => Some(Self::RateLimited),
            7 => Some(Self::WrongChannel),
            8 => Some(Self::Busy),
            9 => Some(Self::Malformed),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

const OP_PING: u32 = 0x0001;
const OP_STATUS: u32 = 0x0002;
const OP_LIFECYCLE: u32 = 0x0010;
const OP_TRANSFER: u32 = 0x0020;
const OP_GESTURE: u32 = 0x0030;

/// A request to the cell manager.
///
/// Note what is *missing*: there is no "sender" field. See the crate docs, rule 4.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request {
    /// Liveness check.
    Ping,
    /// Ask for the caller's own state.
    Status,
    /// Start, stop or reset a cell.
    Lifecycle {
        /// What to do.
        action: LifecycleAction,
        /// To which cell.
        cell: CellId,
    },
    /// Ask permission to move data to another cell. The sender is the caller.
    Transfer {
        /// What kind of data.
        kind: TransferKind,
        /// Destination cell.
        dst: CellId,
        /// Size in bytes.
        len: u32,
    },
    /// "The user just asked for this transfer." Accepted ONLY from the trusted UI channel.
    Gesture {
        /// What kind of data.
        kind: TransferKind,
        /// Source cell.
        src: CellId,
        /// Destination cell.
        dst: CellId,
        /// Fresh unique number chosen by the trusted UI.
        nonce: u32,
    },
}

fn cell_from_word(w: u64) -> Result<CellId, DecodeError> {
    u8::try_from(w).map(CellId).map_err(|_| DecodeError::BadValue)
}

fn u32_from_word(w: u64) -> Result<u32, DecodeError> {
    u32::try_from(w).map_err(|_| DecodeError::BadValue)
}

impl Request {
    /// Encode into the canonical wire form.
    pub fn encode(&self) -> Message {
        match *self {
            Request::Ping => Message::new0(OP_PING),
            Request::Status => Message::new0(OP_STATUS),
            Request::Lifecycle { action, cell } => {
                Message::new2(OP_LIFECYCLE, action.as_word(), u64::from(cell.0))
            }
            Request::Transfer { kind, dst, len } => {
                Message::new3(OP_TRANSFER, kind.as_word(), u64::from(dst.0), u64::from(len))
            }
            Request::Gesture { kind, src, dst, nonce } => Message::new4(
                OP_GESTURE,
                kind.as_word(),
                u64::from(src.0),
                u64::from(dst.0),
                u64::from(nonce),
            ),
        }
    }

    /// Strictly decode a message.
    pub fn decode(m: &Message) -> Result<Self, DecodeError> {
        m.check_canonical()?;
        match m.label {
            OP_PING => {
                m.expect_len(0)?;
                Ok(Request::Ping)
            }
            OP_STATUS => {
                m.expect_len(0)?;
                Ok(Request::Status)
            }
            OP_LIFECYCLE => {
                m.expect_len(2)?;
                Ok(Request::Lifecycle {
                    action: LifecycleAction::from_word(m.word(0)).ok_or(DecodeError::BadValue)?,
                    cell: cell_from_word(m.word(1))?,
                })
            }
            OP_TRANSFER => {
                m.expect_len(3)?;
                Ok(Request::Transfer {
                    kind: TransferKind::from_word(m.word(0)).ok_or(DecodeError::BadValue)?,
                    dst: cell_from_word(m.word(1))?,
                    len: u32_from_word(m.word(2))?,
                })
            }
            OP_GESTURE => {
                m.expect_len(4)?;
                Ok(Request::Gesture {
                    kind: TransferKind::from_word(m.word(0)).ok_or(DecodeError::BadValue)?,
                    src: cell_from_word(m.word(1))?,
                    dst: cell_from_word(m.word(2))?,
                    nonce: u32_from_word(m.word(3))?,
                })
            }
            _ => Err(DecodeError::UnknownLabel),
        }
    }
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

const RES_OK: u32 = 0;
const RES_STATUS: u32 = 1;
const RES_DENIED: u32 = 2;

/// The cell manager's answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Response {
    /// Done / allowed.
    Ok,
    /// The caller's own state. (A cell never learns about other cells.)
    Status {
        /// State of the calling cell.
        state: CellState,
    },
    /// Refused.
    Denied(DenyCode),
}

impl Response {
    /// Encode into the canonical wire form.
    pub fn encode(&self) -> Message {
        match *self {
            Response::Ok => Message::new0(RES_OK),
            Response::Status { state } => Message::new1(RES_STATUS, state.as_word()),
            Response::Denied(code) => Message::new1(RES_DENIED, code.as_word()),
        }
    }

    /// Strictly decode a message.
    pub fn decode(m: &Message) -> Result<Self, DecodeError> {
        m.check_canonical()?;
        match m.label {
            RES_OK => {
                m.expect_len(0)?;
                Ok(Response::Ok)
            }
            RES_STATUS => {
                m.expect_len(1)?;
                Ok(Response::Status {
                    state: CellState::from_word(m.word(0)).ok_or(DecodeError::BadValue)?,
                })
            }
            RES_DENIED => {
                m.expect_len(1)?;
                Ok(Response::Denied(
                    DenyCode::from_word(m.word(0)).ok_or(DecodeError::BadValue)?,
                ))
            }
            _ => Err(DecodeError::UnknownLabel),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<T: Copy>(&mut self, items: &[T]) -> T {
            items[(self.next() % items.len() as u64) as usize]
        }
    }

    fn sample_requests() -> [Request; 9] {
        [
            Request::Ping,
            Request::Status,
            Request::Lifecycle { action: LifecycleAction::Start, cell: CellId(0) },
            Request::Lifecycle { action: LifecycleAction::Reset, cell: CellId(255) },
            Request::Transfer { kind: TransferKind::Clipboard, dst: CellId(1), len: 0 },
            Request::Transfer { kind: TransferKind::File, dst: CellId(255), len: u32::MAX },
            Request::Transfer { kind: TransferKind::Url, dst: CellId(7), len: 4096 },
            Request::Gesture {
                kind: TransferKind::Clipboard,
                src: CellId(1),
                dst: CellId(2),
                nonce: 0,
            },
            Request::Gesture {
                kind: TransferKind::Url,
                src: CellId(255),
                dst: CellId(0),
                nonce: u32::MAX,
            },
        ]
    }

    #[test]
    fn requests_round_trip() {
        for r in sample_requests() {
            assert_eq!(Request::decode(&r.encode()), Ok(r));
        }
    }

    #[test]
    fn responses_round_trip() {
        let all = [
            Response::Ok,
            Response::Status { state: CellState::Stopped },
            Response::Status { state: CellState::Running },
            Response::Denied(DenyCode::NoSuchCell),
            Response::Denied(DenyCode::Malformed),
        ];
        for r in all {
            assert_eq!(Response::decode(&r.encode()), Ok(r));
        }
    }

    #[test]
    fn every_enum_value_round_trips_and_nothing_else_decodes() {
        for w in 0..64u64 {
            if let Some(v) = LifecycleAction::from_word(w) {
                assert_eq!(v.as_word(), w);
            }
            if let Some(v) = TransferKind::from_word(w) {
                assert_eq!(v.as_word(), w);
            }
            if let Some(v) = CellState::from_word(w) {
                assert_eq!(v.as_word(), w);
            }
            if let Some(v) = DenyCode::from_word(w) {
                assert_eq!(v.as_word(), w);
            }
        }
        assert!(LifecycleAction::from_word(3).is_none());
        assert!(TransferKind::from_word(3).is_none());
        assert!(CellState::from_word(4).is_none());
        assert!(DenyCode::from_word(10).is_none());
        assert!(DenyCode::from_word(u64::MAX).is_none());
    }

    #[test]
    fn strictness_unused_words_must_be_zero() {
        let mut m = Request::Ping.encode();
        m.words[0] = 1;
        assert_eq!(Request::decode(&m), Err(DecodeError::Reserved));
        let mut m = Request::Status.encode();
        m.words[3] = 9;
        assert_eq!(Request::decode(&m), Err(DecodeError::Reserved));
    }

    #[test]
    fn strictness_wrong_length_is_rejected() {
        let mut m = Request::Transfer { kind: TransferKind::File, dst: CellId(1), len: 1 }.encode();
        m.len = 2;
        m.words[2] = 0;
        assert_eq!(Request::decode(&m), Err(DecodeError::BadLength));
        let mut m = Request::Ping.encode();
        m.len = 200; // longer than the buffer: must not panic
        assert_eq!(Request::decode(&m), Err(DecodeError::BadLength));
    }

    #[test]
    fn strictness_out_of_range_values_are_rejected() {
        assert_eq!(
            Request::decode(&Message::new2(OP_LIFECYCLE, 3, 1)),
            Err(DecodeError::BadValue)
        );
        assert_eq!(
            Request::decode(&Message::new2(OP_LIFECYCLE, 0, 256)),
            Err(DecodeError::BadValue)
        );
        assert_eq!(
            Request::decode(&Message::new3(OP_TRANSFER, 0, 1, u64::from(u32::MAX) + 1)),
            Err(DecodeError::BadValue)
        );
        assert_eq!(Request::decode(&Message::new0(0xDEAD)), Err(DecodeError::UnknownLabel));
    }

    #[test]
    fn decode_never_panics_and_encoding_is_canonical() {
        let mut rng = Rng(0x1234_5678_9ABC_DEF1);
        let labels = [OP_PING, OP_STATUS, OP_LIFECYCLE, OP_TRANSFER, OP_GESTURE, 0, 3, u32::MAX];
        let interesting = [
            0u64,
            1,
            2,
            3,
            255,
            256,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            u64::MAX,
        ];
        let mut decoded = 0u32;
        for _ in 0..200_000 {
            let label = if rng.next() % 8 == 0 { rng.next() as u32 } else { rng.pick(&labels) };
            let len = (rng.next() % 7) as u8; // 0..=6, so sometimes longer than MAX_WORDS
            let mut words = [0u64; MAX_WORDS];
            for (i, w) in words.iter_mut().enumerate() {
                let in_use = i < usize::from(len);
                *w = if rng.next() % 10 == 0 {
                    rng.next()
                } else if in_use {
                    rng.pick(&interesting)
                } else {
                    0
                };
            }
            let m = Message { label, len, words };
            if let Ok(req) = Request::decode(&m) {
                decoded += 1;
                assert_eq!(req.encode(), m, "non-canonical request accepted");
            }
            if let Ok(resp) = Response::decode(&m) {
                assert_eq!(resp.encode(), m, "non-canonical response accepted");
            }
        }
        assert!(decoded > 1000, "generator too weak: only {decoded} valid decodes");
    }
}
