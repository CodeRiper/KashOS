//! The runtime policy engine used by the cell-manager protection domain.
//!
//! It answers two kinds of question:
//!
//! * **Life-cycle**: may this requester start / stop / reset that cell? The engine runs a
//!   strict state machine and refuses to boot a cell again until its RAM has been wiped
//!   ("no memory remanence across cell lifetimes").
//! * **Transfers**: may cell A move clipboard / file / URL data to cell B *right now*?
//!   The answer is only "yes" if the policy links the two cells, both are running, the
//!   size is within limits, the sender is not hammering us, **and the trusted UI recorded
//!   a fresh, single-use user gesture for exactly this transfer**. A compromised cell can
//!   therefore never pull data out of another cell on its own.
//!
//! The engine never touches memory or hardware. It returns [`Order`]s and the PD carries
//! them out, then reports back. All state is in fixed-size arrays: no heap, no panics.

use kash_abi::{CellId, CellState, DenyCode, LifecycleAction, TransferKind};

use crate::model::{Policy, Proto, Trust, MAX_CELLS};
use crate::validate::PolicyError;

/// How long a user gesture stays valid (milliseconds).
pub const GESTURE_TTL_MS: u64 = 3_000;
/// How many gestures can be waiting at once.
pub const MAX_PENDING_GESTURES: usize = 8;
/// Burst size of the per-cell transfer rate limiter.
pub const BUCKET_CAPACITY: u32 = 8;
/// One token is refilled per this many milliseconds.
pub const BUCKET_REFILL_MS: u64 = 1_000;
/// Number of audit records kept (oldest are overwritten).
pub const AUDIT_LEN: usize = 64;

/// Who is asking for a life-cycle change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Requester {
    /// The trusted UI (a human at the keyboard).
    TrustedUi,
    /// A cell, identified by the channel its call arrived on.
    Cell(CellId),
}

/// Work the cell-manager PD must carry out, in order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Order {
    /// Boot this cell. Report back with [`Engine::running`] when it is up.
    Boot(CellId),
    /// Halt this cell. Report back with [`Engine::halted`] when it has really stopped.
    Halt(CellId),
    /// Zero all of this cell's RAM. Report back with [`Engine::wiped`].
    Wipe(CellId),
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: u32,
    last_ms: u64,
}

impl Bucket {
    const fn full() -> Self {
        Self { tokens: BUCKET_CAPACITY, last_ms: 0 }
    }

    /// Take one token if there is one. Refill is integer-only and keeps the remainder.
    /// If the clock goes backwards we simply do not refill (fail closed).
    fn take(&mut self, now_ms: u64) -> bool {
        if now_ms > self.last_ms {
            let gained = (now_ms - self.last_ms) / BUCKET_REFILL_MS;
            if gained > 0 {
                let total = u64::from(self.tokens).saturating_add(gained);
                if total >= u64::from(BUCKET_CAPACITY) {
                    self.tokens = BUCKET_CAPACITY;
                    self.last_ms = now_ms;
                } else {
                    self.tokens = u32::try_from(total).unwrap_or(BUCKET_CAPACITY);
                    self.last_ms = self
                        .last_ms
                        .saturating_add(gained.saturating_mul(BUCKET_REFILL_MS));
                }
            }
        }
        if self.tokens > 0 {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------

/// What an audit record is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditOp {
    /// A life-cycle request.
    Lifecycle(LifecycleAction),
    /// A transfer request.
    Transfer(TransferKind),
    /// A user gesture was registered.
    Gesture(TransferKind),
}

/// One decision. Note what is *not* here: no clipboard text, no file names, no URLs.
/// The log can say "personal asked to copy to work and was refused", never *what*.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuditRecord {
    /// Time of the decision (milliseconds, as given by the caller).
    pub t_ms: u64,
    /// Who asked. `None` means the trusted UI.
    pub actor: Option<CellId>,
    /// The cell acted upon.
    pub subject: Option<CellId>,
    /// What was asked.
    pub op: AuditOp,
    /// The decision.
    pub outcome: Result<(), DenyCode>,
}

/// A fixed-size ring buffer of [`AuditRecord`]s.
#[derive(Clone, Debug)]
pub struct Audit {
    buf: [Option<AuditRecord>; AUDIT_LEN],
    next: usize,
    total: u64,
}

impl Audit {
    fn new() -> Self {
        Self { buf: [None; AUDIT_LEN], next: 0, total: 0 }
    }

    fn push(&mut self, r: AuditRecord) {
        if let Some(slot) = self.buf.get_mut(self.next) {
            *slot = Some(r);
        }
        self.next = (self.next + 1) % AUDIT_LEN;
        self.total = self.total.saturating_add(1);
    }

    /// Total number of decisions ever recorded (including overwritten ones).
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Iterate over the records that are still kept, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &AuditRecord> + '_ {
        let (newer, older) = self.buf.split_at(self.next);
        older.iter().chain(newer.iter()).filter_map(Option::as_ref)
    }
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Slot {
    state: CellState,
    needs_wipe: bool,
    restart: bool,
    bucket: Bucket,
}

impl Slot {
    const fn new() -> Self {
        Self { state: CellState::Stopped, needs_wipe: false, restart: false, bucket: Bucket::full() }
    }
}

#[derive(Clone, Copy, Debug)]
struct Gesture {
    src: CellId,
    dst: CellId,
    kind: TransferKind,
    nonce: u32,
    issued_ms: u64,
}

/// The policy engine. Create it once at start-up from a validated [`Policy`].
pub struct Engine<'p> {
    policy: Policy<'p>,
    slots: [Slot; MAX_CELLS],
    gestures: [Option<Gesture>; MAX_PENDING_GESTURES],
    audit: Audit,
}

impl<'p> Engine<'p> {
    /// Validate the policy and build an engine. A policy that fails validation never runs.
    pub fn new(policy: Policy<'p>) -> Result<Self, PolicyError> {
        policy.validate()?;
        Ok(Self {
            policy,
            slots: [Slot::new(); MAX_CELLS],
            gestures: [None; MAX_PENDING_GESTURES],
            audit: Audit::new(),
        })
    }

    /// The decision log.
    pub fn audit(&self) -> &Audit {
        &self.audit
    }

    /// Current state of a cell.
    pub fn state(&self, id: CellId) -> Option<CellState> {
        let idx = self.policy.slot(id)?;
        self.state_at(idx)
    }

    fn state_at(&self, idx: usize) -> Option<CellState> {
        self.slots.get(idx).map(|s| s.state)
    }

    fn slot_mut(&mut self, id: CellId) -> Result<&mut Slot, DenyCode> {
        let idx = self.policy.slot(id).ok_or(DenyCode::NoSuchCell)?;
        self.slots.get_mut(idx).ok_or(DenyCode::NoSuchCell)
    }

    // ----- life-cycle ----------------------------------------------------------------

    /// Ask to start, stop or reset a cell.
    ///
    /// * The trusted UI may manage any cell except `System` cells.
    /// * A cell may only manage cells it holds `Spawn` for, and may stop/reset itself.
    pub fn lifecycle(
        &mut self,
        who: Requester,
        action: LifecycleAction,
        target: CellId,
        now_ms: u64,
    ) -> Result<Order, DenyCode> {
        let result = self.lifecycle_inner(who, action, target);
        let actor = match who {
            Requester::TrustedUi => None,
            Requester::Cell(c) => Some(c),
        };
        self.audit.push(AuditRecord {
            t_ms: now_ms,
            actor,
            subject: Some(target),
            op: AuditOp::Lifecycle(action),
            outcome: result.map(|_| ()),
        });
        result
    }

    fn lifecycle_inner(
        &mut self,
        who: Requester,
        action: LifecycleAction,
        target: CellId,
    ) -> Result<Order, DenyCode> {
        let idx = self.policy.slot(target).ok_or(DenyCode::NoSuchCell)?;
        let spec = self.policy.cells.get(idx).ok_or(DenyCode::NoSuchCell)?;
        let allowed = match who {
            Requester::TrustedUi => spec.trust != Trust::System,
            Requester::Cell(me) => {
                let me_spec = self.policy.cell(me).ok_or(DenyCode::NoSuchCell)?;
                match action {
                    LifecycleAction::Start => me_spec.can_spawn(target),
                    LifecycleAction::Stop | LifecycleAction::Reset => {
                        me == target || me_spec.can_spawn(target)
                    }
                }
            }
        };
        if !allowed {
            return Err(DenyCode::NotPermitted);
        }
        let slot = self.slots.get_mut(idx).ok_or(DenyCode::NoSuchCell)?;
        Self::transition(slot, action, target)
    }

    fn transition(
        slot: &mut Slot,
        action: LifecycleAction,
        target: CellId,
    ) -> Result<Order, DenyCode> {
        match (action, slot.state) {
            (LifecycleAction::Start, CellState::Stopped) => {
                if slot.needs_wipe {
                    // RAM still holds the previous run's data. Refuse until it is wiped.
                    return Err(DenyCode::BadState);
                }
                slot.state = CellState::Starting;
                Ok(Order::Boot(target))
            }
            (LifecycleAction::Stop, CellState::Running | CellState::Starting) => {
                slot.state = CellState::Stopping;
                slot.restart = false;
                Ok(Order::Halt(target))
            }
            (LifecycleAction::Reset, CellState::Running | CellState::Starting) => {
                slot.state = CellState::Stopping;
                slot.restart = true;
                Ok(Order::Halt(target))
            }
            _ => Err(DenyCode::BadState),
        }
    }

    /// The PD reports: the cell finished booting.
    pub fn running(&mut self, id: CellId) -> Result<(), DenyCode> {
        let slot = self.slot_mut(id)?;
        if slot.state == CellState::Starting {
            slot.state = CellState::Running;
            Ok(())
        } else {
            Err(DenyCode::BadState)
        }
    }

    /// The PD reports: the cell has really stopped. Its RAM now must be wiped.
    pub fn halted(&mut self, id: CellId) -> Result<Order, DenyCode> {
        let slot = self.slot_mut(id)?;
        if slot.state == CellState::Stopping {
            slot.state = CellState::Stopped;
            slot.needs_wipe = true;
            Ok(Order::Wipe(id))
        } else {
            Err(DenyCode::BadState)
        }
    }

    /// The PD reports: the cell's RAM is zeroed. If a reset was requested, the next order
    /// is to boot it again.
    pub fn wiped(&mut self, id: CellId) -> Result<Option<Order>, DenyCode> {
        let slot = self.slot_mut(id)?;
        if slot.state != CellState::Stopped || !slot.needs_wipe {
            return Err(DenyCode::BadState);
        }
        slot.needs_wipe = false;
        if slot.restart {
            slot.restart = false;
            slot.state = CellState::Starting;
            Ok(Some(Order::Boot(id)))
        } else {
            Ok(None)
        }
    }

    /// The PD reports: the cell crashed or faulted. It is halted (and later wiped).
    pub fn fault(&mut self, id: CellId) -> Result<Order, DenyCode> {
        let slot = self.slot_mut(id)?;
        match slot.state {
            CellState::Starting | CellState::Running => {
                slot.state = CellState::Stopping;
                slot.restart = false;
                Ok(Order::Halt(id))
            }
            _ => Err(DenyCode::BadState),
        }
    }

    // ----- transfers -----------------------------------------------------------------

    /// The trusted UI reports: "the user just asked to move `kind` data from `src` to `dst`".
    ///
    /// **The PD must only call this for messages that arrived on the trusted-UI channel.**
    pub fn register_gesture(
        &mut self,
        kind: TransferKind,
        src: CellId,
        dst: CellId,
        nonce: u32,
        now_ms: u64,
    ) -> Result<(), DenyCode> {
        let result = self.register_inner(kind, src, dst, nonce, now_ms);
        self.audit.push(AuditRecord {
            t_ms: now_ms,
            actor: None,
            subject: Some(dst),
            op: AuditOp::Gesture(kind),
            outcome: result,
        });
        result
    }

    fn register_inner(
        &mut self,
        kind: TransferKind,
        src: CellId,
        dst: CellId,
        nonce: u32,
        now_ms: u64,
    ) -> Result<(), DenyCode> {
        let src_spec = self.policy.cell(src).ok_or(DenyCode::NoSuchCell)?;
        self.policy.cell(dst).ok_or(DenyCode::NoSuchCell)?;
        if src == dst || !src_spec.has_peer(dst, Proto::for_transfer(kind)) {
            return Err(DenyCode::NotPermitted);
        }
        self.purge_expired(now_ms);
        if self.gestures.iter().flatten().any(|g| g.nonce == nonce) {
            return Err(DenyCode::Busy);
        }
        let free = self
            .gestures
            .iter_mut()
            .find(|g| g.is_none())
            .ok_or(DenyCode::Busy)?;
        *free = Some(Gesture { src, dst, kind, nonce, issued_ms: now_ms });
        Ok(())
    }

    /// A cell asks to move data to another cell. `src` must be the cell the call arrived
    /// from (identified by channel), never a value the cell supplied.
    pub fn authorize_transfer(
        &mut self,
        src: CellId,
        dst: CellId,
        kind: TransferKind,
        len: u32,
        now_ms: u64,
    ) -> Result<(), DenyCode> {
        let result = self.authorize_inner(src, dst, kind, len, now_ms);
        self.audit.push(AuditRecord {
            t_ms: now_ms,
            actor: Some(src),
            subject: Some(dst),
            op: AuditOp::Transfer(kind),
            outcome: result,
        });
        result
    }

    fn authorize_inner(
        &mut self,
        src: CellId,
        dst: CellId,
        kind: TransferKind,
        len: u32,
        now_ms: u64,
    ) -> Result<(), DenyCode> {
        let s_idx = self.policy.slot(src).ok_or(DenyCode::NoSuchCell)?;
        let d_idx = self.policy.slot(dst).ok_or(DenyCode::NoSuchCell)?;
        if s_idx == d_idx {
            return Err(DenyCode::NotPermitted);
        }
        let s_spec = self.policy.cells.get(s_idx).ok_or(DenyCode::NoSuchCell)?;
        let d_spec = self.policy.cells.get(d_idx).ok_or(DenyCode::NoSuchCell)?;
        // 1. The policy must link these two cells for this kind of data.
        if !s_spec.has_peer(dst, Proto::for_transfer(kind)) {
            return Err(DenyCode::NotPermitted);
        }
        // 2. Both must be running.
        if self.state_at(s_idx) != Some(CellState::Running)
            || self.state_at(d_idx) != Some(CellState::Running)
        {
            return Err(DenyCode::BadState);
        }
        // 3. Size limit: the smaller of the two cells' limits.
        let cap = s_spec.limits.max_transfer_bytes.min(d_spec.limits.max_transfer_bytes);
        if len > cap {
            return Err(DenyCode::TooLarge);
        }
        // 4. Rate limit on the sender. Every attempt that gets this far costs a token,
        //    so probing without a gesture burns the budget.
        let slot = self.slots.get_mut(s_idx).ok_or(DenyCode::NoSuchCell)?;
        if !slot.bucket.take(now_ms) {
            return Err(DenyCode::RateLimited);
        }
        // 5. A fresh, matching, single-use user gesture.
        self.consume_gesture(src, dst, kind, now_ms)
    }

    fn consume_gesture(
        &mut self,
        src: CellId,
        dst: CellId,
        kind: TransferKind,
        now_ms: u64,
    ) -> Result<(), DenyCode> {
        // Pick the newest matching gesture.
        let mut best: Option<(usize, u64)> = None;
        for (i, slot) in self.gestures.iter().enumerate() {
            if let Some(g) = slot {
                if g.src == src && g.dst == dst && g.kind == kind {
                    let newer = match best {
                        Some((_, t)) => g.issued_ms > t,
                        None => true,
                    };
                    if newer {
                        best = Some((i, g.issued_ms));
                    }
                }
            }
        }
        let (idx, _) = best.ok_or(DenyCode::NoUserGesture)?;
        // Single use: remove it *before* judging freshness, so it can never be replayed.
        let g = self
            .gestures
            .get_mut(idx)
            .and_then(|slot| slot.take())
            .ok_or(DenyCode::NoUserGesture)?;
        if now_ms < g.issued_ms {
            return Err(DenyCode::GestureExpired); // clock went backwards: fail closed
        }
        if now_ms - g.issued_ms > GESTURE_TTL_MS {
            return Err(DenyCode::GestureExpired);
        }
        Ok(())
    }

    fn purge_expired(&mut self, now_ms: u64) {
        for slot in self.gestures.iter_mut() {
            let stale = match slot {
                Some(g) => now_ms < g.issued_ms || now_ms - g.issued_ms > GESTURE_TTL_MS,
                None => false,
            };
            if stale {
                *slot = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use crate::reference::*;

    fn engine() -> Engine<'static> {
        Engine::new(POLICY).unwrap()
    }

    /// Boot a cell all the way to `Running` through the proper path.
    fn boot(e: &mut Engine<'_>, id: CellId) {
        assert_eq!(
            e.lifecycle(Requester::TrustedUi, LifecycleAction::Start, id, 0),
            Ok(Order::Boot(id))
        );
        e.running(id).unwrap();
    }

    fn ui_start(e: &mut Engine<'_>, id: CellId) -> Result<Order, DenyCode> {
        e.lifecycle(Requester::TrustedUi, LifecycleAction::Start, id, 0)
    }

    // ---- life-cycle ------------------------------------------------------------------

    #[test]
    fn start_stop_wipe_start() {
        let mut e = engine();
        boot(&mut e, PERSONAL);
        assert_eq!(e.state(PERSONAL), Some(CellState::Running));
        assert_eq!(
            e.lifecycle(Requester::TrustedUi, LifecycleAction::Stop, PERSONAL, 1),
            Ok(Order::Halt(PERSONAL))
        );
        assert_eq!(e.state(PERSONAL), Some(CellState::Stopping));
        assert_eq!(e.halted(PERSONAL), Ok(Order::Wipe(PERSONAL)));
        // Not allowed to boot again until the RAM has been wiped.
        assert_eq!(ui_start(&mut e, PERSONAL), Err(DenyCode::BadState));
        assert_eq!(e.wiped(PERSONAL), Ok(None));
        assert_eq!(ui_start(&mut e, PERSONAL), Ok(Order::Boot(PERSONAL)));
    }

    #[test]
    fn reset_boots_again_only_after_wipe() {
        let mut e = engine();
        boot(&mut e, BROWSER);
        assert_eq!(
            e.lifecycle(Requester::TrustedUi, LifecycleAction::Reset, BROWSER, 1),
            Ok(Order::Halt(BROWSER))
        );
        assert_eq!(e.halted(BROWSER), Ok(Order::Wipe(BROWSER)));
        assert_eq!(e.wiped(BROWSER), Ok(Some(Order::Boot(BROWSER))));
        assert_eq!(e.state(BROWSER), Some(CellState::Starting));
        e.running(BROWSER).unwrap();
    }

    #[test]
    fn completion_calls_are_only_accepted_in_the_right_state() {
        let mut e = engine();
        assert_eq!(e.running(PERSONAL), Err(DenyCode::BadState));
        assert_eq!(e.halted(PERSONAL), Err(DenyCode::BadState));
        assert_eq!(e.wiped(PERSONAL), Err(DenyCode::BadState));
        assert_eq!(e.fault(PERSONAL), Err(DenyCode::BadState));
        assert_eq!(e.running(CellId(200)), Err(DenyCode::NoSuchCell));
        boot(&mut e, PERSONAL);
        assert_eq!(e.wiped(PERSONAL), Err(DenyCode::BadState)); // not stopped
    }

    #[test]
    fn double_start_and_stop_of_stopped_cell_are_rejected() {
        let mut e = engine();
        assert_eq!(ui_start(&mut e, PERSONAL), Ok(Order::Boot(PERSONAL)));
        assert_eq!(ui_start(&mut e, PERSONAL), Err(DenyCode::BadState));
        assert_eq!(
            e.lifecycle(Requester::TrustedUi, LifecycleAction::Stop, WORK, 0),
            Err(DenyCode::BadState)
        );
    }

    #[test]
    fn ui_cannot_touch_system_cells() {
        let mut e = engine();
        assert_eq!(ui_start(&mut e, VAULT), Err(DenyCode::NotPermitted));
        assert_eq!(
            e.lifecycle(Requester::TrustedUi, LifecycleAction::Stop, UI, 0),
            Err(DenyCode::NotPermitted)
        );
    }

    #[test]
    fn unknown_cells_are_rejected() {
        let mut e = engine();
        assert_eq!(ui_start(&mut e, CellId(200)), Err(DenyCode::NoSuchCell));
        assert_eq!(
            e.lifecycle(Requester::Cell(CellId(200)), LifecycleAction::Start, WORK, 0),
            Err(DenyCode::NoSuchCell)
        );
    }

    #[test]
    fn cells_need_a_spawn_grant_to_start_others() {
        let mut e = engine();
        // browser has no Spawn grant.
        assert_eq!(
            e.lifecycle(Requester::Cell(BROWSER), LifecycleAction::Start, WORK, 0),
            Err(DenyCode::NotPermitted)
        );
        // personal may launch the disposable cell, but not work.
        assert_eq!(
            e.lifecycle(Requester::Cell(PERSONAL), LifecycleAction::Start, WORK, 0),
            Err(DenyCode::NotPermitted)
        );
        assert_eq!(
            e.lifecycle(Requester::Cell(PERSONAL), LifecycleAction::Start, DISPOSABLE, 0),
            Ok(Order::Boot(DISPOSABLE))
        );
    }

    #[test]
    fn a_cell_may_stop_itself_but_not_a_stranger() {
        let mut e = engine();
        boot(&mut e, BROWSER);
        boot(&mut e, WORK);
        assert_eq!(
            e.lifecycle(Requester::Cell(BROWSER), LifecycleAction::Stop, WORK, 0),
            Err(DenyCode::NotPermitted)
        );
        assert_eq!(
            e.lifecycle(Requester::Cell(BROWSER), LifecycleAction::Stop, BROWSER, 0),
            Ok(Order::Halt(BROWSER))
        );
    }

    #[test]
    fn fault_halts_and_forces_a_wipe() {
        let mut e = engine();
        boot(&mut e, UNTRUSTED);
        assert_eq!(e.fault(UNTRUSTED), Ok(Order::Halt(UNTRUSTED)));
        assert_eq!(e.halted(UNTRUSTED), Ok(Order::Wipe(UNTRUSTED)));
        assert_eq!(ui_start(&mut e, UNTRUSTED), Err(DenyCode::BadState));
        assert_eq!(e.wiped(UNTRUSTED), Ok(None));
        assert_eq!(ui_start(&mut e, UNTRUSTED), Ok(Order::Boot(UNTRUSTED)));
    }

    // ---- transfers -------------------------------------------------------------------

    fn two_running() -> Engine<'static> {
        let mut e = engine();
        boot(&mut e, PERSONAL);
        boot(&mut e, WORK);
        e
    }

    const CLIP: TransferKind = TransferKind::Clipboard;

    #[test]
    fn transfer_without_a_user_gesture_is_refused() {
        let mut e = two_running();
        assert_eq!(
            e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 100),
            Err(DenyCode::NoUserGesture)
        );
    }

    #[test]
    fn a_gesture_is_single_use() {
        let mut e = two_running();
        e.register_gesture(CLIP, PERSONAL, WORK, 7, 100).unwrap();
        assert_eq!(e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 200), Ok(()));
        // Replay: the same gesture cannot be used twice.
        assert_eq!(
            e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 250),
            Err(DenyCode::NoUserGesture)
        );
    }

    #[test]
    fn a_gesture_expires() {
        let mut e = two_running();
        e.register_gesture(CLIP, PERSONAL, WORK, 7, 100).unwrap();
        assert_eq!(
            e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 100 + GESTURE_TTL_MS + 1),
            Err(DenyCode::GestureExpired)
        );
        // An expired gesture is consumed too: it cannot come back to life.
        assert_eq!(
            e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 101),
            Err(DenyCode::NoUserGesture)
        );
    }

    #[test]
    fn the_expiry_boundary_is_inclusive() {
        let mut e = two_running();
        e.register_gesture(CLIP, PERSONAL, WORK, 7, 100).unwrap();
        assert_eq!(e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 100 + GESTURE_TTL_MS), Ok(()));
    }

    #[test]
    fn a_clock_that_goes_backwards_fails_closed() {
        let mut e = two_running();
        e.register_gesture(CLIP, PERSONAL, WORK, 7, 1_000).unwrap();
        assert_eq!(
            e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 500),
            Err(DenyCode::GestureExpired)
        );
    }

    #[test]
    fn a_gesture_is_bound_to_source_destination_and_kind() {
        let mut e = two_running();
        e.register_gesture(CLIP, PERSONAL, WORK, 7, 100).unwrap();
        // Different kind (File is also permitted by the policy, but was not what the user did).
        assert_eq!(
            e.authorize_transfer(PERSONAL, WORK, TransferKind::File, 10, 110),
            Err(DenyCode::NoUserGesture)
        );
        // Reverse direction.
        assert_eq!(
            e.authorize_transfer(WORK, PERSONAL, CLIP, 10, 120),
            Err(DenyCode::NoUserGesture)
        );
        // The real one still works.
        assert_eq!(e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 130), Ok(()));
    }

    #[test]
    fn the_newest_matching_gesture_wins() {
        let mut e = two_running();
        e.register_gesture(CLIP, PERSONAL, WORK, 1, 100).unwrap();
        e.register_gesture(CLIP, PERSONAL, WORK, 2, 2_000).unwrap();
        // At t=3200 the first gesture is 3100 ms old (expired) and the second is 1200 ms
        // old (fresh). Both are in the table; the newest one must be the one that is used.
        assert_eq!(e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 3_200), Ok(()));
    }

    #[test]
    fn no_peer_grant_means_no_transfer_and_no_gesture() {
        let mut e = engine();
        boot(&mut e, PERSONAL);
        boot(&mut e, UNTRUSTED);
        assert_eq!(
            e.register_gesture(CLIP, PERSONAL, UNTRUSTED, 1, 100),
            Err(DenyCode::NotPermitted)
        );
        assert_eq!(
            e.authorize_transfer(PERSONAL, UNTRUSTED, CLIP, 10, 100),
            Err(DenyCode::NotPermitted)
        );
        assert_eq!(
            e.authorize_transfer(UNTRUSTED, PERSONAL, CLIP, 10, 100),
            Err(DenyCode::NotPermitted)
        );
    }

    #[test]
    fn gestures_for_unknown_or_identical_cells_are_refused() {
        let mut e = two_running();
        assert_eq!(
            e.register_gesture(CLIP, PERSONAL, CellId(200), 1, 0),
            Err(DenyCode::NoSuchCell)
        );
        assert_eq!(
            e.register_gesture(CLIP, PERSONAL, PERSONAL, 1, 0),
            Err(DenyCode::NotPermitted)
        );
        assert_eq!(
            e.authorize_transfer(PERSONAL, PERSONAL, CLIP, 1, 0),
            Err(DenyCode::NotPermitted)
        );
    }

    #[test]
    fn both_cells_must_be_running() {
        let mut e = engine();
        boot(&mut e, PERSONAL); // work stays stopped
        e.register_gesture(CLIP, PERSONAL, WORK, 1, 100).unwrap();
        assert_eq!(e.authorize_transfer(PERSONAL, WORK, CLIP, 10, 110), Err(DenyCode::BadState));
    }

    #[test]
    fn size_limit_is_the_smaller_of_the_two_cells() {
        let mut e = engine();
        boot(&mut e, PERSONAL);
        boot(&mut e, BROWSER);
        // personal allows 1 MiB, browser only 64 KiB: URL of 70 000 bytes is too big.
        e.register_gesture(TransferKind::Url, PERSONAL, BROWSER, 1, 100).unwrap();
        assert_eq!(
            e.authorize_transfer(PERSONAL, BROWSER, TransferKind::Url, 70_000, 110),
            Err(DenyCode::TooLarge)
        );
        // A small one is fine (the gesture was not consumed by the refused attempt).
        assert_eq!(
            e.authorize_transfer(PERSONAL, BROWSER, TransferKind::Url, 2_000, 120),
            Ok(())
        );
    }

    #[test]
    fn rate_limit_blunts_probing_and_refills_over_time() {
        let mut e = two_running();
        for _ in 0..BUCKET_CAPACITY {
            assert_eq!(
                e.authorize_transfer(PERSONAL, WORK, CLIP, 1, 10),
                Err(DenyCode::NoUserGesture)
            );
        }
        assert_eq!(e.authorize_transfer(PERSONAL, WORK, CLIP, 1, 10), Err(DenyCode::RateLimited));
        // One second later one token is back.
        assert_eq!(
            e.authorize_transfer(PERSONAL, WORK, CLIP, 1, 10 + BUCKET_REFILL_MS),
            Err(DenyCode::NoUserGesture)
        );
        assert_eq!(
            e.authorize_transfer(PERSONAL, WORK, CLIP, 1, 10 + BUCKET_REFILL_MS),
            Err(DenyCode::RateLimited)
        );
    }

    #[test]
    fn bucket_arithmetic() {
        let mut b = Bucket::full();
        for _ in 0..BUCKET_CAPACITY {
            assert!(b.take(0));
        }
        assert!(!b.take(0));
        assert!(!b.take(BUCKET_REFILL_MS - 1));
        assert!(b.take(BUCKET_REFILL_MS)); // exactly one token
        assert!(!b.take(2 * BUCKET_REFILL_MS - 1)); // remainder is preserved, not rounded up
        assert!(b.take(2 * BUCKET_REFILL_MS));
        // A long idle period refills to the cap and no further.
        assert!(b.take(1_000_000_000));
        for _ in 0..(BUCKET_CAPACITY - 1) {
            assert!(b.take(1_000_000_000));
        }
        assert!(!b.take(1_000_000_000));
        // A clock that jumps backwards does not refill.
        assert!(!b.take(5));
    }

    #[test]
    fn the_gesture_table_is_bounded_and_recovers() {
        let mut e = two_running();
        for n in 0..MAX_PENDING_GESTURES as u32 {
            e.register_gesture(CLIP, PERSONAL, WORK, n, 100).unwrap();
        }
        assert_eq!(e.register_gesture(CLIP, PERSONAL, WORK, 99, 100), Err(DenyCode::Busy));
        // After the old ones expire there is room again.
        assert_eq!(e.register_gesture(CLIP, PERSONAL, WORK, 99, 100 + GESTURE_TTL_MS + 1), Ok(()));
    }

    #[test]
    fn a_nonce_cannot_be_registered_twice() {
        let mut e = two_running();
        e.register_gesture(CLIP, PERSONAL, WORK, 5, 100).unwrap();
        assert_eq!(e.register_gesture(CLIP, PERSONAL, WORK, 5, 110), Err(DenyCode::Busy));
    }

    // ---- audit -----------------------------------------------------------------------

    #[test]
    fn audit_records_decisions_oldest_first_and_wraps() {
        let mut e = two_running();
        let before = e.audit().total();
        let _ = e.authorize_transfer(PERSONAL, WORK, CLIP, 1, 1_000);
        let last = e.audit().iter().last().copied().unwrap();
        assert_eq!(e.audit().total(), before + 1);
        assert_eq!(last.actor, Some(PERSONAL));
        assert_eq!(last.subject, Some(WORK));
        assert_eq!(last.op, AuditOp::Transfer(CLIP));
        assert_eq!(last.outcome, Err(DenyCode::NoUserGesture));

        for i in 0..200u64 {
            let _ = e.authorize_transfer(PERSONAL, WORK, CLIP, 1, 2_000 + i);
        }
        assert_eq!(e.audit().iter().count(), AUDIT_LEN);
        let times: std::vec::Vec<u64> = e.audit().iter().map(|r| r.t_ms).collect();
        assert!(times.windows(2).all(|w| w[0] <= w[1]), "not oldest-first");
    }

    #[test]
    fn engine_refuses_an_invalid_policy() {
        use crate::model::{CellKind, CellSpec, Limits};
        const BAD_CELLS: [CellSpec; 1] = [CellSpec {
            id: CellId(1),
            name: "",
            kind: CellKind::Vm,
            trust: Trust::Standard,
            limits: Limits { ram_mib: 256, budget_us: 1_000, period_us: 100_000, max_transfer_bytes: 0 },
            caps: &[],
        }];
        let p = Policy { cores: 1, volumes: &[], cells: &BAD_CELLS };
        assert!(Engine::new(p).is_err());
    }
}
