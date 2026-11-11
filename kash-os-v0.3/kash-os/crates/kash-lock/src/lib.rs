//! # kash-lock
//!
//! Session security: who may get in, how fast they may guess, and when the machine puts its
//! data back "at rest". Modelled on what GrapheneOS ships (auto-reboot, duress PIN, failed
//! attempt throttling) and on the mistakes other projects have fixed in their own versions of
//! these features.
//!
//! ## States
//!
//! * `BeforeFirstUnlock` (BFU): freshly booted. The keys are **not** in memory. This is the
//!   safest state for a machine that is switched on.
//! * `Unlocked`: the user is in. Keys are in memory.
//! * `Locked`: the screen is locked after an unlock. Keys are still in memory (cells keep
//!   running), so after `auto_reboot_ms` the machine **reboots** to get back to BFU.
//! * `Wiped`: the keys are gone for good.
//!
//! ## Rules this crate enforces (each has a test)
//!
//! 1. **Count before you check.** [`Lock::begin_attempt`] increments the failure counter
//!    *before* the passphrase is checked. Persist [`Lock::snapshot`] **before** you verify.
//!    Then cutting the power in the middle of a guess cannot buy a free guess.
//! 2. **An interrupted last attempt counts as failed.** If the persisted counter has already
//!    reached the wipe threshold at boot, the keys are wiped.
//! 3. **Delays survive a reboot.** After a restart the delay for the stored failure count is
//!    applied again from boot time, so rebooting never shortens a lockout.
//! 4. **One guess at a time**, with a ticket, so overlapping requests cannot race the counter.
//! 5. **Duress works even while throttled** and can never be used to reset the counter.
//!    The vault compares the entered secret with the duress secret *first* (constant time) and
//!    calls [`Lock::duress`]. The duress secret must differ from the real one at enrolment;
//!    if they are equal the real one wins and nothing is wiped.
//! 6. **Fail closed on clock trouble.** If the clock goes backwards the machine locks and
//!    reboots rather than waiting longer.
//! 7. **BFU has no timers.** A freshly booted machine does not reboot itself in a loop.
//!
//! The crate does not know any secret and does no cryptography. The vault does the
//! comparison and tells this crate the result. `no_std`, no heap, no `unsafe`.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

/// Shortest allowed auto-reboot time: 10 minutes.
pub const MIN_AUTO_REBOOT_MS: u64 = 10 * 60 * 1000;
/// Longest allowed auto-reboot time: 72 hours.
pub const MAX_AUTO_REBOOT_MS: u64 = 72 * 60 * 60 * 1000;

/// Settings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    /// Lock after this long without activity (milliseconds).
    pub idle_lock_ms: u64,
    /// Reboot this long after locking (milliseconds), to return to BFU.
    pub auto_reboot_ms: u64,
    /// Failures that carry no delay.
    pub free_attempts: u32,
    /// Delay after the first delayed failure; doubles with every further failure.
    pub base_delay_ms: u64,
    /// Longest delay.
    pub max_delay_ms: u64,
    /// Wipe the keys at this many failures. 0 means never wipe.
    pub wipe_after: u32,
}

/// Why a [`Config`] was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigError {
    /// Idle lock under one second.
    IdleLockTooShort,
    /// Auto-reboot outside 10 minutes to 72 hours.
    AutoRebootOutOfRange,
    /// Delays under one second or `max < base`.
    BadDelays,
    /// A wipe threshold that is not larger than the free attempts.
    BadWipeThreshold,
}

impl Config {
    /// Strict defaults: lock after 5 minutes idle, reboot 18 hours after locking (the same
    /// default GrapheneOS uses), three free attempts, then 30 s doubling up to 1 h, and wipe
    /// after 20 failures.
    pub const fn strict() -> Self {
        Self {
            idle_lock_ms: 5 * 60 * 1000,
            auto_reboot_ms: 18 * 60 * 60 * 1000,
            free_attempts: 3,
            base_delay_ms: 30_000,
            max_delay_ms: 60 * 60 * 1000,
            wipe_after: 20,
        }
    }

    /// Check the settings.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.idle_lock_ms < 1_000 {
            return Err(ConfigError::IdleLockTooShort);
        }
        if self.auto_reboot_ms < MIN_AUTO_REBOOT_MS || self.auto_reboot_ms > MAX_AUTO_REBOOT_MS {
            return Err(ConfigError::AutoRebootOutOfRange);
        }
        if self.base_delay_ms < 1_000 || self.max_delay_ms < self.base_delay_ms {
            return Err(ConfigError::BadDelays);
        }
        if self.wipe_after != 0 && self.wipe_after <= self.free_attempts {
            return Err(ConfigError::BadWipeThreshold);
        }
        Ok(())
    }
}

/// The session state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Session {
    /// Booted, never unlocked. Keys are not in memory.
    BeforeFirstUnlock,
    /// Unlocked.
    Unlocked,
    /// Locked after an unlock.
    Locked,
    /// The keys are destroyed. Terminal state.
    Wiped,
}

/// The vault's answer to "was that the real passphrase?".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Wrong.
    Wrong,
    /// Correct.
    Correct,
}

/// Proof that an attempt was started with [`Lock::begin_attempt`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ticket(u32);

/// The result of a finished attempt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// In.
    Unlocked,
    /// Wrong. Try again after this long.
    Rejected {
        /// Delay before the next attempt is accepted (milliseconds).
        retry_after_ms: u64,
    },
    /// Too many failures: the keys were wiped.
    Wiped,
}

/// Why a call was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Too soon after a failure.
    Throttled {
        /// Time to wait (milliseconds).
        retry_after_ms: u64,
    },
    /// Not applicable in this state (for example: guessing while already unlocked).
    WrongState,
    /// The keys are gone.
    Wiped,
    /// Another attempt is still running.
    AttemptInProgress,
    /// The ticket does not belong to the running attempt.
    BadTicket,
}

/// Work for the vault, the UI and the rest of the system.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Order {
    /// Show the desktop.
    Unlock,
    /// Show the lock screen and stop sending input to cells.
    LockScreen,
    /// Take back every "this session only" permission (`kash-perm`'s `end_session`).
    RevokeSessionGrants,
    /// Empty the clipboard.
    ClearClipboard,
    /// Refuse new USB connections from now on (the USB policy also enforces this).
    BlockNewUsb,
    /// Reboot the machine (back to BFU). Zero RAM early in the next boot, before USB or any
    /// DMA device is enabled.
    Reboot,
    /// Destroy the key material. Irreversible.
    WipeKeys,
}

const MAX_ORDERS: usize = 8;

/// A short, fixed-size list of [`Order`]s.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OrderList {
    items: [Option<Order>; MAX_ORDERS],
    len: usize,
}

impl OrderList {
    /// An empty list.
    pub const fn new() -> Self {
        Self { items: [None; MAX_ORDERS], len: 0 }
    }

    fn push(&mut self, o: Order) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(o);
            self.len += 1;
        }
    }

    /// Number of orders.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Is the list empty?
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Is this order in the list?
    pub fn contains(&self, o: Order) -> bool {
        self.iter().any(|x| x == o)
    }

    /// The orders, in the order they must be carried out.
    pub fn iter(&self) -> impl Iterator<Item = Order> + '_ {
        self.items.iter().take(self.len).filter_map(|o| *o)
    }
}

impl Default for OrderList {
    fn default() -> Self {
        Self::new()
    }
}

/// What must be stored in tamper-resistant persistent storage (a TPM NV counter, a secure
/// element, or a sealed blob), **before** the passphrase is checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Snapshot {
    /// The failure counter, including an attempt that has started but not finished.
    pub failures: u32,
}

/// The session lock.
#[derive(Clone, Copy, Debug)]
pub struct Lock {
    cfg: Config,
    session: Session,
    failures: u32,
    next_allowed_ms: u64,
    pending: Option<u32>,
    next_ticket: u32,
    last_activity_ms: u64,
    locked_at_ms: u64,
    reboot_ordered: bool,
}

impl Lock {
    /// A freshly booted machine: BFU, no failures.
    pub fn new(cfg: Config) -> Result<Self, ConfigError> {
        cfg.validate()?;
        Ok(Self {
            cfg,
            session: Session::BeforeFirstUnlock,
            failures: 0,
            next_allowed_ms: 0,
            pending: None,
            next_ticket: 0,
            last_activity_ms: 0,
            locked_at_ms: 0,
            reboot_ordered: false,
        })
    }

    /// Boot with a stored failure counter. The delay for that many failures is applied from
    /// `now_ms` (boot time). If the counter already reached the wipe threshold the keys are
    /// wiped now: an interrupted last attempt counts as failed.
    pub fn restore(
        cfg: Config,
        failures: u32,
        now_ms: u64,
    ) -> Result<(Self, OrderList), ConfigError> {
        let mut lock = Self::new(cfg)?;
        lock.failures = failures;
        lock.next_allowed_ms = now_ms.saturating_add(lock.delay_for(failures));
        let mut orders = OrderList::new();
        if cfg.wipe_after != 0 && failures >= cfg.wipe_after {
            lock.session = Session::Wiped;
            orders.push(Order::WipeKeys);
        }
        Ok((lock, orders))
    }

    /// The session state.
    pub const fn session(&self) -> Session {
        self.session
    }

    /// The failure counter (including a running attempt).
    pub const fn failures(&self) -> u32 {
        self.failures
    }

    /// What to persist. Do this right after [`Lock::begin_attempt`], before checking.
    pub const fn snapshot(&self) -> Snapshot {
        Snapshot { failures: self.failures }
    }

    fn delay_for(&self, failures: u32) -> u64 {
        if failures <= self.cfg.free_attempts {
            return 0;
        }
        let n = failures - self.cfg.free_attempts - 1; // 0 for the first delayed failure
        let shift = n.min(32);
        self.cfg
            .base_delay_ms
            .saturating_mul(1u64 << shift)
            .min(self.cfg.max_delay_ms)
    }

    /// Start a guess. The counter is incremented *now*. Persist [`Lock::snapshot`] and only
    /// then check the passphrase.
    pub fn begin_attempt(&mut self, now_ms: u64) -> Result<Ticket, Refusal> {
        match self.session {
            Session::Wiped => return Err(Refusal::Wiped),
            Session::Unlocked => return Err(Refusal::WrongState),
            Session::BeforeFirstUnlock | Session::Locked => {}
        }
        if self.pending.is_some() {
            return Err(Refusal::AttemptInProgress);
        }
        if now_ms < self.next_allowed_ms {
            return Err(Refusal::Throttled { retry_after_ms: self.next_allowed_ms - now_ms });
        }
        self.failures = self.failures.saturating_add(1);
        self.next_ticket = self.next_ticket.wrapping_add(1);
        self.pending = Some(self.next_ticket);
        Ok(Ticket(self.next_ticket))
    }

    /// Finish a guess with the vault's verdict.
    pub fn finish_attempt(
        &mut self,
        ticket: Ticket,
        verdict: Verdict,
        now_ms: u64,
    ) -> Result<(Outcome, OrderList), Refusal> {
        if self.pending != Some(ticket.0) {
            return Err(Refusal::BadTicket);
        }
        self.pending = None;
        let mut orders = OrderList::new();
        match verdict {
            Verdict::Correct => {
                self.failures = 0;
                self.next_allowed_ms = 0;
                self.session = Session::Unlocked;
                self.last_activity_ms = now_ms;
                self.reboot_ordered = false;
                orders.push(Order::Unlock);
                Ok((Outcome::Unlocked, orders))
            }
            Verdict::Wrong => {
                if self.cfg.wipe_after != 0 && self.failures >= self.cfg.wipe_after {
                    self.session = Session::Wiped;
                    orders.push(Order::WipeKeys);
                    return Ok((Outcome::Wiped, orders));
                }
                let delay = self.delay_for(self.failures);
                self.next_allowed_ms = now_ms.saturating_add(delay);
                Ok((Outcome::Rejected { retry_after_ms: delay }, orders))
            }
        }
    }

    /// The entered secret matched the **duress** secret. Wipes the keys, in any state, even
    /// while throttled. It does not touch the failure counter and cannot be used to reset it.
    pub fn duress(&mut self) -> OrderList {
        self.wipe()
    }

    /// Panic wipe (a deliberate user action in the trusted UI).
    pub fn panic_wipe(&mut self) -> OrderList {
        self.wipe()
    }

    fn wipe(&mut self) -> OrderList {
        let mut orders = OrderList::new();
        if self.session != Session::Wiped {
            self.session = Session::Wiped;
            self.pending = None;
            orders.push(Order::WipeKeys);
        }
        orders
    }

    /// The user did something (keyboard, mouse). Postpones the idle lock.
    pub fn touch(&mut self, now_ms: u64) {
        if self.session == Session::Unlocked {
            self.last_activity_ms = now_ms;
        }
    }

    /// Lock now (the user pressed the lock key, or the idle timer fired).
    pub fn lock_now(&mut self, now_ms: u64) -> OrderList {
        let mut orders = OrderList::new();
        if self.session == Session::Unlocked {
            self.session = Session::Locked;
            self.locked_at_ms = now_ms;
            self.reboot_ordered = false;
            orders.push(Order::LockScreen);
            orders.push(Order::RevokeSessionGrants);
            orders.push(Order::ClearClipboard);
            orders.push(Order::BlockNewUsb);
        }
        orders
    }

    /// Call this regularly (for example once a second).
    pub fn tick(&mut self, now_ms: u64) -> OrderList {
        match self.session {
            Session::Unlocked => {
                // A clock that went backwards counts as "idle for ever": fail closed.
                let idle = now_ms.checked_sub(self.last_activity_ms).unwrap_or(u64::MAX);
                if idle >= self.cfg.idle_lock_ms {
                    return self.lock_now(now_ms);
                }
            }
            Session::Locked => {
                if !self.reboot_ordered {
                    let since = now_ms.checked_sub(self.locked_at_ms).unwrap_or(u64::MAX);
                    if since >= self.cfg.auto_reboot_ms {
                        self.reboot_ordered = true;
                        let mut orders = OrderList::new();
                        orders.push(Order::Reboot);
                        return orders;
                    }
                }
            }
            Session::BeforeFirstUnlock | Session::Wiped => {}
        }
        OrderList::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use std::vec::Vec;

    fn list(o: OrderList) -> Vec<Order> {
        o.iter().collect()
    }

    fn lock() -> Lock {
        Lock::new(Config::strict()).unwrap()
    }

    /// One complete guess.
    fn guess(l: &mut Lock, now: u64, v: Verdict) -> (Outcome, OrderList) {
        let t = l.begin_attempt(now).unwrap();
        l.finish_attempt(t, v, now).unwrap()
    }

    fn unlocked_at(now: u64) -> Lock {
        let mut l = lock();
        assert_eq!(guess(&mut l, now, Verdict::Correct).0, Outcome::Unlocked);
        l
    }

    #[test]
    fn config_validation() {
        assert_eq!(Config::strict().validate(), Ok(()));
        let c = Config::strict();
        assert_eq!(Config { idle_lock_ms: 999, ..c }.validate(), Err(ConfigError::IdleLockTooShort));
        assert_eq!(
            Config { auto_reboot_ms: MIN_AUTO_REBOOT_MS - 1, ..c }.validate(),
            Err(ConfigError::AutoRebootOutOfRange)
        );
        assert_eq!(
            Config { auto_reboot_ms: MAX_AUTO_REBOOT_MS + 1, ..c }.validate(),
            Err(ConfigError::AutoRebootOutOfRange)
        );
        assert_eq!(Config { base_delay_ms: 999, ..c }.validate(), Err(ConfigError::BadDelays));
        assert_eq!(
            Config { max_delay_ms: c.base_delay_ms - 1, ..c }.validate(),
            Err(ConfigError::BadDelays)
        );
        assert_eq!(
            Config { wipe_after: c.free_attempts, ..c }.validate(),
            Err(ConfigError::BadWipeThreshold)
        );
        assert_eq!(Config { wipe_after: 0, ..c }.validate(), Ok(())); // never wipe is allowed
        assert!(Lock::new(Config { idle_lock_ms: 0, ..c }).is_err());
    }

    #[test]
    fn the_delay_schedule() {
        let l = lock(); // free 3, base 30 s, cap 1 h
        for n in 0..=3 {
            assert_eq!(l.delay_for(n), 0, "failure {n}");
        }
        assert_eq!(l.delay_for(4), 30_000);
        assert_eq!(l.delay_for(5), 60_000);
        assert_eq!(l.delay_for(6), 120_000);
        assert_eq!(l.delay_for(10), 1_920_000);
        assert_eq!(l.delay_for(11), 3_600_000); // 3_840_000 capped
        assert_eq!(l.delay_for(1_000), 3_600_000);
        assert_eq!(l.delay_for(u32::MAX), 3_600_000);
    }

    #[test]
    fn a_fresh_machine_is_before_first_unlock_and_the_right_passphrase_gets_in() {
        let mut l = lock();
        assert_eq!(l.session(), Session::BeforeFirstUnlock);
        let (out, orders) = guess(&mut l, 100, Verdict::Correct);
        assert_eq!(out, Outcome::Unlocked);
        assert_eq!(list(orders), [Order::Unlock]);
        assert_eq!(l.session(), Session::Unlocked);
        assert_eq!(l.failures(), 0);
    }

    #[test]
    fn wrong_guesses_are_throttled_with_growing_delays() {
        let mut l = lock();
        for _ in 0..3 {
            assert_eq!(guess(&mut l, 0, Verdict::Wrong).0, Outcome::Rejected { retry_after_ms: 0 });
        }
        // Fourth failure: 30 s.
        assert_eq!(
            guess(&mut l, 0, Verdict::Wrong).0,
            Outcome::Rejected { retry_after_ms: 30_000 }
        );
        assert_eq!(
            l.begin_attempt(10_000).unwrap_err(),
            Refusal::Throttled { retry_after_ms: 20_000 }
        );
        // The refused attempt did not count.
        assert_eq!(l.failures(), 4);
        // After the delay: allowed again, and the next delay doubles.
        assert_eq!(
            guess(&mut l, 30_000, Verdict::Wrong).0,
            Outcome::Rejected { retry_after_ms: 60_000 }
        );
    }

    #[test]
    fn a_correct_guess_resets_the_counter_and_the_delay() {
        let mut l = lock();
        let mut now = 0;
        for _ in 0..5 {
            guess(&mut l, now, Verdict::Wrong);
            now += 10_000_000; // always past the delay
        }
        assert_eq!(l.failures(), 5);
        assert_eq!(guess(&mut l, now, Verdict::Correct).0, Outcome::Unlocked);
        assert_eq!(l.failures(), 0);
        assert_eq!(l.snapshot(), Snapshot { failures: 0 });
        assert!(!l.lock_now(now).is_empty());
        assert!(l.begin_attempt(now).is_ok()); // no leftover delay
    }

    #[test]
    fn only_one_guess_at_a_time_and_tickets_are_checked() {
        let mut l = lock();
        let t1 = l.begin_attempt(0).unwrap();
        assert_eq!(l.begin_attempt(0).unwrap_err(), Refusal::AttemptInProgress);
        assert_eq!(l.finish_attempt(Ticket(t1.0.wrapping_add(7)), Verdict::Correct, 0).unwrap_err(), Refusal::BadTicket);
        // The wrong ticket did not unlock anything or end the attempt.
        assert_eq!(l.session(), Session::BeforeFirstUnlock);
        assert!(l.finish_attempt(t1, Verdict::Wrong, 0).is_ok());
        // A ticket cannot be used twice.
        assert_eq!(l.finish_attempt(t1, Verdict::Correct, 0).unwrap_err(), Refusal::BadTicket);
        assert_eq!(l.session(), Session::BeforeFirstUnlock);
    }

    #[test]
    fn the_counter_goes_up_before_the_passphrase_is_checked() {
        let mut l = lock();
        let _t = l.begin_attempt(0).unwrap();
        // The attempt is still running, nothing has been checked, and it already counts.
        assert_eq!(l.failures(), 1);
        assert_eq!(l.snapshot(), Snapshot { failures: 1 });
    }

    #[test]
    fn cutting_the_power_does_not_buy_a_free_guess() {
        let mut l = lock();
        for _ in 0..4 {
            guess(&mut l, 0, Verdict::Wrong);
        }
        let _t = l.begin_attempt(30_000).unwrap(); // guess number 5 starts...
        let stored = l.snapshot(); // ...and is persisted before it is checked.
        assert_eq!(stored.failures, 5);
        // Power is cut. After the reboot the failure still counts, and the delay for it is
        // applied again from boot time.
        let (mut after, orders) = Lock::restore(Config::strict(), stored.failures, 1_000).unwrap();
        assert!(orders.is_empty());
        assert_eq!(after.failures(), 5);
        assert_eq!(
            after.begin_attempt(1_000).unwrap_err(),
            Refusal::Throttled { retry_after_ms: 60_000 }
        );
        assert!(after.begin_attempt(61_000).is_ok());
    }

    #[test]
    fn rebooting_does_not_shorten_a_lockout() {
        let (mut l, _) = Lock::restore(Config::strict(), 8, 5_000).unwrap();
        // 8 failures -> 30 s * 2^4 = 480 s, applied from boot.
        assert_eq!(
            l.begin_attempt(5_000).unwrap_err(),
            Refusal::Throttled { retry_after_ms: 480_000 }
        );
    }

    #[test]
    fn too_many_failures_wipe_the_keys() {
        let cfg = Config { wipe_after: 5, free_attempts: 1, ..Config::strict() };
        let mut l = Lock::new(cfg).unwrap();
        let mut now = 0;
        for i in 1..=4 {
            let (out, orders) = guess(&mut l, now, Verdict::Wrong);
            assert!(matches!(out, Outcome::Rejected { .. }), "attempt {i}");
            assert!(orders.is_empty());
            now += 10_000_000; // always past the delay
        }
        let (out, orders) = guess(&mut l, now, Verdict::Wrong);
        assert_eq!(out, Outcome::Wiped);
        assert_eq!(list(orders), [Order::WipeKeys]);
        assert_eq!(l.session(), Session::Wiped);
        assert_eq!(l.begin_attempt(now + 1).unwrap_err(), Refusal::Wiped);
    }

    #[test]
    fn the_last_permitted_attempt_can_still_succeed() {
        let cfg = Config { wipe_after: 5, free_attempts: 1, ..Config::strict() };
        let mut l = Lock::new(cfg).unwrap();
        let mut now = 0;
        for _ in 0..4 {
            guess(&mut l, now, Verdict::Wrong);
            now += 10_000_000;
        }
        assert_eq!(guess(&mut l, now, Verdict::Correct).0, Outcome::Unlocked);
        assert_eq!(l.session(), Session::Unlocked);
    }

    #[test]
    fn an_interrupted_last_attempt_counts_as_failed() {
        let cfg = Config { wipe_after: 5, free_attempts: 1, ..Config::strict() };
        let mut l = Lock::new(cfg).unwrap();
        let mut now = 0;
        for _ in 0..4 {
            guess(&mut l, now, Verdict::Wrong);
            now += 10_000_000;
        }
        let _t = l.begin_attempt(now).unwrap(); // attempt 5 starts, then the power dies
        let stored = l.snapshot();
        let (after, orders) = Lock::restore(cfg, stored.failures, 0).unwrap();
        assert_eq!(after.session(), Session::Wiped);
        assert_eq!(list(orders), [Order::WipeKeys]);
    }

    #[test]
    fn wipe_after_zero_means_never_wipe() {
        let cfg = Config { wipe_after: 0, ..Config::strict() };
        let (l, orders) = Lock::restore(cfg, u32::MAX, 0).unwrap();
        assert!(orders.is_empty());
        assert_eq!(l.session(), Session::BeforeFirstUnlock);
    }

    #[test]
    fn duress_wipes_in_every_state_even_while_throttled() {
        // While throttled.
        let mut l = lock();
        for _ in 0..4 {
            guess(&mut l, 0, Verdict::Wrong);
        }
        assert!(matches!(l.begin_attempt(1), Err(Refusal::Throttled { .. })));
        assert_eq!(list(l.duress()), [Order::WipeKeys]);
        assert_eq!(l.session(), Session::Wiped);
        // From unlocked and locked states.
        let mut u = unlocked_at(0);
        assert_eq!(list(u.duress()), [Order::WipeKeys]);
        let mut k = unlocked_at(0);
        k.lock_now(10);
        assert_eq!(list(k.duress()), [Order::WipeKeys]);
        // Once wiped there is nothing more to do (and nothing can be unlocked).
        assert!(l.duress().is_empty());
        assert_eq!(l.begin_attempt(0).unwrap_err(), Refusal::Wiped);
    }

    #[test]
    fn duress_while_an_attempt_is_running_cancels_it() {
        let mut l = lock();
        let t = l.begin_attempt(0).unwrap();
        l.duress();
        // The vault's "correct" answer for the interrupted attempt must not unlock a wiped system.
        assert_eq!(l.finish_attempt(t, Verdict::Correct, 0).unwrap_err(), Refusal::BadTicket);
        assert_eq!(l.session(), Session::Wiped);
    }

    #[test]
    fn panic_wipe_works_like_duress() {
        let mut l = unlocked_at(0);
        assert_eq!(list(l.panic_wipe()), [Order::WipeKeys]);
        assert_eq!(l.session(), Session::Wiped);
    }

    #[test]
    fn idle_lock_and_touch() {
        let mut l = unlocked_at(0);
        assert!(l.tick(299_999).is_empty());
        let orders = l.tick(300_000);
        assert_eq!(
            list(orders),
            [Order::LockScreen, Order::RevokeSessionGrants, Order::ClearClipboard, Order::BlockNewUsb]
        );
        assert_eq!(l.session(), Session::Locked);

        let mut m = unlocked_at(0);
        m.touch(200_000);
        assert!(m.tick(400_000).is_empty()); // only 200 s idle
        assert!(!m.tick(500_000).is_empty()); // 300 s idle
        assert_eq!(m.session(), Session::Locked);
    }

    #[test]
    fn touching_a_locked_machine_does_not_unlock_it() {
        let mut l = unlocked_at(0);
        l.lock_now(1_000);
        l.touch(2_000);
        assert_eq!(l.session(), Session::Locked);
        assert!(l.lock_now(3_000).is_empty()); // already locked
    }

    #[test]
    fn auto_reboot_fires_once_and_not_before_its_time() {
        let mut l = unlocked_at(0);
        l.lock_now(1_000);
        let h18 = 18 * 60 * 60 * 1000;
        assert!(l.tick(1_000 + h18 - 1).is_empty());
        assert_eq!(list(l.tick(1_000 + h18)), [Order::Reboot]);
        assert!(l.tick(1_000 + h18 + 1).is_empty()); // not repeated
        assert!(l.tick(u64::MAX).is_empty());
    }

    #[test]
    fn unlocking_again_cancels_a_pending_reboot_and_restarts_the_clock() {
        let mut l = unlocked_at(0);
        l.lock_now(1_000);
        let h18 = 18 * 60 * 60 * 1000;
        assert_eq!(list(l.tick(1_000 + h18)), [Order::Reboot]);
        // The reboot has not happened yet and the user unlocks in time.
        assert_eq!(guess(&mut l, 1_000 + h18 + 5, Verdict::Correct).0, Outcome::Unlocked);
        l.lock_now(2_000_000_000);
        assert!(l.tick(2_000_000_001).is_empty());
        assert_eq!(list(l.tick(2_000_000_000 + h18)), [Order::Reboot]);
    }

    #[test]
    fn a_freshly_booted_machine_never_reboots_itself() {
        let mut l = lock();
        assert!(l.tick(u64::MAX).is_empty());
        assert_eq!(l.session(), Session::BeforeFirstUnlock);
    }

    #[test]
    fn a_clock_that_goes_backwards_locks_and_reboots() {
        let mut l = unlocked_at(1_000_000);
        assert!(!l.tick(5).is_empty()); // "now" is before the last activity: lock
        assert_eq!(l.session(), Session::Locked);
        // Locked at t=5 in the new timeline; now the clock jumps back again.
        let mut k = unlocked_at(1_000_000);
        k.lock_now(1_000_000);
        assert_eq!(list(k.tick(5)), [Order::Reboot]);
    }

    #[test]
    fn guessing_is_refused_while_unlocked() {
        let mut l = unlocked_at(0);
        assert_eq!(l.begin_attempt(1).unwrap_err(), Refusal::WrongState);
    }

    #[test]
    fn an_unlock_from_the_locked_state_needs_the_passphrase_and_obeys_the_throttle() {
        let mut l = unlocked_at(0);
        l.lock_now(10);
        for _ in 0..4 {
            guess(&mut l, 20, Verdict::Wrong);
        }
        assert!(matches!(l.begin_attempt(21), Err(Refusal::Throttled { .. })));
        assert_eq!(guess(&mut l, 30_020, Verdict::Correct).0, Outcome::Unlocked);
    }

    #[test]
    fn order_list_is_bounded() {
        let mut o = OrderList::new();
        for _ in 0..(MAX_ORDERS + 5) {
            o.push(Order::Reboot);
        }
        assert_eq!(o.len(), MAX_ORDERS);
        assert!(o.contains(Order::Reboot));
        assert!(!o.contains(Order::WipeKeys));
    }
}
