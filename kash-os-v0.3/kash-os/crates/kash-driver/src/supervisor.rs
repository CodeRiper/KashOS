//! The driver supervisor: Kash's version of the MINIX 3 "reincarnation server".
//!
//! Drivers are the most bug-prone code in an operating system. In a microkernel a crashing
//! driver only takes itself down, and the supervisor brings a *fresh* copy back. Kash adds
//! three rules that matter for security:
//!
//! 1. **Wipe before restart.** A halted driver's memory, DMA window and IOMMU context are
//!    wiped before it may boot again. A compromised driver cannot leave anything behind for
//!    its next incarnation.
//! 2. **Exponential back-off.** Each recent fault doubles the delay before the next restart,
//!    so a driver cannot be used for a crash-loop denial of service or to probe the system
//!    by crashing it over and over.
//! 3. **Quarantine.** More than `max_restarts` faults inside the time window and the driver
//!    stays down until a human clears it. A driver that keeps crashing is not healthy.
//!
//! The supervisor never touches hardware. It returns [`DriverOrder`]s and the supervisor PD
//! carries them out, then reports back.

use crate::model::{DriverId, DriverSpec, FAULT_HISTORY, MAX_DRIVERS};

/// Where a driver is in its life.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DriverState {
    /// Not running, nothing pending.
    Stopped,
    /// Booting.
    Starting,
    /// Running.
    Running,
    /// A fault was reported; waiting for the PD to confirm it has really stopped.
    Halting,
    /// Stopped after a fault; will be restarted when its delay is over and it is wiped.
    Backoff,
    /// Too many faults. Stays down until a human clears it.
    Quarantined,
}

/// Work for the supervisor PD.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DriverOrder {
    /// Start the driver from a clean image. Report back with [`Supervisor::started`].
    Boot(DriverId),
    /// Stop the driver. Report back with [`Supervisor::halted`].
    Halt(DriverId),
    /// Zero the driver's memory and DMA window, reset its IOMMU context and the device.
    /// Report back with [`Supervisor::wiped`].
    Wipe(DriverId),
    /// Tell the trusted UI that this driver is quarantined.
    Quarantined(DriverId),
}

/// Why a supervisor call was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SupError {
    /// No such driver.
    NoSuchDriver,
    /// The driver is in the wrong state for this call.
    BadState,
    /// More drivers than `MAX_DRIVERS`.
    TooMany,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    state: DriverState,
    quarantine: bool,
    needs_wipe: bool,
    delay_ms: u64,
    restart_at_ms: u64,
    faults: [u64; FAULT_HISTORY],
    len: usize,
    next: usize,
}

impl Slot {
    const fn new() -> Self {
        Self {
            state: DriverState::Stopped,
            quarantine: false,
            needs_wipe: false,
            delay_ms: 0,
            restart_at_ms: 0,
            faults: [0; FAULT_HISTORY],
            len: 0,
            next: 0,
        }
    }

    fn record(&mut self, now_ms: u64) {
        if let Some(entry) = self.faults.get_mut(self.next) {
            *entry = now_ms;
        }
        self.next = (self.next + 1) % FAULT_HISTORY;
        if self.len < FAULT_HISTORY {
            self.len += 1;
        }
    }

    /// Faults inside the window. A timestamp from the "future" (the clock went backwards)
    /// counts as recent: when in doubt, assume the driver is crashing more, not less.
    fn recent(&self, now_ms: u64, window_ms: u64) -> usize {
        self.faults
            .iter()
            .take(self.len)
            .filter(|&&t| t > now_ms || now_ms - t <= window_ms)
            .count()
    }
}

/// The supervisor for one set of drivers.
pub struct Supervisor<'a> {
    specs: &'a [DriverSpec],
    slots: [Slot; MAX_DRIVERS],
}

impl<'a> Supervisor<'a> {
    /// Create a supervisor. All drivers start `Stopped`.
    pub fn new(specs: &'a [DriverSpec]) -> Result<Self, SupError> {
        if specs.len() > MAX_DRIVERS {
            return Err(SupError::TooMany);
        }
        Ok(Self { specs, slots: [Slot::new(); MAX_DRIVERS] })
    }

    fn idx(&self, id: DriverId) -> Result<usize, SupError> {
        self.specs
            .iter()
            .position(|d| d.id == id)
            .ok_or(SupError::NoSuchDriver)
    }

    fn slot_mut(&mut self, id: DriverId) -> Result<&mut Slot, SupError> {
        let i = self.idx(id)?;
        self.slots.get_mut(i).ok_or(SupError::NoSuchDriver)
    }

    /// Current state of a driver.
    pub fn state(&self, id: DriverId) -> Option<DriverState> {
        let i = self.idx(id).ok()?;
        self.slots.get(i).map(|s| s.state)
    }

    /// How many faults the driver had inside its restart window (for the UI).
    pub fn recent_faults(&self, id: DriverId, now_ms: u64) -> Option<usize> {
        let i = self.idx(id).ok()?;
        let window = u64::from(self.specs.get(i)?.restart.window_ms);
        self.slots.get(i).map(|s| s.recent(now_ms, window))
    }

    /// Start a stopped, wiped driver.
    pub fn start(&mut self, id: DriverId) -> Result<DriverOrder, SupError> {
        let slot = self.slot_mut(id)?;
        if slot.state != DriverState::Stopped || slot.needs_wipe {
            return Err(SupError::BadState);
        }
        slot.state = DriverState::Starting;
        Ok(DriverOrder::Boot(id))
    }

    /// The driver finished starting.
    pub fn started(&mut self, id: DriverId) -> Result<(), SupError> {
        let slot = self.slot_mut(id)?;
        if slot.state == DriverState::Starting {
            slot.state = DriverState::Running;
            Ok(())
        } else {
            Err(SupError::BadState)
        }
    }

    /// The driver crashed, hung, or violated its rules.
    pub fn fault(&mut self, id: DriverId, now_ms: u64) -> Result<DriverOrder, SupError> {
        let i = self.idx(id)?;
        let restart = self.specs.get(i).ok_or(SupError::NoSuchDriver)?.restart;
        let slot = self.slots.get_mut(i).ok_or(SupError::NoSuchDriver)?;
        match slot.state {
            DriverState::Starting | DriverState::Running => {}
            _ => return Err(SupError::BadState),
        }
        slot.record(now_ms);
        let recent = slot.recent(now_ms, u64::from(restart.window_ms));
        slot.quarantine = recent > usize::from(restart.max_restarts);
        // 1st recent fault: backoff_ms; 2nd: x2; 3rd: x4; ... capped at x64.
        let shift = recent.saturating_sub(1).min(6);
        slot.delay_ms = u64::from(restart.backoff_ms).saturating_mul(1u64 << shift);
        slot.state = DriverState::Halting;
        Ok(DriverOrder::Halt(id))
    }

    /// The driver has really stopped. Its memory must now be wiped.
    pub fn halted(&mut self, id: DriverId, now_ms: u64) -> Result<DriverOrder, SupError> {
        let slot = self.slot_mut(id)?;
        if slot.state != DriverState::Halting {
            return Err(SupError::BadState);
        }
        slot.needs_wipe = true;
        if slot.quarantine {
            slot.state = DriverState::Quarantined;
        } else {
            slot.state = DriverState::Backoff;
            slot.restart_at_ms = now_ms.saturating_add(slot.delay_ms);
        }
        Ok(DriverOrder::Wipe(id))
    }

    /// The wipe is done. For a quarantined driver the answer is a notice for the UI.
    pub fn wiped(&mut self, id: DriverId) -> Result<Option<DriverOrder>, SupError> {
        let slot = self.slot_mut(id)?;
        if !slot.needs_wipe {
            return Err(SupError::BadState);
        }
        slot.needs_wipe = false;
        if slot.state == DriverState::Quarantined {
            Ok(Some(DriverOrder::Quarantined(id)))
        } else {
            Ok(None)
        }
    }

    /// Call this regularly. Returns a `Boot` order for one driver whose back-off is over
    /// and whose memory is wiped. Call it again until it returns `None`.
    pub fn tick(&mut self, now_ms: u64) -> Option<DriverOrder> {
        for i in 0..self.specs.len() {
            let id = self.specs.get(i)?.id;
            if let Some(slot) = self.slots.get_mut(i) {
                if slot.state == DriverState::Backoff
                    && !slot.needs_wipe
                    && now_ms >= slot.restart_at_ms
                {
                    slot.state = DriverState::Starting;
                    return Some(DriverOrder::Boot(id));
                }
            }
        }
        None
    }

    /// A human decided to give a quarantined driver another chance. **The PD must only call
    /// this for a request that arrived from the trusted UI.**
    pub fn clear_quarantine(&mut self, id: DriverId) -> Result<(), SupError> {
        let slot = self.slot_mut(id)?;
        if slot.state != DriverState::Quarantined || slot.needs_wipe {
            return Err(SupError::BadState);
        }
        *slot = Slot::new();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use crate::model::{DriverClass, Mode, RestartPolicy, Role};

    const RS: RestartPolicy = RestartPolicy { max_restarts: 2, window_ms: 10_000, backoff_ms: 100 };
    const A: DriverId = DriverId(1);
    const B: DriverId = DriverId(2);

    const fn spec(id: u8, name: &'static str) -> DriverSpec {
        DriverSpec {
            id: DriverId(id),
            name,
            class: DriverClass::Net,
            mode: Mode::NativePd,
            mmio: &[],
            irqs: &[],
            dma: None,
            peers: &[Role::NetVirtualiser],
            ram_mib: 4,
            cpu_ppm: 1_000,
            restart: RS,
            debug_interface: false,
        }
    }

    static SPECS: [DriverSpec; 2] = [spec(1, "a"), spec(2, "b")];

    fn sup() -> Supervisor<'static> {
        Supervisor::new(&SPECS).unwrap()
    }

    /// Drive a driver all the way to Running.
    fn run(s: &mut Supervisor<'_>, id: DriverId) {
        assert_eq!(s.start(id), Ok(DriverOrder::Boot(id)));
        s.started(id).unwrap();
        assert_eq!(s.state(id), Some(DriverState::Running));
    }

    /// Crash it, halt it, wipe it. Returns the time it halted.
    fn crash(s: &mut Supervisor<'_>, id: DriverId, now: u64) {
        assert_eq!(s.fault(id, now), Ok(DriverOrder::Halt(id)));
        assert_eq!(s.halted(id, now), Ok(DriverOrder::Wipe(id)));
    }

    #[test]
    fn normal_start() {
        let mut s = sup();
        assert_eq!(s.state(A), Some(DriverState::Stopped));
        run(&mut s, A);
        assert_eq!(s.start(A), Err(SupError::BadState)); // already running
        assert_eq!(s.state(DriverId(99)), None);
        assert_eq!(s.start(DriverId(99)), Err(SupError::NoSuchDriver));
    }

    #[test]
    fn restart_needs_the_backoff_to_pass_and_the_wipe_to_finish() {
        let mut s = sup();
        run(&mut s, A);
        crash(&mut s, A, 1_000);
        assert_eq!(s.state(A), Some(DriverState::Backoff));
        // Not yet wiped: never restarts, even much later.
        assert_eq!(s.tick(1_000_000), None);
        assert_eq!(s.wiped(A), Ok(None));
        // Wiped, but the back-off (100 ms for the first fault) is not over.
        assert_eq!(s.tick(1_099), None);
        assert_eq!(s.tick(1_100), Some(DriverOrder::Boot(A)));
        assert_eq!(s.state(A), Some(DriverState::Starting));
        s.started(A).unwrap();
        assert_eq!(s.tick(2_000_000), None); // nothing else pending
    }

    #[test]
    fn the_delay_doubles_with_each_recent_fault() {
        let mut s = sup();
        run(&mut s, A);
        crash(&mut s, A, 0);
        s.wiped(A).unwrap();
        assert_eq!(s.tick(100), Some(DriverOrder::Boot(A))); // 100 ms
        s.started(A).unwrap();
        crash(&mut s, A, 1_000); // 2nd fault inside the window
        s.wiped(A).unwrap();
        assert_eq!(s.tick(1_199), None);
        assert_eq!(s.tick(1_200), Some(DriverOrder::Boot(A))); // 200 ms
    }

    #[test]
    fn a_crash_loop_ends_in_quarantine() {
        let mut s = sup();
        run(&mut s, A);
        for (i, t) in [0u64, 1_000, 2_000].into_iter().enumerate() {
            crash(&mut s, A, t);
            let note = s.wiped(A).unwrap();
            if i < 2 {
                assert_eq!(note, None);
                assert_eq!(s.state(A), Some(DriverState::Backoff));
                assert!(matches!(s.tick(t + 10_000), Some(DriverOrder::Boot(_))));
                s.started(A).unwrap();
            } else {
                // The third fault inside the window (max_restarts is 2): quarantine.
                assert_eq!(note, Some(DriverOrder::Quarantined(A)));
                assert_eq!(s.state(A), Some(DriverState::Quarantined));
            }
        }
        // It never comes back by itself, however long we wait, and cannot be started.
        assert_eq!(s.tick(u64::MAX), None);
        assert_eq!(s.start(A), Err(SupError::BadState));
        // Only a human can clear it, and only after the wipe.
        s.clear_quarantine(A).unwrap();
        assert_eq!(s.state(A), Some(DriverState::Stopped));
        assert_eq!(s.recent_faults(A, 3_000), Some(0));
        run(&mut s, A);
    }

    #[test]
    fn clearing_quarantine_before_the_wipe_is_refused() {
        let mut s = sup();
        run(&mut s, A);
        for t in [0u64, 100, 200] {
            crash(&mut s, A, t);
            if t < 200 {
                s.wiped(A).unwrap();
                s.tick(t + 100_000);
                s.started(A).unwrap();
            }
        }
        assert_eq!(s.state(A), Some(DriverState::Quarantined));
        assert_eq!(s.clear_quarantine(A), Err(SupError::BadState)); // still needs a wipe
        s.wiped(A).unwrap();
        assert_eq!(s.clear_quarantine(A), Ok(()));
        assert_eq!(s.clear_quarantine(A), Err(SupError::BadState)); // no longer quarantined
    }

    #[test]
    fn faults_spread_far_apart_never_cause_quarantine() {
        let mut s = sup();
        run(&mut s, A);
        for k in 0..20u64 {
            let t = k * 50_000; // window is 10 s
            crash(&mut s, A, t);
            assert_eq!(s.wiped(A), Ok(None));
            assert_eq!(s.state(A), Some(DriverState::Backoff));
            assert_eq!(s.tick(t + 100), Some(DriverOrder::Boot(A))); // always the first-fault delay
            s.started(A).unwrap();
        }
    }

    #[test]
    fn a_clock_that_goes_backwards_counts_old_faults_as_recent() {
        let mut s = sup();
        run(&mut s, A);
        crash(&mut s, A, 1_000_000);
        s.wiped(A).unwrap();
        s.tick(u64::MAX);
        s.started(A).unwrap();
        // "Now" is earlier than the recorded fault: still counted.
        assert_eq!(s.recent_faults(A, 5), Some(1));
    }

    #[test]
    fn calls_in_the_wrong_state_are_refused() {
        let mut s = sup();
        assert_eq!(s.fault(A, 0), Err(SupError::BadState)); // stopped
        assert_eq!(s.halted(A, 0), Err(SupError::BadState));
        assert_eq!(s.wiped(A), Err(SupError::BadState));
        assert_eq!(s.started(A), Err(SupError::BadState));
        run(&mut s, A);
        assert_eq!(s.halted(A, 0), Err(SupError::BadState)); // running, not halting
        assert_eq!(s.fault(A, 5), Ok(DriverOrder::Halt(A)));
        assert_eq!(s.fault(A, 6), Err(SupError::BadState)); // already halting
    }

    #[test]
    fn drivers_are_independent() {
        let mut s = sup();
        run(&mut s, A);
        run(&mut s, B);
        crash(&mut s, A, 0);
        assert_eq!(s.state(B), Some(DriverState::Running));
        assert_eq!(s.recent_faults(B, 0), Some(0));
    }

    #[test]
    fn too_many_drivers_are_refused() {
        static MANY: [DriverSpec; 25] = [spec(1, "x"); 25];
        assert_eq!(Supervisor::new(&MANY).err(), Some(SupError::TooMany));
    }
}
