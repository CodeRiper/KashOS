//! The permission broker: the run-time half of the app permission model.
//!
//! * **Default deny.** Every permission of every app starts as `Denied`.
//! * **Only the trusted UI changes grants.** An app (or a cell) that calls
//!   [`Broker::set_grant`] is refused. Apps can only *ask* ([`Broker::request`]).
//! * **Three gates, all must open.** Declared in the manifest, below the cell's ceiling,
//!   and currently granted by the user.
//! * **Revocation is immediate.** Lowering a grant while the permission is in use queues a
//!   [`PermOrder::Cut`] and the data stops. If the queue ever overflows, the broker says
//!   [`PermOrder::CutEverything`] (fail closed).
//! * **Indicators the app cannot hide.** [`Broker::active_indicators`] lists every sensor in
//!   use, for the trusted UI to draw.
//! * **Session grants end at lock.** [`Broker::end_session`] turns "this session only" grants
//!   back into "ask me" (and cuts them off if in use).
//! * **A log without content.** Who asked for what, and what was decided.

use kash_policy::Policy;

use crate::model::{
    ceiling_allows, validate_apps, AppError, AppId, AppManifest, Permission, MAX_APPS, PERM_SLOTS,
};

/// The user's decision for one permission of one app.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Grant {
    /// No. (The default.)
    Denied,
    /// Ask me when the app wants it.
    Ask,
    /// Yes, until the session ends (lock).
    Session,
    /// Yes, until I change my mind.
    Always,
}

/// Why something was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DenyReason {
    /// No such app.
    NoSuchApp,
    /// The manifest never declared this permission.
    NotDeclared,
    /// The cell's policy does not allow it.
    AboveCeiling,
    /// The user said no (or never said yes).
    UserDenied,
    /// The user must be asked first.
    NeedsPrompt,
    /// Only the trusted UI may do this.
    NotPermitted,
    /// The permission is not currently in use.
    NotInUse,
}

/// The answer to "may this app have this permission now?".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    /// Yes.
    Allow,
    /// Show the user a prompt in the trusted UI.
    Prompt,
    /// No.
    Deny(DenyReason),
}

/// Who is calling.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Actor {
    /// The trusted UI (a human). The PD must only create this for the UI channel.
    TrustedUi,
    /// An app (identified by the channel it called on).
    App(AppId),
}

/// Work for the services that deliver data (sensor service, network gate, storage service).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PermOrder {
    /// Stop giving this app this permission, right now.
    Cut {
        /// The app.
        app: AppId,
        /// The permission.
        perm: Permission,
    },
    /// The queue overflowed: stop everything, then re-read [`Broker::effective`] for each app.
    CutEverything,
}

/// What an app may use at this moment (for example, to build its sandbox).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Effective {
    allowed: [bool; PERM_SLOTS],
}

impl Effective {
    /// Nothing allowed.
    pub const fn none() -> Self {
        Self { allowed: [false; PERM_SLOTS] }
    }

    /// The same set plus one permission (for tests and tools).
    pub fn with(mut self, perm: Permission) -> Self {
        if let Some(slot) = perm.slot().and_then(|s| self.allowed.get_mut(s)) {
            *slot = true;
        }
        self
    }

    /// Is this permission allowed?
    pub fn allows(&self, perm: Permission) -> bool {
        perm.slot()
            .and_then(|s| self.allowed.get(s))
            .copied()
            .unwrap_or(false)
    }
}

/// Number of audit records kept.
pub const PERM_AUDIT_LEN: usize = 64;

/// What happened.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PermEvent {
    /// The user set a grant.
    Set(Grant),
    /// A change or use was refused.
    Refused(DenyReason),
    /// An app started using a permission.
    UseBegan,
    /// It stopped.
    UseEnded,
    /// It was cut off by a revocation.
    CutOff,
}

/// One log entry. There is no data in it, only who, what and the decision.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PermAuditRecord {
    /// Time (milliseconds, as given by the caller).
    pub t_ms: u64,
    /// The app.
    pub app: AppId,
    /// The permission.
    pub perm: Permission,
    /// What happened.
    pub event: PermEvent,
}

/// A fixed-size ring of [`PermAuditRecord`]s.
#[derive(Clone, Debug)]
pub struct PermAudit {
    buf: [Option<PermAuditRecord>; PERM_AUDIT_LEN],
    next: usize,
    total: u64,
}

impl PermAudit {
    fn new() -> Self {
        Self { buf: [None; PERM_AUDIT_LEN], next: 0, total: 0 }
    }

    fn push(&mut self, r: PermAuditRecord) {
        if let Some(slot) = self.buf.get_mut(self.next) {
            *slot = Some(r);
        }
        self.next = (self.next + 1) % PERM_AUDIT_LEN;
        self.total = self.total.saturating_add(1);
    }

    /// Number of records ever written.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// The records still kept, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &PermAuditRecord> + '_ {
        let (newer, older) = self.buf.split_at(self.next);
        older.iter().chain(newer.iter()).filter_map(Option::as_ref)
    }
}

const QUEUE_LEN: usize = MAX_APPS * PERM_SLOTS;

/// The broker for one set of apps.
pub struct Broker<'a> {
    policy: Policy<'a>,
    apps: &'a [AppManifest],
    grants: [[Grant; PERM_SLOTS]; MAX_APPS],
    in_use: [[bool; PERM_SLOTS]; MAX_APPS],
    queue: [Option<PermOrder>; QUEUE_LEN],
    q_head: usize,
    q_len: usize,
    q_overflow: bool,
    audit: PermAudit,
}

impl<'a> Broker<'a> {
    /// Validate the apps against the cell policy and build a broker. Everything is denied.
    pub fn new(policy: Policy<'a>, apps: &'a [AppManifest]) -> Result<Self, AppError> {
        validate_apps(&policy, apps)?;
        Ok(Self {
            policy,
            apps,
            grants: [[Grant::Denied; PERM_SLOTS]; MAX_APPS],
            in_use: [[false; PERM_SLOTS]; MAX_APPS],
            queue: [None; QUEUE_LEN],
            q_head: 0,
            q_len: 0,
            q_overflow: false,
            audit: PermAudit::new(),
        })
    }

    /// The decision log.
    pub fn audit(&self) -> &PermAudit {
        &self.audit
    }

    fn app_idx(&self, id: AppId) -> Option<usize> {
        self.apps.iter().position(|a| a.id == id)
    }

    /// Declared and below the ceiling? Returns the slot.
    fn gate(&self, idx: usize, perm: Permission) -> Result<usize, DenyReason> {
        let app = self.apps.get(idx).ok_or(DenyReason::NoSuchApp)?;
        let slot = perm.slot().ok_or(DenyReason::NotDeclared)?;
        if !app.requests.contains(&perm) {
            return Err(DenyReason::NotDeclared);
        }
        let cell = self.policy.cell(app.cell).ok_or(DenyReason::AboveCeiling)?;
        if !ceiling_allows(cell, app, perm) {
            return Err(DenyReason::AboveCeiling);
        }
        Ok(slot)
    }

    fn grant_at(&self, idx: usize, slot: usize) -> Option<Grant> {
        self.grants.get(idx).and_then(|g| g.get(slot)).copied()
    }

    fn log(&mut self, t_ms: u64, app: AppId, perm: Permission, event: PermEvent) {
        self.audit.push(PermAuditRecord { t_ms, app, perm, event });
    }

    /// May this app have this permission now? Never changes anything.
    pub fn request(&self, app: AppId, perm: Permission) -> Decision {
        let Some(idx) = self.app_idx(app) else {
            return Decision::Deny(DenyReason::NoSuchApp);
        };
        match self.gate(idx, perm) {
            Err(reason) => Decision::Deny(reason),
            Ok(slot) => match self.grant_at(idx, slot) {
                None | Some(Grant::Denied) => Decision::Deny(DenyReason::UserDenied),
                Some(Grant::Ask) => Decision::Prompt,
                Some(Grant::Session) | Some(Grant::Always) => Decision::Allow,
            },
        }
    }

    /// Everything this app may use at this moment.
    pub fn effective(&self, app: AppId) -> Option<Effective> {
        self.app_idx(app)?;
        let mut eff = Effective::none();
        for slot in 0..PERM_SLOTS {
            if let Some(perm) = Permission::from_slot(slot) {
                if self.request(app, perm) == Decision::Allow {
                    eff = eff.with(perm);
                }
            }
        }
        Some(eff)
    }

    fn push_order(&mut self, order: PermOrder) {
        if self.q_len >= QUEUE_LEN {
            self.q_overflow = true;
            return;
        }
        let tail = (self.q_head + self.q_len) % QUEUE_LEN;
        if let Some(slot) = self.queue.get_mut(tail) {
            *slot = Some(order);
            self.q_len += 1;
        }
    }

    /// If this permission is in use, stop it and queue the cut-off.
    fn cut_if_in_use(&mut self, idx: usize, slot: usize, now_ms: u64) {
        let was_in_use = self
            .in_use
            .get_mut(idx)
            .and_then(|row| row.get_mut(slot))
            .map(|flag| core::mem::replace(flag, false))
            .unwrap_or(false);
        if !was_in_use {
            return;
        }
        let app = self.apps.get(idx).map(|a| a.id);
        if let (Some(app), Some(perm)) = (app, Permission::from_slot(slot)) {
            self.push_order(PermOrder::Cut { app, perm });
            self.log(now_ms, app, perm, PermEvent::CutOff);
        }
    }

    /// Change a grant. **Only the trusted UI may do this**; anyone else is refused. The
    /// permission must be declared and below the cell's ceiling: the user cannot grant what
    /// the cell's policy forbids.
    pub fn set_grant(
        &mut self,
        actor: Actor,
        app: AppId,
        perm: Permission,
        level: Grant,
        now_ms: u64,
    ) -> Result<(), DenyReason> {
        if actor != Actor::TrustedUi {
            self.log(now_ms, app, perm, PermEvent::Refused(DenyReason::NotPermitted));
            return Err(DenyReason::NotPermitted);
        }
        let idx = self.app_idx(app).ok_or(DenyReason::NoSuchApp)?;
        let slot = match self.gate(idx, perm) {
            Ok(slot) => slot,
            Err(reason) => {
                self.log(now_ms, app, perm, PermEvent::Refused(reason));
                return Err(reason);
            }
        };
        if let Some(g) = self.grants.get_mut(idx).and_then(|row| row.get_mut(slot)) {
            *g = level;
        }
        self.log(now_ms, app, perm, PermEvent::Set(level));
        if matches!(level, Grant::Denied | Grant::Ask) {
            self.cut_if_in_use(idx, slot, now_ms);
        }
        Ok(())
    }

    /// Take back everything from one app. **Trusted UI only.**
    pub fn revoke_all(&mut self, actor: Actor, app: AppId, now_ms: u64) -> Result<(), DenyReason> {
        if actor != Actor::TrustedUi {
            self.log(now_ms, app, Permission::Background, PermEvent::Refused(DenyReason::NotPermitted));
            return Err(DenyReason::NotPermitted);
        }
        let idx = self.app_idx(app).ok_or(DenyReason::NoSuchApp)?;
        for slot in 0..PERM_SLOTS {
            if let Some(g) = self.grants.get_mut(idx).and_then(|row| row.get_mut(slot)) {
                *g = Grant::Denied;
            }
            self.cut_if_in_use(idx, slot, now_ms);
        }
        Ok(())
    }

    /// The session ended (the screen locked): "this session only" grants go back to "ask me",
    /// and anything in use under such a grant is cut off.
    pub fn end_session(&mut self, now_ms: u64) {
        for idx in 0..self.apps.len() {
            for slot in 0..PERM_SLOTS {
                let was_session = self.grant_at(idx, slot) == Some(Grant::Session);
                if was_session {
                    if let Some(g) = self.grants.get_mut(idx).and_then(|row| row.get_mut(slot)) {
                        *g = Grant::Ask;
                    }
                    self.cut_if_in_use(idx, slot, now_ms);
                }
            }
        }
    }

    /// An app starts using a permission (opens the microphone, connects to the network...).
    /// Only possible while the decision is `Allow`. While in use, sensors show an indicator.
    pub fn begin_use(
        &mut self,
        app: AppId,
        perm: Permission,
        now_ms: u64,
    ) -> Result<(), DenyReason> {
        match self.request(app, perm) {
            Decision::Allow => {}
            Decision::Prompt => {
                self.log(now_ms, app, perm, PermEvent::Refused(DenyReason::NeedsPrompt));
                return Err(DenyReason::NeedsPrompt);
            }
            Decision::Deny(reason) => {
                self.log(now_ms, app, perm, PermEvent::Refused(reason));
                return Err(reason);
            }
        }
        let idx = self.app_idx(app).ok_or(DenyReason::NoSuchApp)?;
        let slot = perm.slot().ok_or(DenyReason::NotDeclared)?;
        if let Some(flag) = self.in_use.get_mut(idx).and_then(|row| row.get_mut(slot)) {
            *flag = true;
        }
        self.log(now_ms, app, perm, PermEvent::UseBegan);
        Ok(())
    }

    /// An app stops using a permission.
    pub fn end_use(&mut self, app: AppId, perm: Permission, now_ms: u64) -> Result<(), DenyReason> {
        let idx = self.app_idx(app).ok_or(DenyReason::NoSuchApp)?;
        let slot = perm.slot().ok_or(DenyReason::NotDeclared)?;
        let was = self
            .in_use
            .get_mut(idx)
            .and_then(|row| row.get_mut(slot))
            .map(|flag| core::mem::replace(flag, false))
            .unwrap_or(false);
        if !was {
            return Err(DenyReason::NotInUse);
        }
        self.log(now_ms, app, perm, PermEvent::UseEnded);
        Ok(())
    }

    /// Fill `out` with the sensors currently in use (for the trusted UI's indicators).
    /// Returns how many sensors are in use in total, which can be more than `out` holds.
    pub fn active_indicators(&self, out: &mut [Option<(AppId, Permission)>]) -> usize {
        let mut total = 0usize;
        for (idx, app) in self.apps.iter().enumerate() {
            for slot in 0..PERM_SLOTS {
                let active = self
                    .in_use
                    .get(idx)
                    .and_then(|row| row.get(slot))
                    .copied()
                    .unwrap_or(false);
                if !active {
                    continue;
                }
                if let Some(perm) = Permission::from_slot(slot) {
                    if perm.is_sensor() {
                        if let Some(entry) = out.get_mut(total) {
                            *entry = Some((app.id, perm));
                        }
                        total += 1;
                    }
                }
            }
        }
        total
    }

    /// The next cut-off to carry out, or `None`. Call this in a loop after every call that
    /// may have revoked something.
    pub fn next_order(&mut self) -> Option<PermOrder> {
        if self.q_overflow {
            // Some cut-offs were lost. Cut everything and let the services re-synchronise.
            self.q_overflow = false;
            self.q_head = 0;
            self.q_len = 0;
            for entry in self.queue.iter_mut() {
                *entry = None;
            }
            for row in self.in_use.iter_mut() {
                for flag in row.iter_mut() {
                    *flag = false;
                }
            }
            return Some(PermOrder::CutEverything);
        }
        if self.q_len == 0 {
            return None;
        }
        let order = self.queue.get_mut(self.q_head).and_then(|slot| slot.take());
        self.q_head = (self.q_head + 1) % QUEUE_LEN;
        self.q_len -= 1;
        order
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use crate::model::ScopeId;
    use crate::reference::{APPS, CLOCK, MAIL, PDF, VIEWER, WEB};
    use kash_policy::reference::POLICY;

    fn broker() -> Broker<'static> {
        Broker::new(POLICY, &APPS).unwrap()
    }

    fn drain(b: &mut Broker<'_>) -> std::vec::Vec<PermOrder> {
        let mut v = std::vec::Vec::new();
        while let Some(o) = b.next_order() {
            v.push(o);
        }
        v
    }

    const UI: Actor = Actor::TrustedUi;

    #[test]
    fn everything_starts_denied() {
        let b = broker();
        assert_eq!(b.request(MAIL, Permission::Network), Decision::Deny(DenyReason::UserDenied));
        assert_eq!(b.request(WEB, Permission::Camera), Decision::Deny(DenyReason::UserDenied));
        assert_eq!(b.request(CLOCK, Permission::Background), Decision::Deny(DenyReason::UserDenied));
        assert_eq!(b.effective(WEB), Some(Effective::none()));
        assert_eq!(b.effective(AppId(99)), None);
    }

    #[test]
    fn undeclared_permissions_are_refused_without_even_a_prompt() {
        let mut b = broker();
        // The PDF viewer never declared the network.
        assert_eq!(b.request(PDF, Permission::Network), Decision::Deny(DenyReason::NotDeclared));
        assert_eq!(
            b.set_grant(UI, PDF, Permission::Network, Grant::Always, 0),
            Err(DenyReason::NotDeclared)
        );
        assert_eq!(b.request(PDF, Permission::Network), Decision::Deny(DenyReason::NotDeclared));
        // Scope numbers that do not exist.
        assert_eq!(
            b.request(PDF, Permission::Storage(ScopeId(3))),
            Decision::Deny(DenyReason::NotDeclared)
        );
        assert_eq!(
            b.request(AppId(99), Permission::Network),
            Decision::Deny(DenyReason::NoSuchApp)
        );
        assert_eq!(
            b.set_grant(UI, AppId(99), Permission::Network, Grant::Always, 0),
            Err(DenyReason::NoSuchApp)
        );
    }

    #[test]
    fn only_the_trusted_ui_can_change_grants() {
        let mut b = broker();
        for actor in [Actor::App(MAIL), Actor::App(WEB), Actor::App(AppId(99))] {
            assert_eq!(
                b.set_grant(actor, MAIL, Permission::Network, Grant::Always, 5),
                Err(DenyReason::NotPermitted)
            );
            assert_eq!(b.revoke_all(actor, MAIL, 5), Err(DenyReason::NotPermitted));
        }
        assert_eq!(b.request(MAIL, Permission::Network), Decision::Deny(DenyReason::UserDenied));
        // The refusals are in the log.
        let last = b.audit().iter().last().copied().unwrap();
        assert_eq!(last.event, PermEvent::Refused(DenyReason::NotPermitted));
    }

    #[test]
    fn the_grant_levels() {
        let mut b = broker();
        b.set_grant(UI, MAIL, Permission::Network, Grant::Ask, 1).unwrap();
        assert_eq!(b.request(MAIL, Permission::Network), Decision::Prompt);
        assert_eq!(b.begin_use(MAIL, Permission::Network, 2), Err(DenyReason::NeedsPrompt));
        b.set_grant(UI, MAIL, Permission::Network, Grant::Session, 3).unwrap();
        assert_eq!(b.request(MAIL, Permission::Network), Decision::Allow);
        b.set_grant(UI, MAIL, Permission::Network, Grant::Always, 4).unwrap();
        assert_eq!(b.request(MAIL, Permission::Network), Decision::Allow);
        assert!(b.effective(MAIL).unwrap().allows(Permission::Network));
        assert!(!b.effective(MAIL).unwrap().allows(Permission::Audio));
        b.set_grant(UI, MAIL, Permission::Network, Grant::Denied, 5).unwrap();
        assert_eq!(b.request(MAIL, Permission::Network), Decision::Deny(DenyReason::UserDenied));
        assert_eq!(b.begin_use(MAIL, Permission::Network, 6), Err(DenyReason::UserDenied));
    }

    #[test]
    fn one_apps_grants_never_leak_to_another_app() {
        let mut b = broker();
        b.set_grant(UI, WEB, Permission::Network, Grant::Always, 0).unwrap();
        assert_eq!(b.request(MAIL, Permission::Network), Decision::Deny(DenyReason::UserDenied));
        assert_eq!(b.request(VIEWER, Permission::Network), Decision::Deny(DenyReason::UserDenied));
    }

    #[test]
    fn revocation_cuts_an_active_sensor_off_at_once() {
        let mut b = broker();
        b.set_grant(UI, WEB, Permission::Camera, Grant::Always, 0).unwrap();
        b.begin_use(WEB, Permission::Camera, 1).unwrap();
        let mut out = [None; 4];
        assert_eq!(b.active_indicators(&mut out), 1);
        assert_eq!(out[0], Some((WEB, Permission::Camera)));
        assert!(drain(&mut b).is_empty());

        b.set_grant(UI, WEB, Permission::Camera, Grant::Denied, 2).unwrap();
        assert_eq!(
            drain(&mut b),
            [PermOrder::Cut { app: WEB, perm: Permission::Camera }]
        );
        assert_eq!(b.active_indicators(&mut out), 0);
        assert_eq!(b.begin_use(WEB, Permission::Camera, 3), Err(DenyReason::UserDenied));
        assert_eq!(b.end_use(WEB, Permission::Camera, 4), Err(DenyReason::NotInUse));
        let events: std::vec::Vec<PermEvent> = b.audit().iter().map(|r| r.event).collect();
        assert!(events.contains(&PermEvent::CutOff));
    }

    #[test]
    fn lowering_to_ask_also_cuts_off_but_raising_does_not() {
        let mut b = broker();
        b.set_grant(UI, WEB, Permission::Microphone, Grant::Session, 0).unwrap();
        b.begin_use(WEB, Permission::Microphone, 1).unwrap();
        b.set_grant(UI, WEB, Permission::Microphone, Grant::Always, 2).unwrap();
        assert!(drain(&mut b).is_empty()); // still allowed, still running
        b.set_grant(UI, WEB, Permission::Microphone, Grant::Ask, 3).unwrap();
        assert_eq!(
            drain(&mut b),
            [PermOrder::Cut { app: WEB, perm: Permission::Microphone }]
        );
    }

    #[test]
    fn revoke_all_takes_back_everything() {
        let mut b = broker();
        for p in [Permission::Network, Permission::Microphone, Permission::Camera, Permission::Audio] {
            b.set_grant(UI, WEB, p, Grant::Always, 0).unwrap();
        }
        b.begin_use(WEB, Permission::Camera, 1).unwrap();
        b.begin_use(WEB, Permission::Network, 1).unwrap();
        b.revoke_all(UI, WEB, 2).unwrap();
        let mut cuts = drain(&mut b);
        cuts.sort_by_key(|o| match o {
            PermOrder::Cut { perm, .. } => perm.slot(),
            PermOrder::CutEverything => None,
        });
        assert_eq!(
            cuts,
            [
                PermOrder::Cut { app: WEB, perm: Permission::Network },
                PermOrder::Cut { app: WEB, perm: Permission::Camera },
            ]
        );
        assert_eq!(b.effective(WEB), Some(Effective::none()));
    }

    #[test]
    fn locking_ends_session_grants_but_keeps_always_grants() {
        let mut b = broker();
        b.set_grant(UI, WEB, Permission::Microphone, Grant::Session, 0).unwrap();
        b.set_grant(UI, WEB, Permission::Network, Grant::Always, 0).unwrap();
        b.begin_use(WEB, Permission::Microphone, 1).unwrap();
        b.begin_use(WEB, Permission::Network, 1).unwrap();
        b.end_session(10);
        assert_eq!(
            drain(&mut b),
            [PermOrder::Cut { app: WEB, perm: Permission::Microphone }]
        );
        assert_eq!(b.request(WEB, Permission::Microphone), Decision::Prompt);
        assert_eq!(b.request(WEB, Permission::Network), Decision::Allow);
        let mut out = [None; 4];
        assert_eq!(b.active_indicators(&mut out), 0); // the network is not a sensor
    }

    #[test]
    fn indicators_list_every_sensor_in_use_and_only_sensors() {
        let mut b = broker();
        for p in [Permission::Camera, Permission::Microphone, Permission::Network, Permission::Audio] {
            b.set_grant(UI, WEB, p, Grant::Always, 0).unwrap();
            b.begin_use(WEB, p, 1).unwrap();
        }
        let mut out = [None; 8];
        assert_eq!(b.active_indicators(&mut out), 2);
        assert!(out.contains(&Some((WEB, Permission::Camera))));
        assert!(out.contains(&Some((WEB, Permission::Microphone))));
        // A buffer that is too small still reports the true count.
        let mut tiny = [None; 1];
        assert_eq!(b.active_indicators(&mut tiny), 2);
        b.end_use(WEB, Permission::Camera, 2).unwrap();
        assert_eq!(b.active_indicators(&mut out), 1);
    }

    #[test]
    fn storage_scopes_are_separate_permissions() {
        let mut b = broker();
        let scope0 = Permission::Storage(ScopeId(0));
        b.set_grant(UI, PDF, scope0, Grant::Always, 0).unwrap();
        let eff = b.effective(PDF).unwrap();
        assert!(eff.allows(scope0));
        assert!(!eff.allows(Permission::Network));
        assert!(!eff.allows(Permission::Storage(ScopeId(1))));
    }

    #[test]
    fn a_native_app_uses_the_same_model() {
        let mut b = broker();
        assert_eq!(b.begin_use(CLOCK, Permission::Background, 0), Err(DenyReason::UserDenied));
        b.set_grant(UI, CLOCK, Permission::Background, Grant::Always, 0).unwrap();
        assert_eq!(b.begin_use(CLOCK, Permission::Background, 1), Ok(()));
    }

    #[test]
    fn a_cut_off_queue_that_overflows_fails_closed() {
        let mut b = broker();
        for t in 0..400u64 {
            b.set_grant(UI, WEB, Permission::Camera, Grant::Always, t).unwrap();
            b.begin_use(WEB, Permission::Camera, t).unwrap();
            b.set_grant(UI, WEB, Permission::Camera, Grant::Denied, t).unwrap(); // queues a cut
        }
        // 400 cut-offs were produced and nobody drained them: the queue overflowed. The
        // broker must not silently lose any, so it asks for a full cut and re-sync.
        let first = b.next_order();
        assert_eq!(first, Some(PermOrder::CutEverything));
        assert_eq!(b.next_order(), None);
        let mut out = [None; 2];
        assert_eq!(b.active_indicators(&mut out), 0);
    }

    #[test]
    fn the_log_has_no_content_and_wraps() {
        let mut b = broker();
        for t in 0..200u64 {
            let _ = b.set_grant(Actor::App(MAIL), MAIL, Permission::Network, Grant::Always, t);
        }
        assert_eq!(b.audit().total(), 200);
        assert_eq!(b.audit().iter().count(), PERM_AUDIT_LEN);
        let times: std::vec::Vec<u64> = b.audit().iter().map(|r| r.t_ms).collect();
        assert!(times.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn a_broker_refuses_invalid_manifests() {
        let bad = [AppManifest { name: "", ..APPS[0] }];
        assert!(Broker::new(POLICY, &bad).is_err());
    }
}
