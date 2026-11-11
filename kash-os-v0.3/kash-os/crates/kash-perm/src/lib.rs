//! # kash-perm
//!
//! Apps, sandboxes and permissions: the part of Kash that works like the permission model
//! of GrapheneOS, but for any app, Linux or native.
//!
//! ## Two layers of isolation
//!
//! 1. A **cell** (a VM) is the strong boundary, enforced by the kernel. See `kash-policy`.
//! 2. Inside a cell, every **app** gets its own sandbox: a Linux app runs in a
//!    bubblewrap/Landlock/seccomp sandbox built from its manifest (see the `kash-sandbox`
//!    crate); a native Rust app is its own protection domain and has exactly the
//!    capabilities in the system description.
//!
//! ## The permission rule
//!
//! ```text
//!   effective permissions  =  what the app declared
//!                          ∩  what the user granted right now
//!                          ∩  what its cell's policy allows (the ceiling)
//! ```
//!
//! The user can only ever *narrow* what a cell allows, never widen it. Apps start with
//! nothing. Only the trusted UI can change a grant. Revoking a grant cuts the data off at
//! once. While a microphone, camera or motion sensor is in use, the trusted UI shows an
//! indicator that the app and its cell cannot hide.
//!
//! `no_std`, no heap, no `unsafe`.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod broker;
pub mod model;
pub mod reference;

pub use broker::{
    Actor, Broker, Decision, DenyReason, Effective, Grant, PermAudit, PermAuditRecord, PermEvent,
    PermOrder,
};
pub use model::{
    ceiling_allows, env_is_allowed, is_forbidden_mount, mount_path_is_allowed,
    scope_path_is_allowed, validate_apps,
    AppError, AppId, AppKind, AppManifest, DisplayMode, Permission, SandboxProfile, ScopeId,
    SeccompProfile, StorageScope, MAX_APPS, MAX_SCOPES, PERM_SLOTS,
};
