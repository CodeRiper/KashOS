//! # kash-policy
//!
//! The security policy of a Kash system, in two parts:
//!
//! * [`validate`]: **static** rules every policy must satisfy before it ships
//!   (for example: secrets never share a cell with networking; hostile cells never get
//!   raw hardware; the CPU is never over-committed).
//! * [`engine`]: the **runtime** engine the cell manager uses to decide life-cycle
//!   changes and cross-cell transfers (every transfer needs a fresh, single-use user
//!   gesture from the trusted UI).
//!
//! The crate is `no_std`, has no dependencies except `kash-abi`, uses no heap and
//! contains no `unsafe`. You can run all of its tests on a normal computer:
//! `cargo test -p kash-policy`.
//!
//! seL4 enforces *who can talk to whom* with capabilities. This crate decides the
//! things capabilities cannot express by themselves: *when* and *with whose consent*.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod engine;
pub mod model;
pub mod reference;
pub mod validate;

pub use engine::{Engine, Order, Requester};
pub use model::*;
pub use validate::PolicyError;
