// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Loopback conformance tests: the requester engine against a scripted
//! custodian running the engine's custodian half over the same wire.
//!
//! The custodian here is test scaffolding, not a product: the real
//! custodians are the holder's phones. It speaks the exact wire of RAPP
//! v26.12.29 so the requester is exercised end to end - code pairing
//! through `CPace` KC2 and `Noise_XXpsk3` with grant agreement, `Noise_KK`
//! sessions opened by the custodian's `session.ready`, card reports with
//! the certificate fingerprint, operations and their results, the
//! revocation close in both directions, liveness, and the
//! `protocol_violation` close that keeps the pairing.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

mod custodian;
mod demand;
mod discovery;
mod harness;
mod lifecycle;
mod operations;
mod pairing;
mod session;
