// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared synchronous workstation Remote Authorization Proxy Protocol (RAPP)
//! requester, built on `refineid-rapp`.
//!
//! This crate owns every OS-neutral part of the workstation requester role:
//! frame transport contracts and length-prefixed TCP framing, monotonic and
//! wall clocks, pairing-code canonicalization, durable pairing-store contract
//! and record codec, custodian discovery view, revocation-backlog appearance
//! memory, card-presence sighting bounds, the synchronous RAPP v26.11.8
//! requester engine, the `refineid-remote` ↔ `refineid-rapp` signing bridge,
//! and the `fi.refineid.stream` mDNS/DNS-SD discovery and dial tier.
//!
//! Platform repositories (`unix`, `windows`) keep only genuine OS adapters:
//! owner-only file stores and `flock` locks or DPAPI credential stores,
//! platform BLE `FrameTransport` implementations, and optional OS-specific
//! `MonotonicClock` overrides.

pub mod backlog;
pub mod bridge;
pub mod clock;
pub mod engine;
pub mod ids;
pub mod message;
pub mod offer;
pub mod operations;
pub mod persistence;
pub mod phone_sign;
pub mod presence;
pub mod profiles;
pub mod store;
pub mod stream;
pub mod transport;
pub mod view;

/// The wire version of RAPP from canonical core.
pub const WIRE_VERSION: (u16, u16, u16) = refineid_rapp::WIRE_VERSION;

/// The mandatory pairing handshake construction.
pub const PAIRING_SUITE: &str = refineid_rapp::MANDATORY_PAIRING_SUITE;

/// The mandatory session handshake construction.
pub const SESSION_SUITE: &str = refineid_rapp::MANDATORY_SESSION_SUITE;

/// Named resource limits re-exported from canonical core.
pub mod limits {
    /// Maximum bytes in one Noise frame (`NOISE_MAX_MESSAGE`).
    pub const NOISE_MAX_MESSAGE: usize = refineid_rapp::MAX_FRAME_SIZE;

    /// Maximum plaintext bytes in one envelope (`MAX_FRAME_PLAINTEXT`).
    pub const MAX_FRAME_PLAINTEXT: usize = refineid_rapp::MAX_FRAME_PLAINTEXT;

    /// Maximum encoded pairing-offer bytes (`MAX_OFFER_SIZE`).
    pub const MAX_OFFER_SIZE: usize = refineid_rapp::MAX_OFFER_SIZE;

    /// Operations one session carries at a time (section 8.1 item 1).
    pub const MAX_ACTIVE_OPERATIONS: usize = refineid_rapp::MAX_ACTIVE_OPERATIONS;

    /// Pairing-offer lifetime in milliseconds (`OFFER_TTL_MS`).
    pub const OFFER_TTL_MS: u64 = refineid_rapp::OFFER_TTL_MS;
}
