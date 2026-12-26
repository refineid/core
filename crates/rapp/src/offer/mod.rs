// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The bootstrap answer a custodian in pairing mode serves on each
//! transport (RAPP v26.12.25 §4.2): the `pairing-offer` while it can admit
//! an attempt, and `pairing-busy` while it cannot.

mod bootstrap;
mod pairing_offer;
#[cfg(test)]
mod tests;
mod wire;

#[cfg(test)]
use bootstrap::RETRY_AFTER_FIELD;
pub use bootstrap::{
    BootstrapAnswer, PAIRING_BUSY_RETRY_AFTER_MAX_MS, PAIRING_BUSY_RETRY_AFTER_MIN_MS, PairingBusy,
};
pub use pairing_offer::{MAX_OFFER_SIZE, PairingOffer, PairingOfferDeadline};
pub use wire::PairingOfferError;
#[cfg(test)]
use wire::{SCHEME, version_value};
