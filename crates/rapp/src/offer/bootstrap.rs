// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `pairing-busy` and the `BootstrapAnswer` dispatch over incoming bootstrap bytes.

use std::collections::BTreeMap;

use crate::{TransportProfile, WireValue, encode_deterministic_cbor};

use super::pairing_offer::PairingOffer;
use super::wire::{
    PairingOfferError, SCHEME, decode_bootstrap_map, take_header, take_unsigned, version_value,
};

/// Least `retry_after_ms` a `pairing-busy` carries (RAPP v26.12.26 §4.2,
/// "PairingBusy Schema").
pub const PAIRING_BUSY_RETRY_AFTER_MIN_MS: u64 = 1;

/// Greatest `retry_after_ms` a `pairing-busy` carries (RAPP v26.12.26 §4.2,
/// "PairingBusy Schema").
pub const PAIRING_BUSY_RETRY_AFTER_MAX_MS: u64 = 5_000;

/// Field that names the time a `pairing-busy` asks the requester to wait;
/// the `pairing-offer` schema has no field of that name, so its presence
/// tells a busy answer from an offer.
pub(super) const RETRY_AFTER_FIELD: &str = "retry_after_ms";

/// Fields of the `pairing-busy` schema.
const BUSY_FIELDS: [&str; 3] = ["scheme", "version", RETRY_AFTER_FIELD];

/// The `pairing-busy` a custodian in pairing mode answers while it cannot
/// admit an attempt (RAPP v26.12.26 §3.3 item 6, §4.2 "PairingBusy Schema"
/// and "Busy Refusal").
///
/// It carries only the time until the custodian can admit an attempt,
/// between [`PAIRING_BUSY_RETRY_AFTER_MIN_MS`] and
/// [`PAIRING_BUSY_RETRY_AFTER_MAX_MS`], and nothing of the code or the
/// offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingBusy {
    retry_after_ms: u64,
}

impl PairingBusy {
    /// A busy answer asking the requester to wait `retry_after_ms`.
    ///
    /// # Errors
    /// [`PairingOfferError::RetryAfterOutOfRange`] outside
    /// [`PAIRING_BUSY_RETRY_AFTER_MIN_MS`] to
    /// [`PAIRING_BUSY_RETRY_AFTER_MAX_MS`].
    pub const fn new(retry_after_ms: u64) -> Result<Self, PairingOfferError> {
        if retry_after_ms < PAIRING_BUSY_RETRY_AFTER_MIN_MS
            || retry_after_ms > PAIRING_BUSY_RETRY_AFTER_MAX_MS
        {
            return Err(PairingOfferError::RetryAfterOutOfRange {
                got: retry_after_ms,
            });
        }
        Ok(Self { retry_after_ms })
    }

    /// The custodian's busy answer for a wait of `wait_ms` until it can
    /// admit an attempt, held to the schema's range: a wait that has
    /// already passed asks for the least wait, a longer one for the
    /// greatest.
    #[must_use]
    pub const fn until_admissible(wait_ms: u64) -> Self {
        let retry_after_ms = if wait_ms < PAIRING_BUSY_RETRY_AFTER_MIN_MS {
            PAIRING_BUSY_RETRY_AFTER_MIN_MS
        } else if wait_ms > PAIRING_BUSY_RETRY_AFTER_MAX_MS {
            PAIRING_BUSY_RETRY_AFTER_MAX_MS
        } else {
            wait_ms
        };
        Self { retry_after_ms }
    }

    /// Milliseconds until the custodian can admit an attempt.
    #[must_use]
    pub const fn retry_after_ms(self) -> u64 {
        self.retry_after_ms
    }

    /// Serialize into deterministic CBOR.
    ///
    /// # Errors
    /// [`PairingOfferError::Wire`] when deterministic encoding fails.
    pub fn to_cbor(self) -> Result<Vec<u8>, PairingOfferError> {
        Ok(encode_deterministic_cbor(&WireValue::Map(BTreeMap::from(
            [
                ("scheme".to_owned(), WireValue::Text(SCHEME.to_owned())),
                ("version".to_owned(), version_value()),
                (
                    RETRY_AFTER_FIELD.to_owned(),
                    WireValue::Unsigned(self.retry_after_ms),
                ),
            ],
        )))?)
    }

    /// Decode a deterministic-CBOR `pairing-busy`.
    ///
    /// # Errors
    /// [`PairingOfferError`] on malformed CBOR, a wrong scheme or version,
    /// a missing or unknown field, or a `retry_after_ms` out of range.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, PairingOfferError> {
        Self::from_map(decode_bootstrap_map(bytes)?)
    }

    fn from_map(mut map: BTreeMap<String, WireValue>) -> Result<Self, PairingOfferError> {
        take_header(&mut map, &BUSY_FIELDS)?;
        Self::new(take_unsigned(&mut map, RETRY_AFTER_FIELD)?)
    }
}

/// What a requester reads from a custodian in pairing mode (RAPP v26.12.26
/// §4.2, Bootstrap Read Flow item 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapAnswer {
    /// The custodian can admit an attempt: its offer, listing the transport
    /// it arrived over.
    Offer(PairingOffer),
    /// The custodian cannot admit an attempt now.
    Busy(PairingBusy),
}

impl BootstrapAnswer {
    /// Decode the bootstrap bytes received over the transport `profile`. A
    /// map carrying `retry_after_ms` is a `pairing-busy`; any other is a
    /// `pairing-offer`, which must list `profile`.
    ///
    /// # Errors
    /// [`PairingOfferError`] when the answer decodes as neither.
    pub fn from_bootstrap(
        bytes: &[u8],
        profile: TransportProfile,
    ) -> Result<Self, PairingOfferError> {
        let map = decode_bootstrap_map(bytes)?;
        if map.contains_key(RETRY_AFTER_FIELD) {
            return PairingBusy::from_map(map).map(Self::Busy);
        }
        PairingOffer::from_map(map)?
            .served_over(profile)
            .map(Self::Offer)
    }
}
