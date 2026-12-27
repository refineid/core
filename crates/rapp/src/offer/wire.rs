// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Wire-format helpers and error type for `pairing-offer` and `pairing-busy`
//! bootstrap answers.

use core::fmt;
use std::collections::BTreeMap;

use crate::{TransportCandidate, WIRE_VERSION, WireError, WireValue, decode_deterministic_cbor};

use super::MAX_OFFER_SIZE;

/// The scheme name both bootstrap answers carry.
pub(super) const SCHEME: &str = "rapp";

/// Structural or policy failure in a bootstrap answer: a `pairing-offer`
/// or a `pairing-busy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingOfferError {
    /// The answer does not carry the `rapp` scheme.
    WrongScheme,
    /// Offer version differs from the supported wire version.
    UnsupportedVersion,
    /// Field carries the wrong CBOR type.
    WrongType,
    /// Required field is absent.
    MissingField {
        /// Name of the absent field.
        field: &'static str,
    },
    /// Field outside the offer schema.
    UnknownField,
    /// Fixed-size field has the wrong length.
    WrongLength {
        /// Name of the mis-sized field.
        field: &'static str,
        /// Registered length in bytes.
        expected: usize,
        /// Received length in bytes.
        got: usize,
    },
    /// A required array is empty.
    EmptyRequiredArray,
    /// Offer omits the mandatory pairing suite.
    MandatorySuiteMissing,
    /// A profile entry is unregistered or duplicated.
    InvalidProfile,
    /// A transport entry is not the registered entry of a registered
    /// profile, or the entries are not sorted by profile without duplicates.
    InvalidTransport,
    /// The offer does not list the transport it was received over.
    TransportNotOffered,
    /// A `pairing-busy` wait outside [`crate::PAIRING_BUSY_RETRY_AFTER_MIN_MS`]
    /// to [`crate::PAIRING_BUSY_RETRY_AFTER_MAX_MS`].
    RetryAfterOutOfRange {
        /// Declared wait in milliseconds.
        got: u64,
    },
    /// Lifetime differs from [`crate::OFFER_TTL_MS`].
    InvalidTtl {
        /// Declared lifetime in milliseconds.
        got: u64,
    },
    /// Local deadline arithmetic overflowed.
    DeadlineOverflow,
    /// Encoded offer exceeds [`MAX_OFFER_SIZE`].
    Oversized {
        /// Encoded length in bytes.
        got: usize,
    },
    /// Underlying deterministic-CBOR failure.
    Wire(WireError),
}

impl From<WireError> for PairingOfferError {
    fn from(value: WireError) -> Self {
        Self::Wire(value)
    }
}

impl fmt::Display for PairingOfferError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid RAPP pairing offer")
    }
}

impl core::error::Error for PairingOfferError {}

/// The bootstrap answers' version triple, `[26, 12, 27]`.
pub(super) fn version_triple() -> Vec<WireValue> {
    vec![
        WireValue::Unsigned(u64::from(WIRE_VERSION.0)),
        WireValue::Unsigned(u64::from(WIRE_VERSION.1)),
        WireValue::Unsigned(u64::from(WIRE_VERSION.2)),
    ]
}

pub(super) fn version_value() -> WireValue {
    WireValue::Array(version_triple())
}

/// Decode bounded bootstrap bytes into their top-level map.
pub(super) fn decode_bootstrap_map(
    bytes: &[u8],
) -> Result<BTreeMap<String, WireValue>, PairingOfferError> {
    if bytes.len() > MAX_OFFER_SIZE {
        return Err(PairingOfferError::Oversized { got: bytes.len() });
    }
    let WireValue::Map(map) = decode_deterministic_cbor(bytes)? else {
        return Err(PairingOfferError::WrongType);
    };
    Ok(map)
}

/// Check that `map` has no field outside `fields`, and take and check the
/// scheme and version both bootstrap answers carry.
pub(super) fn take_header(
    map: &mut BTreeMap<String, WireValue>,
    fields: &[&str],
) -> Result<(), PairingOfferError> {
    if take_text(map, "scheme")? != SCHEME {
        return Err(PairingOfferError::WrongScheme);
    }
    let version = take_array(map, "version")?;
    let expected = version_triple();
    if version.len() != expected.len()
        || !version
            .iter()
            .all(|v| matches!(v, WireValue::Unsigned(n) if u16::try_from(*n).is_ok()))
    {
        return Err(PairingOfferError::WrongType);
    }
    if version != expected {
        return Err(PairingOfferError::UnsupportedVersion);
    }
    // A different version can define other fields. Apply our closed schema
    // only after checking the common header. Neither error admits a peer.
    if map.keys().any(|key| !fields.contains(&key.as_str())) {
        return Err(PairingOfferError::UnknownField);
    }
    Ok(())
}

pub(super) fn transport_to_value(candidate: &TransportCandidate) -> WireValue {
    WireValue::Map(BTreeMap::from([
        (
            "profile".to_owned(),
            WireValue::Text(candidate.profile.clone()),
        ),
        (
            "candidate_id".to_owned(),
            WireValue::Text(candidate.candidate_id.clone()),
        ),
        (
            "parameters".to_owned(),
            WireValue::Map(candidate.parameters.clone()),
        ),
    ]))
}

pub(super) fn transport_from_value(
    value: WireValue,
) -> Result<TransportCandidate, PairingOfferError> {
    let WireValue::Map(mut map) = value else {
        return Err(PairingOfferError::WrongType);
    };
    if map
        .keys()
        .any(|key| !["profile", "candidate_id", "parameters"].contains(&key.as_str()))
    {
        return Err(PairingOfferError::UnknownField);
    }
    let profile = take_text(&mut map, "profile")?;
    let candidate_id = take_text(&mut map, "candidate_id")?;
    let WireValue::Map(parameters) =
        map.remove("parameters")
            .ok_or(PairingOfferError::MissingField {
                field: "parameters",
            })?
    else {
        return Err(PairingOfferError::WrongType);
    };
    Ok(TransportCandidate {
        profile,
        candidate_id,
        parameters,
    })
}

pub(super) fn take_text(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<String, PairingOfferError> {
    match map
        .remove(field)
        .ok_or(PairingOfferError::MissingField { field })?
    {
        WireValue::Text(value) => Ok(value),
        _ => Err(PairingOfferError::WrongType),
    }
}

pub(super) fn take_bytes(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Vec<u8>, PairingOfferError> {
    match map
        .remove(field)
        .ok_or(PairingOfferError::MissingField { field })?
    {
        WireValue::Bytes(value) => Ok(value),
        _ => Err(PairingOfferError::WrongType),
    }
}

pub(super) fn take_array(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Vec<WireValue>, PairingOfferError> {
    match map
        .remove(field)
        .ok_or(PairingOfferError::MissingField { field })?
    {
        WireValue::Array(value) => Ok(value),
        _ => Err(PairingOfferError::WrongType),
    }
}

pub(super) fn take_text_array(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Vec<String>, PairingOfferError> {
    take_array(map, field)?
        .into_iter()
        .map(|value| match value {
            WireValue::Text(value) => Ok(value),
            _ => Err(PairingOfferError::WrongType),
        })
        .collect()
}

pub(super) fn take_unsigned(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<u64, PairingOfferError> {
    match map
        .remove(field)
        .ok_or(PairingOfferError::MissingField { field })?
    {
        WireValue::Unsigned(value) => Ok(value),
        _ => Err(PairingOfferError::WrongType),
    }
}
