// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Deterministic CBOR serialization and deserialization for pairing records.

use core::fmt;
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::X25519_KEY_SIZE;
use super::record::{EncodedPairRecord, PairRecord, PairRecordError};
use crate::wire::encode_deterministic_cbor_into;
use crate::{
    DisplayName, EndpointRole, GrantsHash, PairId, ProfileName, WireValue,
    decode_deterministic_cbor, encode_deterministic_cbor,
};

/// Format of encoded pairing records, named by the RAPP version that last
/// changed the record's layout: `[Year, Month, Day]`, stored as a
/// three-element array like the wire version.
pub const PAIR_RECORD_FORMAT_VERSION: (u16, u16, u16) = (26, 12, 12);

/// Map key of the peer's display name in the stored form.
const PEER_DISPLAY_NAME_KEY: &str = "peer_display_name";

/// Map key of the static private key in the stored form.
pub(super) const LOCAL_STATIC_PRIVATE_KEY: &str = "local_static_private";

fn pair_record_format_value() -> WireValue {
    WireValue::Array(vec![
        WireValue::Unsigned(u64::from(PAIR_RECORD_FORMAT_VERSION.0)),
        WireValue::Unsigned(u64::from(PAIR_RECORD_FORMAT_VERSION.1)),
        WireValue::Unsigned(u64::from(PAIR_RECORD_FORMAT_VERSION.2)),
    ])
}

/// Failure during pair record serialization or deserialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairRecordCodecError {
    /// The input bytes were not valid deterministic CBOR or contained unexpected keys/types.
    InvalidInput,
    /// Serialization failed.
    ProtocolFailure,
    /// The format version is unsupported.
    UnsupportedVersion,
    /// Record invariants failed.
    InvalidRecord(PairRecordError),
}

impl fmt::Display for PairRecordCodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => formatter.write_str("invalid pairing record input"),
            Self::ProtocolFailure => formatter.write_str("failed to encode pairing record"),
            Self::UnsupportedVersion => {
                formatter.write_str("unsupported pairing record format version")
            }
            Self::InvalidRecord(err) => write!(formatter, "invalid record contents: {err}"),
        }
    }
}

impl core::error::Error for PairRecordCodecError {}

/// Serializes a [`PairRecord`] to deterministic CBOR in its stored form.
/// Every buffer that holds the private key is zeroized: the key's map entry
/// once the encoding is written, and the encoding itself, which is reserved at
/// its final length so that it is never reallocated.
///
/// # Errors
/// [`PairRecordCodecError::ProtocolFailure`] if serialization fails.
pub fn encode_pair_record(record: &PairRecord) -> Result<EncodedPairRecord, PairRecordCodecError> {
    let role = match record.role() {
        EndpointRole::Requester => "requester",
        EndpointRole::Proxy => "proxy",
    };
    let mut value = Zeroizing::new(WireValue::Map(BTreeMap::from([
        ("format_version".to_owned(), pair_record_format_value()),
        (
            "pair_id".to_owned(),
            WireValue::Bytes(record.pair_id().as_bytes().to_vec()),
        ),
        ("role".to_owned(), WireValue::Text(role.to_owned())),
        (
            LOCAL_STATIC_PRIVATE_KEY.to_owned(),
            WireValue::Bytes(vec![0; X25519_KEY_SIZE]),
        ),
        (
            "local_static_public".to_owned(),
            WireValue::Bytes(record.local_static_public().to_vec()),
        ),
        (
            "remote_static_public".to_owned(),
            WireValue::Bytes(record.remote_static_public().to_vec()),
        ),
        (
            "grants_hash".to_owned(),
            WireValue::Bytes(record.grants_hash().as_bytes().to_vec()),
        ),
        (
            "profiles".to_owned(),
            WireValue::Array(
                record
                    .profiles()
                    .iter()
                    .map(|profile| WireValue::Text(profile.as_str().to_owned()))
                    .collect(),
            ),
        ),
        (
            PEER_DISPLAY_NAME_KEY.to_owned(),
            WireValue::Text(record.peer_display_name().as_str().to_owned()),
        ),
        (
            "created_at_ms".to_owned(),
            WireValue::Unsigned(record.created_at_ms()),
        ),
        (
            "storage_confirmed".to_owned(),
            WireValue::Bool(record.is_storage_confirmed()),
        ),
    ])));
    // The key is a fixed-size byte string, so the encoding with its
    // placeholder has the final length.
    let length = encode_deterministic_cbor(&value)
        .map_err(|_| PairRecordCodecError::ProtocolFailure)?
        .len();
    if let WireValue::Map(map) = &mut *value
        && let Some(WireValue::Bytes(key)) = map.get_mut(LOCAL_STATIC_PRIVATE_KEY)
    {
        key.copy_from_slice(record.local_static_private());
    }
    let mut encoded = Zeroizing::new(Vec::with_capacity(length));
    encode_deterministic_cbor_into(&value, &mut encoded)
        .map_err(|_| PairRecordCodecError::ProtocolFailure)?;
    Ok(EncodedPairRecord::from_encoded(encoded))
}

/// Deserializes a [`PairRecord`] from its stored form. The decoded
/// values are zeroized on every path, the private key included.
///
/// # Errors
/// [`PairRecordCodecError`] on malformed CBOR, invalid keys, unsupported format version,
/// or invariant failure.
pub fn decode_pair_record(encoded: &EncodedPairRecord) -> Result<PairRecord, PairRecordCodecError> {
    let mut value = Zeroizing::new(
        decode_deterministic_cbor(encoded.as_bytes())
            .map_err(|_| PairRecordCodecError::InvalidInput)?,
    );
    let WireValue::Map(map) = &mut *value else {
        return Err(PairRecordCodecError::InvalidInput);
    };
    let expected = [
        "format_version",
        "pair_id",
        "role",
        LOCAL_STATIC_PRIVATE_KEY,
        "local_static_public",
        "remote_static_public",
        "grants_hash",
        "profiles",
        PEER_DISPLAY_NAME_KEY,
        "created_at_ms",
        "storage_confirmed",
    ];
    if map.keys().any(|key| !expected.contains(&key.as_str())) {
        return Err(PairRecordCodecError::InvalidInput);
    }
    if take_value(map, "format_version")? != pair_record_format_value() {
        return Err(PairRecordCodecError::UnsupportedVersion);
    }
    let pair_id = PairId::reconstruct(&take_bytes(map, "pair_id")?)
        .map_err(|_| PairRecordCodecError::InvalidInput)?;
    let role = match take_text(map, "role")?.as_str() {
        "requester" => EndpointRole::Requester,
        "proxy" => EndpointRole::Proxy,
        _ => return Err(PairRecordCodecError::InvalidInput),
    };
    let local_static_private = take_private_key(map)?;
    let local_static_public = take_array::<X25519_KEY_SIZE>(map, "local_static_public")?;
    let remote_static_public = take_array::<X25519_KEY_SIZE>(map, "remote_static_public")?;
    let grants_hash = GrantsHash::reconstruct(&take_bytes(map, "grants_hash")?)
        .map_err(|_| PairRecordCodecError::InvalidInput)?;
    let profiles = take_text_array(map, "profiles")?
        .into_iter()
        .map(|name| ProfileName::parse(&name).ok_or(PairRecordCodecError::InvalidInput))
        .collect::<Result<Vec<_>, _>>()?;
    let peer_display_name = DisplayName::parse(take_text(map, PEER_DISPLAY_NAME_KEY)?)
        .map_err(|_| PairRecordCodecError::InvalidInput)?;
    let created_at_ms = take_unsigned(map, "created_at_ms")?;
    let storage_confirmed = take_bool(map, "storage_confirmed")?;
    if !map.is_empty() {
        return Err(PairRecordCodecError::InvalidInput);
    }
    let record = PairRecord::new(
        pair_id,
        role,
        *local_static_private,
        local_static_public,
        remote_static_public,
        grants_hash,
        profiles,
        peer_display_name,
        created_at_ms,
    )
    .map_err(PairRecordCodecError::InvalidRecord)?;
    Ok(if storage_confirmed {
        record
    } else {
        record.awaiting_storage_confirmation()
    })
}

fn take_value(
    map: &mut BTreeMap<String, WireValue>,
    key: &str,
) -> Result<WireValue, PairRecordCodecError> {
    map.remove(key).ok_or(PairRecordCodecError::InvalidInput)
}

fn take_bytes(
    map: &mut BTreeMap<String, WireValue>,
    key: &str,
) -> Result<Vec<u8>, PairRecordCodecError> {
    match take_value(map, key)? {
        WireValue::Bytes(value) => Ok(value),
        _ => Err(PairRecordCodecError::InvalidInput),
    }
}

fn take_array<const SIZE: usize>(
    map: &mut BTreeMap<String, WireValue>,
    key: &str,
) -> Result<[u8; SIZE], PairRecordCodecError> {
    take_bytes(map, key)?
        .try_into()
        .map_err(|_| PairRecordCodecError::InvalidInput)
}

/// Takes the static private key out of the decoded map. The decoded
/// byte string is zeroized when this returns, whatever its length.
fn take_private_key(
    map: &mut BTreeMap<String, WireValue>,
) -> Result<Zeroizing<[u8; X25519_KEY_SIZE]>, PairRecordCodecError> {
    let decoded = Zeroizing::new(take_bytes(map, LOCAL_STATIC_PRIVATE_KEY)?);
    let mut key = Zeroizing::new([0_u8; X25519_KEY_SIZE]);
    if decoded.len() != X25519_KEY_SIZE {
        return Err(PairRecordCodecError::InvalidInput);
    }
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn take_text(
    map: &mut BTreeMap<String, WireValue>,
    key: &str,
) -> Result<String, PairRecordCodecError> {
    match take_value(map, key)? {
        WireValue::Text(value) => Ok(value),
        _ => Err(PairRecordCodecError::InvalidInput),
    }
}

fn take_unsigned(
    map: &mut BTreeMap<String, WireValue>,
    key: &str,
) -> Result<u64, PairRecordCodecError> {
    match take_value(map, key)? {
        WireValue::Unsigned(value) => Ok(value),
        _ => Err(PairRecordCodecError::InvalidInput),
    }
}

fn take_bool(
    map: &mut BTreeMap<String, WireValue>,
    key: &str,
) -> Result<bool, PairRecordCodecError> {
    match take_value(map, key)? {
        WireValue::Bool(value) => Ok(value),
        _ => Err(PairRecordCodecError::InvalidInput),
    }
}

fn take_text_array(
    map: &mut BTreeMap<String, WireValue>,
    key: &str,
) -> Result<Vec<String>, PairRecordCodecError> {
    let WireValue::Array(values) = take_value(map, key)? else {
        return Err(PairRecordCodecError::InvalidInput);
    };
    values
        .into_iter()
        .map(|value| match value {
            WireValue::Text(value) => Ok(value),
            _ => Err(PairRecordCodecError::InvalidInput),
        })
        .collect()
}
