//! Durable pairing records and the device-only persistence boundary.
//!
//! RAPP deliberately does not provide an in-memory default store. Platform
//! integrations must place the private key in device-only, non-backup secret
//! storage and make insertion/revocation atomic.

use core::fmt;
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::wire::encode_deterministic_cbor_into;
use super::{
    DisplayName, EndpointRole, GrantsHash, PairId, ProfileName, WireValue,
    decode_deterministic_cbor, encode_deterministic_cbor,
};

const X25519_KEY_SIZE: usize = 32;

/// Format of encoded pairing records, named by the RAPP version that last
/// changed the record's layout: `[Year, Month, Day]`, stored as a
/// three-element array like the wire version.
pub const PAIR_RECORD_FORMAT_VERSION: (u16, u16, u16) = (26, 12, 12);

fn pair_record_format_value() -> WireValue {
    WireValue::Array(vec![
        WireValue::Unsigned(u64::from(PAIR_RECORD_FORMAT_VERSION.0)),
        WireValue::Unsigned(u64::from(PAIR_RECORD_FORMAT_VERSION.1)),
        WireValue::Unsigned(u64::from(PAIR_RECORD_FORMAT_VERSION.2)),
    ])
}

/// Active long-term pairing material.
///
/// This type is intentionally neither `Clone` nor serializable. Persistence
/// adapters must explicitly extract the secret inside their protected storage
/// implementation instead of accidentally copying it through application
/// models, logs, backups, or diagnostics.
pub struct PairRecord {
    pair_id: PairId,
    role: EndpointRole,
    local_static_private: Zeroizing<[u8; X25519_KEY_SIZE]>,
    local_static_public: [u8; X25519_KEY_SIZE],
    remote_static_public: [u8; X25519_KEY_SIZE],
    grants_hash: GrantsHash,
    profiles: Vec<ProfileName>,
    peer_display_name: DisplayName,
    created_at_ms: u64,
    storage_confirmed: bool,
}

/// Why a change to a stored record changed nothing, such as a new display name
/// of the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordStoreError<E> {
    /// The changed record could not be encoded; nothing was handed to the
    /// store.
    Encoding(PairRecordCodecError),
    /// The store refused the changed record. The record is as it was, and
    /// the next session repeats the whole step.
    Store(E),
}

impl<E: fmt::Display> fmt::Display for RecordStoreError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encoding(error) => {
                write!(formatter, "the changed record did not encode: {error}")
            }
            Self::Store(error) => {
                write!(formatter, "the store refused the changed record: {error}")
            }
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for RecordStoreError<E> {}

/// A pair record in its stored form, on its way to or from the
/// device-only store. It carries the static private key, so it is zeroized
/// on drop, cannot be cloned, and formats without its bytes. Only
/// [`encode_pair_record`] builds one from a record, and only
/// [`decode_pair_record`] reads one back.
pub struct EncodedPairRecord(Zeroizing<Vec<u8>>);

impl EncodedPairRecord {
    /// Take custody of bytes read back from the device-only store. They
    /// are zeroized when this value drops; [`decode_pair_record`] checks
    /// them.
    #[must_use]
    pub fn from_stored(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes the device-only store writes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for EncodedPairRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EncodedPairRecord([redacted])")
    }
}

impl PairRecord {
    /// Constructs a validated pairing record whose storage the peer has
    /// confirmed. The pairing flow builds its record unconfirmed and
    /// confirms it only through an [`ActivePairing`](crate::ActivePairing)
    /// (RAPP v26.11.8 section 4.3 item 4).
    ///
    /// `peer_display_name` is the name the peer sent in its
    /// `pairing.hello` (section 4.3 item 4): the record has a name for its
    /// whole life.
    ///
    /// # Errors
    /// [`PairRecordError`] on an all-zero static key or an empty profile set.
    #[allow(
        clippy::too_many_arguments,
        reason = "one atomic constructor takes every field of the record"
    )]
    pub fn new(
        pair_id: PairId,
        role: EndpointRole,
        local_static_private: [u8; X25519_KEY_SIZE],
        local_static_public: [u8; X25519_KEY_SIZE],
        remote_static_public: [u8; X25519_KEY_SIZE],
        grants_hash: GrantsHash,
        profiles: Vec<ProfileName>,
        peer_display_name: DisplayName,
        created_at_ms: u64,
    ) -> Result<Self, PairRecordError> {
        if local_static_private.iter().all(|byte| *byte == 0)
            || local_static_public.iter().all(|byte| *byte == 0)
            || remote_static_public.iter().all(|byte| *byte == 0)
        {
            return Err(PairRecordError::InvalidStaticKey);
        }
        if profiles.is_empty() {
            return Err(PairRecordError::NoNegotiatedProfiles);
        }

        Ok(Self {
            pair_id,
            role,
            local_static_private: Zeroizing::new(local_static_private),
            local_static_public,
            remote_static_public,
            grants_hash,
            profiles,
            peer_display_name,
            created_at_ms,
            storage_confirmed: true,
        })
    }

    /// Stable identifier of the pairing.
    #[must_use]
    pub const fn pair_id(&self) -> PairId {
        self.pair_id
    }

    /// Local endpoint role fixed during pairing.
    #[must_use]
    pub const fn role(&self) -> EndpointRole {
        self.role
    }

    /// Remote static Noise public key pinned by the pairing handshake.
    #[must_use]
    pub const fn remote_static_public(&self) -> &[u8; X25519_KEY_SIZE] {
        &self.remote_static_public
    }

    /// Local static Noise public key corresponding to protected private bytes.
    #[must_use]
    pub const fn local_static_public(&self) -> &[u8; X25519_KEY_SIZE] {
        &self.local_static_public
    }

    /// Hash of the negotiated authorization grants.
    #[must_use]
    pub const fn grants_hash(&self) -> GrantsHash {
        self.grants_hash
    }

    /// Profiles permitted by this pairing.
    #[must_use]
    pub fn profiles(&self) -> &[ProfileName] {
        &self.profiles
    }

    /// The name the peer last sent for itself, as the record stores it
    /// (section 4.3 item 4).
    #[must_use]
    pub const fn peer_display_name(&self) -> &DisplayName {
        &self.peer_display_name
    }

    /// Keep `name`, the display name the peer sent at the start of a
    /// session, as the record's (section 4.3 item 4). A name equal to the
    /// stored one changes nothing and stores nothing
    /// (`Ok(false)`). A different one is handed, in the changed record,
    /// encoded, to `store`, and replaces the name in this record only once
    /// `store` returned `Ok` (`Ok(true)`). A refused store leaves the old
    /// name, and the session goes on; the next session tries again.
    ///
    /// # Errors
    /// [`RecordStoreError::Store`] with the store's error, and
    /// [`RecordStoreError::Encoding`] when the changed record does not
    /// encode; the record keeps its old name in both.
    pub fn record_peer_display_name<E>(
        &mut self,
        name: &DisplayName,
        store: impl FnOnce(&EncodedPairRecord) -> Result<(), E>,
    ) -> Result<bool, RecordStoreError<E>> {
        if &self.peer_display_name == name {
            return Ok(false);
        }
        let previous = core::mem::replace(&mut self.peer_display_name, name.clone());
        let stored = encode_pair_record(self)
            .map_err(RecordStoreError::Encoding)
            .and_then(|encoded| store(&encoded).map_err(RecordStoreError::Store));
        if stored.is_err() {
            self.peer_display_name = previous;
        }
        stored.map(|()| true)
    }

    /// Pair creation time supplied by the platform wall clock.
    #[must_use]
    pub const fn created_at_ms(&self) -> u64 {
        self.created_at_ms
    }

    /// Whether the peer confirmed that it stored its record (section 4.3
    /// item 4). Only a confirmed record opens sessions, routes, or is
    /// announced; an unconfirmed one found in storage was written inside a
    /// confirmation window the endpoint did not complete, and is revoked.
    #[must_use]
    pub const fn is_storage_confirmed(&self) -> bool {
        self.storage_confirmed
    }

    /// The record as the pairing flow stores it before the peer's
    /// `pairing.stored` arrives.
    pub(crate) const fn awaiting_storage_confirmation(mut self) -> Self {
        self.storage_confirmed = false;
        self
    }

    /// The record once both storage confirmations have been exchanged.
    pub(crate) const fn storage_confirmed(mut self) -> Self {
        self.storage_confirmed = true;
        self
    }

    /// Exposes the private key only to sibling protocol machinery.
    #[must_use]
    pub(crate) fn local_static_private(&self) -> &[u8; X25519_KEY_SIZE] {
        &self.local_static_private
    }
}

impl fmt::Debug for PairRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PairRecord")
            .field("pair_id", &self.pair_id)
            .field("role", &self.role)
            .field("local_static_private", &"[redacted]")
            .field("local_static_public", &"[public key]")
            .field("remote_static_public", &"[public key]")
            .field("grants_hash", &self.grants_hash)
            .field("profiles", &self.profiles)
            .field("peer_display_name", &self.peer_display_name)
            .field("created_at_ms", &self.created_at_ms)
            .field("storage_confirmed", &self.storage_confirmed)
            .finish()
    }
}

/// Pair-record validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairRecordError {
    /// A Noise static key was the all-zero invalid value.
    InvalidStaticKey,
    /// Pairing completed without any negotiated profile.
    NoNegotiatedProfiles,
}

impl fmt::Display for PairRecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl core::error::Error for PairRecordError {}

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

/// Map key of the peer's display name in the stored form.
const PEER_DISPLAY_NAME_KEY: &str = "peer_display_name";

/// Map key of the static private key in the stored form.
const LOCAL_STATIC_PRIVATE_KEY: &str = "local_static_private";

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
    Ok(EncodedPairRecord(encoded))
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

#[cfg(test)]
mod tests;
