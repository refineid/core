// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Durable pairing record model, validation, and storage boundary types.

use core::fmt;

use zeroize::Zeroizing;

use super::X25519_KEY_SIZE;
use super::codec::{PairRecordCodecError, encode_pair_record};
use crate::{DisplayName, EndpointRole, GrantsHash, PairId, ProfileName};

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
/// [`decode_pair_record`](super::decode_pair_record) reads one back.
pub struct EncodedPairRecord(Zeroizing<Vec<u8>>);

impl EncodedPairRecord {
    /// Take custody of bytes read back from the device-only store. They
    /// are zeroized when this value drops;
    /// [`decode_pair_record`](super::decode_pair_record) checks them.
    #[must_use]
    pub fn from_stored(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(super) fn from_encoded(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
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
    /// (RAPP v26.12.25 section 4.3 item 4).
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
