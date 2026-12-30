// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Arc, EncodedPairRecord, Mutex, PairId, PairRecord, RappBindingError, RappPairMetadata,
    RappTxtEntry, RoutingPreamble, decode_pair_record, display_name_input, encode_pair_record,
    pair_metadata, transport_profile,
};
use crate::RoutingKey;

/// Opaque completed pair record. Private key material cannot be requested by
/// foreign application or UI code.
#[allow(
    missing_debug_implementations,
    reason = "record holds the pair private key; no formatted view exists"
)]
#[derive(uniffi::Object)]
pub struct RappPairRecord {
    pub(super) record: Mutex<Option<PairRecord>>,
    pub(super) cached_routing_key: Mutex<Option<RoutingKey>>,
}

#[uniffi::export]
impl RappPairRecord {
    /// Load an active pair record from platform device-only storage.
    ///
    /// A record whose [`RappPairMetadata::storage_confirmed`] is false was
    /// stored inside a confirmation window this endpoint did not complete:
    /// it opens no session, routes nothing and is announced nowhere, and
    /// the caller revokes it with [`Self::revoke`] at the first start that
    /// finds it.
    ///
    /// # Errors
    /// [`RappBindingError`] on an invalid identifier, a revoked or absent
    /// pair, or a storage failure.
    #[uniffi::constructor]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn load_from_vault(
        pair_id: Vec<u8>,
        vault: Arc<dyn RappPairVault>,
    ) -> Result<Arc<Self>, RappBindingError> {
        let pair_id = PairId::reconstruct(&pair_id).map_err(|_| RappBindingError::InvalidInput)?;
        if vault
            .is_revoked(pair_id.as_bytes().to_vec())
            .map_err(|_| RappBindingError::LocalStateFailure)?
        {
            return Err(RappBindingError::PairNotFound);
        }
        let encoded = vault
            .load_device_only(pair_id.as_bytes().to_vec())
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .map(EncodedPairRecord::from_stored)
            .ok_or(RappBindingError::PairNotFound)?;
        let record = decode_pair_record(&encoded)?;
        if record.pair_id() != pair_id {
            return Err(RappBindingError::InvalidInput);
        }
        Ok(Arc::new(Self {
            record: Mutex::new(Some(record)),
            cached_routing_key: Mutex::new(None),
        }))
    }

    /// A fresh `"session"` routing preamble for one dial on the transport
    /// profile `profile_name`: a new random nonce and the routing tag this
    /// pairing keys from it (RAPP section 2.2.1).
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on an unregistered profile name or
    /// a degenerate static agreement, [`RappBindingError::WrongPhase`] when
    /// the record was revoked, and [`RappBindingError::LocalStateFailure`]
    /// when the random source fails.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn session_preamble(&self, profile_name: String) -> Result<Vec<u8>, RappBindingError> {
        let profile = transport_profile(&profile_name)?;
        let routing = self
            .routing_key()?
            .route(profile, |bytes| {
                getrandom::fill(bytes).map_err(|_| crate::RandomUnavailable)
            })
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        RoutingPreamble::Session(routing)
            .encode(profile)
            .map_err(|_| RappBindingError::ProtocolFailure)
    }

    /// This pairing's discovery hint for the 15-minute window containing
    /// `unix_time_seconds` (hierarchy specification section 4.3).
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on a degenerate static agreement,
    /// and [`RappBindingError::WrongPhase`] when the record was revoked.
    pub fn discovery_hint(&self, unix_time_seconds: u64) -> Result<Vec<u8>, RappBindingError> {
        Ok(self
            .discovery_key()?
            .hint(crate::discovery_epoch(unix_time_seconds))
            .to_vec())
    }

    /// Whether the TXT attributes `txt` form a `mode=session` record that
    /// carries this pairing's discovery hint for the window containing
    /// `unix_time_seconds` or an adjacent one. A malformed record is `false`.
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on a degenerate static agreement,
    /// and [`RappBindingError::WrongPhase`] when the record was revoked.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn matches_discovery_record(
        &self,
        txt: Vec<RappTxtEntry>,
        unix_time_seconds: u64,
    ) -> Result<bool, RappBindingError> {
        let pairs: Vec<(&str, &str)> = txt
            .iter()
            .map(|entry| (entry.key.as_str(), entry.value.as_str()))
            .collect();
        let Ok(record) = crate::DiscoveryRecord::parse(&pairs) else {
            return Ok(false);
        };
        Ok(self
            .discovery_key()?
            .matches_record(&record, crate::discovery_epoch(unix_time_seconds)))
    }

    /// This pairing's withdrawal hint for the advertised service instance
    /// `instance_name` in the minute containing `unix_time_seconds`
    /// (RAPP section 4.5).
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on an instance name that is not the
    /// instance portion of the published name, or a degenerate static
    /// agreement, and
    /// [`RappBindingError::WrongPhase`] when the record was revoked.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn withdrawal_hint(
        &self,
        instance_name: String,
        unix_time_seconds: u64,
    ) -> Result<Vec<u8>, RappBindingError> {
        let instance =
            crate::InstanceName::new(&instance_name).map_err(|_| RappBindingError::InvalidInput)?;
        let key = self.withdrawal_key()?;
        Ok(key
            .hint(&instance, crate::withdrawal_counter(unix_time_seconds))
            .to_vec())
    }

    /// Whether the TXT attributes `txt` discovered on the service instance
    /// `instance_name` form a withdrawn record carrying this pairing's hint
    /// for the minute containing `unix_time_seconds` or an adjacent one
    /// (RAPP section 4.5). A malformed record or instance name is `false`.
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on a degenerate static agreement,
    /// and [`RappBindingError::WrongPhase`] when the record was revoked.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn matches_withdrawn_record(
        &self,
        instance_name: String,
        txt: Vec<RappTxtEntry>,
        unix_time_seconds: u64,
    ) -> Result<bool, RappBindingError> {
        let Ok(instance) = crate::InstanceName::new(&instance_name) else {
            return Ok(false);
        };
        let pairs: Vec<(&str, &str)> = txt
            .iter()
            .map(|entry| (entry.key.as_str(), entry.value.as_str()))
            .collect();
        let Ok(record) = crate::WithdrawnRecord::parse(&pairs) else {
            return Ok(false);
        };
        let key = self.withdrawal_key()?;
        Ok(key.matches(
            &record,
            &instance,
            crate::withdrawal_counter(unix_time_seconds),
        ))
    }

    /// Read non-secret metadata suitable for confirmation and connection UI.
    ///
    /// # Errors
    /// [`RappBindingError`] when the record was already revoked or the lock
    /// is poisoned.
    pub fn metadata(&self) -> Result<RappPairMetadata, RappBindingError> {
        let guard = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let record = guard.as_ref().ok_or(RappBindingError::WrongPhase)?;
        let metadata = pair_metadata(record);
        drop(guard);
        Ok(metadata)
    }

    /// Persist the complete pair record through a platform adapter that must
    /// use non-synchronizing, device-only storage excluded from backup.
    ///
    /// # Errors
    /// [`RappBindingError`] on a revoked record or a storage failure.
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the record lock covers the vault write so revocation cannot interleave with persistence"
    )]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn persist_device_only(
        &self,
        vault: Arc<dyn RappPairVault>,
    ) -> Result<(), RappBindingError> {
        let record = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let record = record.as_ref().ok_or(RappBindingError::WrongPhase)?;
        let pair_id = record.pair_id().as_bytes().to_vec();
        let encoded = encode_pair_record(record)?;
        vault
            .insert_device_only(pair_id, encoded.as_bytes().to_vec())
            .map_err(|_| RappBindingError::LocalStateFailure)
    }

    /// Store the confirmed record in place of the unconfirmed one written
    /// by [`Self::persist_device_only`], once
    /// [`RappPairingBridge::activate_pairing`](super::RappPairingBridge::activate_pairing) returned it (§4.3 item 4).
    ///
    /// # Errors
    /// [`RappBindingError::StorageUnconfirmed`] for a record the peer has
    /// not confirmed, [`RappBindingError::WrongPhase`] for a revoked one,
    /// and [`RappBindingError::LocalStateFailure`] on a storage failure.
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the record lock covers the vault write so revocation cannot interleave with persistence"
    )]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn replace_device_only(
        &self,
        vault: Arc<dyn RappPairVault>,
    ) -> Result<(), RappBindingError> {
        let record = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let record = record.as_ref().ok_or(RappBindingError::WrongPhase)?;
        if !record.is_storage_confirmed() {
            return Err(RappBindingError::StorageUnconfirmed);
        }
        let pair_id = record.pair_id().as_bytes().to_vec();
        let encoded = encode_pair_record(record)?;
        vault
            .replace_device_only(pair_id, encoded.as_bytes().to_vec())
            .map_err(|_| RappBindingError::LocalStateFailure)
    }

    /// Keep `display_name`, the name the peer sent at the start of a
    /// session, as the record's (RAPP §4.3 item 4). Only an authenticated
    /// name from `session.ready` or `session.hello` belongs here, never a
    /// name from discovery or typed by a user. `false` when it equals
    /// the stored name, which stores nothing; `true` once a different name
    /// replaced it through the vault's atomic
    /// [`RappPairVault::replace_device_only`]. The session bridges call this
    /// themselves with the name `session.ready` or `session.hello` carried.
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on a blank or over-long name,
    /// [`RappBindingError::WrongPhase`] on a revoked record, and
    /// [`RappBindingError::LocalStateFailure`] when the vault refused the
    /// write: the record keeps its old name, in memory and in the vault,
    /// and the session goes on.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn update_peer_display_name(
        &self,
        vault: Arc<dyn RappPairVault>,
        display_name: String,
    ) -> Result<bool, RappBindingError> {
        let display_name = display_name_input(display_name)?;
        self.record_peer_display_name(vault.as_ref(), &display_name)
    }

    /// Irreversibly delete active secret material from the vault and process
    /// memory. The in-memory private key is dropped only after the vault
    /// confirms deletion; `revoked_at_ms` is milliseconds since the Unix
    /// epoch. With an open session, send a best-effort `pairing_revoked` close
    /// and call [`Self::revoke`] immediately (RAPP §4.6).
    ///
    /// # Errors
    /// [`RappBindingError`] on an already-revoked record or a storage
    /// failure.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn revoke(
        &self,
        vault: Arc<dyn RappPairVault>,
        revoked_at_ms: u64,
    ) -> Result<(), RappBindingError> {
        let mut record = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let active = record.as_ref().ok_or(RappBindingError::WrongPhase)?;
        let pair_id = active.pair_id();
        vault
            .revoke_device_only(pair_id.as_bytes().to_vec(), revoked_at_ms)
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        record.take();
        if let Ok(mut cached) = self.cached_routing_key.lock() {
            cached.take();
        }
        Ok(())
    }
}

/// Platform-owned long-term pair storage.
///
/// Implementations must use device-only, non-migrating, non-synchronizing
/// secret storage excluded from backups. Insert and revoke must be atomic;
/// revoke must destroy the secret before returning success.
#[uniffi::export(with_foreign)]
pub trait RappPairVault: Send + Sync {
    /// Atomically insert a new secret-bearing opaque record.
    ///
    /// # Errors
    /// [`RappVaultError`] on a reused identifier or unavailable storage.
    fn insert_device_only(&self, pair_id: Vec<u8>, record: Vec<u8>) -> Result<(), RappVaultError>;

    /// Load one opaque record into process memory for a fresh session.
    ///
    /// # Errors
    /// [`RappVaultError`] when storage is unavailable.
    fn load_device_only(&self, pair_id: Vec<u8>) -> Result<Option<Vec<u8>>, RappVaultError>;

    /// Atomically replace the record stored under an existing identifier:
    /// the confirmed form of a record inserted before the peer confirmed
    /// its storage (RAPP v26.12.29 §4.3 item 4).
    ///
    /// # Errors
    /// [`RappVaultError`] on an absent pair or unavailable storage.
    fn replace_device_only(&self, pair_id: Vec<u8>, record: Vec<u8>) -> Result<(), RappVaultError>;

    /// Atomically destroy the record and retain a non-secret tombstone.
    ///
    /// # Errors
    /// [`RappVaultError`] on an absent pair or unavailable storage.
    fn revoke_device_only(
        &self,
        pair_id: Vec<u8>,
        revoked_at_ms: u64,
    ) -> Result<(), RappVaultError>;

    /// Check the permanent local tombstone before accepting a pair identifier.
    ///
    /// # Errors
    /// [`RappVaultError`] when storage is unavailable.
    fn is_revoked(&self, pair_id: Vec<u8>) -> Result<bool, RappVaultError>;
}

/// Platform vault failure, intentionally free of backend strings or secrets.
#[allow(
    missing_copy_implementations,
    reason = "generated FFI error registry; Copy is not part of the binding contract"
)]
#[derive(Debug, uniffi::Error)]
pub enum RappVaultError {
    /// Secret storage was unavailable or rejected the atomic operation.
    Unavailable,
    /// Identifier already has an active record or permanent tombstone.
    IdentifierAlreadyUsed,
    /// Requested active pair did not exist.
    PairNotFound,
}

impl core::fmt::Display for RappVaultError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl core::error::Error for RappVaultError {}
