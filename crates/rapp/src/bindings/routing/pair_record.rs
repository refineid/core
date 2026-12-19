// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::bindings::{DisplayName, RappBindingError, RappPairRecord, RappPairVault, store_error};
use crate::{EncodedPairRecord, PairRecord, TransportProfile};

impl RappPairRecord {
    /// Run `serve` while this record stays active, holding the record so a
    /// revoke cannot land in the middle; `None`, without running `serve`, once
    /// the record is revoked, since such a pairing serves nothing (RAPP §4.6).
    pub(crate) fn serve_while_active<T>(
        &self,
        serve: impl FnOnce() -> Result<T, RappBindingError>,
    ) -> Result<Option<T>, RappBindingError> {
        let guard = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let served = if guard.is_some() {
            serve().map(Some)
        } else {
            Ok(None)
        };
        drop(guard);
        served
    }

    /// Keep `display_name` as the peer's name through `vault` (RAPP §4.3
    /// item 4); see [`Self::update_peer_display_name`].
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the record lock covers the vault write so the record in memory changes only with the stored one"
    )]
    pub(crate) fn record_peer_display_name(
        &self,
        vault: &dyn RappPairVault,
        display_name: &DisplayName,
    ) -> Result<bool, RappBindingError> {
        let mut guard = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let record = guard.as_mut().ok_or(RappBindingError::WrongPhase)?;
        let pair_id = record.pair_id().as_bytes().to_vec();
        let rewritten = record
            .record_peer_display_name(display_name, |encoded| {
                vault.replace_device_only(pair_id, encoded.as_bytes().to_vec())
            })
            .map_err(|error| store_error(&error))?;
        drop(guard);
        Ok(rewritten)
    }

    /// The name the record stores for the peer.
    pub(crate) fn peer_display_name(&self) -> Result<String, RappBindingError> {
        self.with_record(|record| Ok(record.peer_display_name().as_str().to_owned()))
    }

    pub(in crate::bindings) fn with_record<T>(
        &self,
        use_record: impl FnOnce(&PairRecord) -> Result<T, RappBindingError>,
    ) -> Result<T, RappBindingError> {
        let guard = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let record = guard.as_ref().ok_or(RappBindingError::WrongPhase)?;
        let value = use_record(record);
        drop(guard);
        value
    }

    pub(super) fn matches_routing(
        &self,
        profile: TransportProfile,
        routing: &crate::SessionRouting,
    ) -> Result<bool, RappBindingError> {
        // Always lock `record` before `cached_routing_key` to match
        // `RappPairRecord::revoke` and prevent AB-BA lock-order deadlocks.
        let guard = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let mut cached = self
            .cached_routing_key
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let Some(record) = guard.as_ref() else {
            cached.take();
            return Err(RappBindingError::WrongPhase);
        };
        let matched = if let Some(key) = cached.as_ref() {
            bool::from(key.admits(profile, routing))
        } else {
            let derived = crate::RoutingKey::derive(record).map_err(|error| match error {
                crate::RecordKeyError::StorageUnconfirmed => RappBindingError::StorageUnconfirmed,
                crate::RecordKeyError::DegenerateAgreement(_) => RappBindingError::InvalidInput,
            })?;
            let matched = bool::from(derived.admits(profile, routing));
            *cached = Some(derived);
            matched
        };
        drop(cached);
        drop(guard);
        Ok(matched)
    }

    pub(in crate::bindings) fn routing_key(&self) -> Result<crate::RoutingKey, RappBindingError> {
        self.with_record(|record| {
            crate::RoutingKey::derive(record).map_err(|error| match error {
                crate::RecordKeyError::StorageUnconfirmed => RappBindingError::StorageUnconfirmed,
                crate::RecordKeyError::DegenerateAgreement(_) => RappBindingError::InvalidInput,
            })
        })
    }

    pub(in crate::bindings) fn discovery_key(
        &self,
    ) -> Result<crate::DiscoveryKey, RappBindingError> {
        self.with_record(|record| {
            crate::DiscoveryKey::derive(record).map_err(|error| match error {
                crate::RecordKeyError::StorageUnconfirmed => RappBindingError::StorageUnconfirmed,
                crate::RecordKeyError::DegenerateAgreement(_) => RappBindingError::InvalidInput,
            })
        })
    }

    pub(in crate::bindings) fn withdrawal_key(
        &self,
    ) -> Result<crate::WithdrawalKey, RappBindingError> {
        self.with_record(|record| {
            crate::WithdrawalKey::derive(record).map_err(|error| match error {
                crate::WithdrawalError::StorageUnconfirmed => RappBindingError::StorageUnconfirmed,
                _ => RappBindingError::InvalidInput,
            })
        })
    }
}

pub(in crate::bindings) fn encode_pair_record(
    record: &PairRecord,
) -> Result<EncodedPairRecord, RappBindingError> {
    crate::encode_pair_record(record).map_err(|_| RappBindingError::ProtocolFailure)
}

pub(in crate::bindings) fn decode_pair_record(
    encoded: &EncodedPairRecord,
) -> Result<PairRecord, RappBindingError> {
    crate::decode_pair_record(encoded).map_err(|_| RappBindingError::InvalidInput)
}
