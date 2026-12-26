// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::bindings::{RappBindingError, RappPairMetadata};
use crate::{
    DISPLAY_NAME_MAX_BYTES, DisplayName, PairRecord, PairingBusy, ProfileName,
    QUIT_WITHDRAWAL_BOUND_MS, REDIAL_WINDOW_MS, RandomUnavailable, RecordStoreError,
    RoutingPreamble, STREAM_PROFILE, TransportProfile, fresh_instance_name,
};

pub(crate) fn fixed_array<const SIZE: usize>(
    bytes: Vec<u8>,
) -> Result<[u8; SIZE], RappBindingError> {
    bytes.try_into().map_err(|_| RappBindingError::InvalidInput)
}

pub(in crate::bindings) fn parse_profiles(
    names: Vec<String>,
) -> Result<Vec<ProfileName>, RappBindingError> {
    names
        .into_iter()
        .map(|name| ProfileName::parse(&name).ok_or(RappBindingError::InvalidInput))
        .collect()
}

pub(in crate::bindings) fn pair_metadata(record: &PairRecord) -> RappPairMetadata {
    RappPairMetadata {
        pair_id: record.pair_id().as_bytes().to_vec(),
        role: record.role().into(),
        profiles: record
            .profiles()
            .iter()
            .map(|profile| profile.as_str().to_owned())
            .collect(),
        peer_display_name: record.peer_display_name().as_str().to_owned(),
        created_at_ms: record.created_at_ms(),
        storage_confirmed: record.is_storage_confirmed(),
    }
}

/// A display name handed in by the platform: its own, or one it keeps.
pub(in crate::bindings) fn display_name_input(
    text: String,
) -> Result<DisplayName, RappBindingError> {
    DisplayName::parse(text).map_err(|_| RappBindingError::InvalidInput)
}

pub(in crate::bindings) const fn store_error<E>(error: &RecordStoreError<E>) -> RappBindingError {
    match error {
        RecordStoreError::Encoding(_) => RappBindingError::ProtocolFailure,
        RecordStoreError::Store(_) => RappBindingError::LocalStateFailure,
    }
}

pub(in crate::bindings) fn transport_profile(
    name: &str,
) -> Result<TransportProfile, RappBindingError> {
    TransportProfile::parse(name).ok_or(RappBindingError::InvalidInput)
}

/// Preamble frame payload the dialing proxy sends to reach the custodian's
/// active pairing offer on the transport profile `profile_name`.
///
/// # Errors
/// [`RappBindingError::InvalidInput`] on an unregistered profile name.
#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
pub fn rapp_pairing_preamble(profile_name: String) -> Result<Vec<u8>, RappBindingError> {
    RoutingPreamble::Pairing
        .encode(transport_profile(&profile_name)?)
        .map_err(|_| RappBindingError::ProtocolFailure)
}

/// The wait a custodian's `pairing-busy` asks for, in milliseconds (RAPP
/// v26.12.25 §4.2, "PairingBusy Schema"): read from the bootstrap answer
/// or the frame in place of CPace step 2 after a call returned
/// [`RappBindingError::CustodianBusy`], for
/// [`RappPairingCandidates::busy`](crate::bindings::RappPairingCandidates::busy).
///
/// # Errors
/// [`RappBindingError::InvalidInput`] when `answer` is not a valid
/// `pairing-busy`.
#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
pub fn rapp_pairing_busy_retry_after_ms(answer: Vec<u8>) -> Result<u64, RappBindingError> {
    PairingBusy::from_cbor(&answer)
        .map(PairingBusy::retry_after_ms)
        .map_err(|_| RappBindingError::InvalidInput)
}

/// Registered stream transport profile name.
#[uniffi::export]
#[must_use]
pub fn rapp_stream_profile_name() -> String {
    STREAM_PROFILE.to_owned()
}

/// How long a requester that quits waits for its `service_withdrawn` closes
/// to leave before it exits (RAPP v26.12.25 section 4.5 item 8), and one
/// whose user forgot a pairing waits for the echo of its `pairing_revoked`
/// close (section 4.6 item 6).
#[uniffi::export]
#[must_use]
pub const fn rapp_quit_withdrawal_bound_ms() -> u64 {
    QUIT_WITHDRAWAL_BOUND_MS
}

/// How long a requester redials after a loss of the session, counted from
/// the loss or from the first failed dial since the custodian last
/// appeared (RAPP v26.12.25 section 8.3 item 3). It equals the identity
/// offer grace of section 8.4 item 3.
#[uniffi::export]
#[must_use]
pub const fn rapp_redial_window_ms() -> u64 {
    REDIAL_WINDOW_MS
}

/// Most UTF-8 bytes a display name or platform description carries (RAPP
/// v26.12.25 section 7.1).
#[uniffi::export]
#[must_use]
pub const fn rapp_display_name_max_bytes() -> u64 {
    DISPLAY_NAME_MAX_BYTES as u64
}

/// A fresh random service instance name, `refineid-` and eight lowercase
/// hexadecimal digits, for every registration of the stream service
/// (hierarchy specification section 4.2): turning remote access on, a
/// launch with it on, the operating system restoring the listener, and the
/// re-announcement once a card is back after `card_unavailable` closes
/// (RAPP v26.12.25 section 8.4 item 5).
///
/// # Errors
/// [`RappBindingError::LocalStateFailure`] when the random source fails.
#[uniffi::export]
pub fn rapp_fresh_instance_name() -> Result<String, RappBindingError> {
    let name = fresh_instance_name(|bytes| getrandom::fill(bytes).map_err(|_| RandomUnavailable))
        .map_err(|_| RappBindingError::LocalStateFailure)?;
    String::from_utf8(name.as_bytes().to_vec()).map_err(|_| RappBindingError::ProtocolFailure)
}
