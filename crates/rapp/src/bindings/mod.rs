// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Generated-binding boundary for the authenticated RAPP pairing ceremony.
//!
//! The foreign application transports opaque bounded frames. Noise state,
//! pairing-secret ownership, authenticated parameter checks, and grant equality
//! remain inside Rust. Completed private pair material stays inside the opaque
//! [`RappPairRecord`] until a device-only vault adapter is supplied.

use std::sync::{Arc, Mutex, MutexGuard};

use zeroize::Zeroizing;

use super::{
    BinaryFrame, BootstrapAnswer, CPACE_ATTEMPT_WINDOW_MS, CPACE_RANDOM_SIZE, CandidateError,
    CpaceAttemptSlot, CpaceKc2Initiator, CpaceKc2Responder, CpaceKc2ResponderWaiting, DisplayName,
    DisplayText, EncodedPairRecord, EndpointRole, EstablishedEndpoint, ExplicitUserIntent,
    NextCandidate, NextEndpoint, OfferId, PAIRING_BUSY_RETRY_AFTER_MAX_MS,
    POST_PAKE_CONFIRMATION_MS, POST_PAKE_HANDSHAKE_MS, PairId, PairKeyMaterial, PairRecord,
    PairingBusy, PairingCandidates, PairingCode, PairingConfirmation, PairingError,
    PairingHandshake, PairingOffer, PairingOfferDeadline, PairingSecret, PairingStorage,
    PreAuthenticationRateLimit, ProfileName, ReadyOutcome, RoutingPreamble, STREAM_PROFILE,
    SessionAuthentication, SessionHandshake, SessionId, TransportProfile, encode_kc2_step1_frame,
    generate_pair_key_material,
    operation_bridge::{EndedOperation, RappBridgeAction, RappBridgeActionKind},
    phase_deadline_ms, standard_pairing_context_v2,
};

/// Endpoint role fixed by the protocol rather than transport direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappEndpointRole {
    /// Device requesting use of a remote card.
    Requester,
    /// Phone holding and authorizing access to the card.
    Proxy,
}

/// Exact platform-CSPRNG byte counts required by generated bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Record)]
pub struct RappRandomByteCounts {
    /// Offer identifier length in bytes.
    pub offer_id: u64,
    /// CPace random scalar entropy length in bytes.
    pub cpace_random: u64,
    /// Session-ready nonce length in bytes.
    pub session_ready_nonce: u64,
    /// Operation identifier length in bytes.
    pub operation_id: u64,
    /// Liveness challenge length in bytes.
    pub liveness_challenge: u64,
}

/// Exact byte counts the platform CSPRNG must supply.
#[uniffi::export]
#[must_use]
pub const fn rapp_random_byte_counts() -> RappRandomByteCounts {
    RappRandomByteCounts {
        offer_id: super::OFFER_ID_SIZE as u64,
        cpace_random: 64,
        session_ready_nonce: super::SESSION_READY_NONCE_SIZE as u64,
        operation_id: super::OPERATION_ID_SIZE as u64,
        liveness_challenge: super::LIVENESS_CHALLENGE_SIZE as u64,
    }
}

impl From<RappEndpointRole> for EndpointRole {
    fn from(value: RappEndpointRole) -> Self {
        match value {
            RappEndpointRole::Requester => Self::Requester,
            RappEndpointRole::Proxy => Self::Proxy,
        }
    }
}

impl From<EndpointRole> for RappEndpointRole {
    fn from(value: EndpointRole) -> Self {
        match value {
            EndpointRole::Requester => Self::Requester,
            EndpointRole::Proxy => Self::Proxy,
        }
    }
}

/// One transport entry of a live offer.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct RappOfferCandidate {
    /// Registered transport profile.
    pub profile: String,
    /// Its registered candidate identifier, echoed after authentication.
    pub candidate_id: String,
}

/// Authenticated label and requested profiles received from the peer.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct RappPeerHello {
    /// The peer's display name; the pair record stores it (RAPP §4.3
    /// items 3 and 4).
    pub display_name: String,
    /// Peer platform label.
    pub platform: String,
    /// Exact requester profile list; absent when the peer is the proxy.
    pub requested_profiles: Option<Vec<String>>,
}

/// Stable, non-secret metadata for a completed pairing.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct RappPairMetadata {
    /// Transcript-derived pair identifier.
    pub pair_id: Vec<u8>,
    /// Local role permanently bound into the pair record.
    pub role: RappEndpointRole,
    /// Exact mutually confirmed profile registry names.
    pub profiles: Vec<String>,
    /// The name the peer last sent for itself, as the record stores it: a
    /// custodian lists the computer under it and names it in a PIN prompt
    /// (RAPP §4.3 item 4, §11 item 1). A label only; nothing finds or
    /// matches a pairing by it.
    pub peer_display_name: String,
    /// Pair-record creation time supplied by the platform wall clock.
    pub created_at_ms: u64,
    /// Whether the peer confirmed storing its record (RAPP v26.11.8 §4.3
    /// item 4). A record loaded unconfirmed survived a crash inside the
    /// confirmation window: it opens no session, routes nothing, and the
    /// caller revokes it.
    pub storage_confirmed: bool,
}

/// Deliberately coarse binding failure. Protocol internals and secrets never
/// become UI strings or foreign-language log material.
#[allow(
    missing_copy_implementations,
    reason = "generated FFI error registry; Copy is not part of the binding contract"
)]
#[derive(Debug, uniffi::Error)]
pub enum RappBindingError {
    /// Caller-provided bytes or registry values were invalid.
    InvalidInput,
    /// Method was not legal in the current protocol phase.
    WrongPhase,
    /// The one-use pairing offer reached its monotonic deadline.
    OfferExpired,
    /// The peer never confirmed that it stored the pairing (RAPP v26.11.8
    /// §4.3 item 4): the post-PAKE deadline passed in the storage phase, or
    /// a record loaded from the vault is unconfirmed. Such a record opens
    /// no session, routes nothing and is announced nowhere; the caller
    /// revokes it with [`RappPairRecord::revoke`].
    StorageUnconfirmed,
    /// Authenticated protocol or cryptographic processing failed.
    ProtocolFailure,
    /// Local synchronization state was poisoned and cannot be reused.
    LocalStateFailure,
    /// Requested active pair record was not present in device-only storage.
    PairNotFound,
    /// Referenced operation was not found in the active session.
    UnknownOperation,
    /// A pre-authentication attempt came within 500 ms of the previous one
    /// (RAPP v26.11.8 §3.3 item 6); the caller refuses it and changes nothing.
    RateLimited,
    /// The custodian answered `pairing-busy` (RAPP v26.11.8 §4.2, "Busy
    /// Refusal"): it cannot admit an attempt now. The answer's wait is read
    /// with [`rapp_pairing_busy_retry_after_ms`] and reported to
    /// [`RappPairingCandidates::busy`].
    CustodianBusy,
}

impl core::fmt::Display for RappBindingError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl core::error::Error for RappBindingError {}

mod candidates;
mod pairing;
#[cfg(test)]
mod pairing_tests;
mod record;
mod routing;
#[cfg(test)]
mod routing_tests;
mod session;

pub use candidates::{
    RappNextCandidate, RappNextEndpoint, RappPairingCandidates, RappPreAuthenticationLimiter,
};
use pairing::PairingBridgeState;
pub use pairing::RappPairingBridge;
pub use record::{RappPairRecord, RappPairVault, RappVaultError};
#[cfg(test)]
use routing::ROUTER_PREAUTH_BURST;
pub use routing::{
    RappAnnouncementCandidate, RappBleSarReassembler, RappCardAnnouncement, RappRoute,
    RappSessionRouter, RappTxtEntry, rapp_ble_sar_payload_capacity, rapp_ble_sar_segment,
    rapp_session_record, rapp_withdrawn_record,
};
use routing::{decode_pair_record, encode_pair_record};
pub(crate) use session::fixed_array;
pub use session::{
    RappSessionBridge, rapp_display_name_max_bytes, rapp_fresh_instance_name,
    rapp_pairing_busy_retry_after_ms, rapp_pairing_preamble, rapp_quit_withdrawal_bound_ms,
    rapp_redial_window_ms, rapp_stream_profile_name,
};
use session::{display_name_input, pair_metadata, parse_profiles, store_error, transport_profile};
