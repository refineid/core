// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Pairing error, candidate-discovery, and bootstrap-connection types.

use refineid_rapp::{PairingSecret, TransportProfile};

use crate::offer::{BootstrapAnswer, OfferError, PairingBusy, PairingOffer};
use crate::store::{RecordError, StoreError};
use crate::transport::{BinaryFrame, FrameTransport, TransportError};

/// Why one pairing connection did not produce a stored record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingError {
    /// The offer failed its structural rules.
    Offer(OfferError),
    /// Key material could not be produced.
    KeyGeneration,
    /// The handshake failed.
    HandshakeFailed,
    /// The custodian's confirmation tag did not verify: it does not show
    /// the code typed here.
    CodeMismatch,
    /// The transport failed during pairing.
    Transport(TransportError),
    /// The peer's parameter echo did not match the local view.
    ParameterMismatch,
    /// The authenticated exchange violated the protocol; the attempt is
    /// aborted and nothing is recorded.
    ProtocolViolation,
    /// The local user denied the confirmation.
    DeniedLocally,
    /// The peer aborted or denied the confirmation.
    AbortedByPeer,
    /// The two granted sets were not equal.
    GrantsMismatch,
    /// The granted set was not a subset of offered and requested profiles.
    GrantsNotSubset,
    /// The pairing store refused the record.
    Store(StoreError),
    /// The engine's record is not one the store holds.
    Record(RecordError),
    /// The channel failed after authentication.
    Channel,
    /// A post-PAKE phase outlived its section 3.3 deadline; nothing is
    /// recorded.
    DeadlineExpired,
    /// The peer never confirmed storing the pairing (section 4.3 item 4);
    /// the record stored here is revoked.
    StorageUnconfirmed,
}

impl core::fmt::Display for PairingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Offer(e) => write!(f, "pairing offer error: {e}"),
            Self::KeyGeneration => f.write_str("key generation failed"),
            Self::HandshakeFailed => f.write_str("handshake failed"),
            Self::CodeMismatch => f.write_str("the phone does not show the code"),
            Self::Transport(e) => write!(f, "transport error: {e:?}"),
            Self::ParameterMismatch => f.write_str("parameter mismatch"),
            Self::ProtocolViolation => f.write_str("protocol violation"),
            Self::DeniedLocally => f.write_str("pairing denied locally"),
            Self::AbortedByPeer => f.write_str("pairing aborted by peer"),
            Self::DeadlineExpired => f.write_str("pairing step outlived its deadline"),
            Self::StorageUnconfirmed => f.write_str("the phone did not confirm the pairing"),
            Self::GrantsMismatch => f.write_str("grants mismatch"),
            Self::GrantsNotSubset => f.write_str("grants not a valid subset"),
            Self::Store(e) => write!(f, "store error: {e:?}"),
            Self::Record(e) => write!(f, "record refused: {e:?}"),
            Self::Channel => f.write_str("channel error"),
        }
    }
}

impl core::error::Error for PairingError {}

/// Why a typed code paired with no custodian (RAPP v26.12.28 section 4.2,
/// "Trying Each Custodian in Pairing Mode").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingSearchError {
    /// The input is not a six-character pairing code (section 3.1); no
    /// custodian was tried.
    InvalidCode,
    /// No custodian in pairing mode was tried before the search ended.
    NoneInPairingMode,
    /// Discovery ended with a different wire version and no code attempt.
    VersionMismatch,
    /// Every custodian tried refused the code (item 6); the report names
    /// none of them.
    NotAccepted,
    /// A custodian proved it holds the code, and the ceremony with it then
    /// failed (section 3.3 item 7).
    Ceremony(PairingError),
}

impl core::fmt::Display for PairingSearchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidCode => f.write_str("not a pairing code"),
            Self::NoneInPairingMode => f.write_str("no phone in pairing mode was found"),
            Self::VersionMismatch => f.write_str("Update RefineID on both devices."),
            Self::NotAccepted => f.write_str("the code was not accepted"),
            Self::Ceremony(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for PairingSearchError {}

/// Where a requester finds the custodians a typed code is tried with.
///
/// A source names the endpoints it finds in pairing mode and opens a
/// pairing connection to one (RAPP v26.12.28 section 4.2, "Trying Each
/// Custodian in Pairing Mode").
pub trait PairingCandidateSource {
    /// How the source names an endpoint it found.
    type Endpoint: Clone + PartialEq;
    /// The connection a pairing runs over.
    type Transport: FrameTransport;

    /// One discovery round: the endpoints found in pairing mode now, or
    /// `None` once the search is over.
    fn discover(&mut self) -> Option<Vec<Self::Endpoint>>;

    /// Opens a pairing connection to `endpoint`, past its `"pairing"`
    /// routing preamble, and reads the custodian's answer (section 4.2,
    /// "Bootstrap Read Flow"); `None` when no connection opens or it
    /// serves neither an offer this requester can use nor a
    /// `pairing-busy`.
    fn open(&mut self, endpoint: &Self::Endpoint) -> Option<PairingConnection<Self::Transport>>;

    /// Reads the bootstrap answer again on `transport` after the custodian
    /// refused `CPace` step 1 with [`TransportError::Refused`] (section
    /// 4.2, "Busy Refusal" item 2); `None` on transports with no such
    /// refusal or when the read fails.
    fn bootstrap_again(&mut self, transport: &mut Self::Transport) -> Option<BootstrapAnswer> {
        let _ = transport;
        None
    }
}

/// What a custodian in pairing mode answered on a pairing connection
/// (RAPP v26.12.28 section 4.2, "Bootstrap Read Flow" item 3).
#[derive(Debug)]
pub enum PairingConnection<Transport> {
    /// Discard this connection without submitting a pairing code. Continue
    /// searching because an unauthenticated offer can belong to another phone.
    VersionMismatch,
    /// The custodian serves its offer: `CPace` may run on the connection.
    Offer(Transport, PairingOffer),
    /// The custodian cannot admit an attempt now and closed the connection
    /// ("Busy Refusal").
    Busy(PairingBusy),
}

impl<Transport: FrameTransport> PairingConnection<Transport> {
    /// Reads the custodian's first frame on the pairing connection
    /// `transport` and decodes it for the connection's transport profile.
    ///
    /// # Errors
    /// [`PairingError::Transport`] when no frame arrives, and
    /// [`PairingError::Offer`] when the frame is neither an offer this
    /// connection can bind nor a `pairing-busy`.
    pub fn read(mut transport: Transport) -> Result<Self, PairingError> {
        let profile = TransportProfile::parse(transport.profile())
            .ok_or(PairingError::Offer(OfferError::InvalidTransport))?;
        let bootstrap = transport.receive_frame().map_err(PairingError::Transport)?;
        match BootstrapAnswer::from_bootstrap(&bootstrap, profile) {
            Ok(BootstrapAnswer::Offer(offer)) => Ok(Self::Offer(transport, offer)),
            Ok(BootstrapAnswer::Busy(busy)) => Ok(Self::Busy(busy)),
            Err(OfferError::UnsupportedVersion) => Ok(Self::VersionMismatch),
            Err(error) => Err(PairingError::Offer(error)),
        }
    }
}

/// A pairing connection the caller already opened, as the one custodian a
/// code is tried with.
#[derive(Debug)]
pub struct OpenedConnection<Transport>(Option<Transport>);

impl<Transport> OpenedConnection<Transport> {
    /// The connection `transport`, past its `"pairing"` routing preamble.
    pub const fn new(transport: Transport) -> Self {
        Self(Some(transport))
    }
}

impl<Transport: FrameTransport> PairingCandidateSource for OpenedConnection<Transport> {
    type Endpoint = ();
    type Transport = Transport;

    fn discover(&mut self) -> Option<Vec<()>> {
        self.0.is_some().then(|| vec![()])
    }

    fn open(&mut self, _endpoint: &()) -> Option<PairingConnection<Transport>> {
        PairingConnection::read(self.0.take()?).ok()
    }
}

/// A custodian's proof that it holds the code: its `CPace` step 2 verified,
/// with the step 3 that answers it and the key both sides derived.
pub(super) struct CodeConfirmed {
    pub(super) candidate_id: String,
    pub(super) step_three: BinaryFrame,
    pub(super) pairing_secret: PairingSecret,
}

/// What a custodian answered to `CPace` step 1.
pub(super) enum StepTwoAnswer {
    /// Its step 2 verified: it holds the code.
    Confirmed(CodeConfirmed),
    /// It answered `pairing-busy` in place of step 2 (section 4.2, "Busy
    /// Refusal" item 2).
    Busy(PairingBusy),
    /// The transport refused `CPace` step 1 with [`TransportError::Refused`]
    /// (BLE ATT Application Error); the caller re-reads the bootstrap answer.
    StepOneRefused,
}
