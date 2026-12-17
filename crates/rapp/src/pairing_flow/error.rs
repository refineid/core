// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

use crate::{CryptoError, MessageError, OpenError, PairRecordError, PairingOfferError};

/// Pairing attempt failure. Once Noise authenticated the peer, semantic/open
/// violations abort and invalidate this offer but do not create a pair record.
#[derive(Debug, Clone, Copy)]
pub enum PairingError {
    /// Offer failed structural or policy validation.
    Offer(PairingOfferError),
    /// Handshake or channel cryptography failed.
    Crypto(CryptoError),
    /// Authenticated frame failed decryption or envelope validation.
    Open(OpenError),
    /// Authenticated message failed semantic decoding.
    Message(MessageError),
    /// Pair record could not be constructed.
    PairRecord(PairRecordError),
    /// Candidate identifier matches zero or several offered candidates.
    CandidateNotUnique,
    /// Offer names a profile outside the registry.
    UnsupportedProfile,
    /// Completed handshake produced no pairing-channel identifiers.
    MissingPairId,
    /// The same confirmation-phase message arrived or was sent twice.
    DuplicateMessage,
    /// Message type is not legal in the confirmation phase.
    UnexpectedMessage,
    /// Peer's negotiated-parameter echo differs from the local view.
    ParameterMismatch,
    /// Requested-profile field contradicts the sender's role.
    RoleViolation,
    /// Confirmation was attempted before both hellos completed.
    HelloIncomplete,
    /// Pair record was requested before both confirmations.
    ConfirmationIncomplete,
    /// Grant set is empty, duplicated, or outside the offered set.
    InvalidGrantSet,
    /// The two granted sets are not equal.
    GrantMismatch,
    /// The peer's storage confirmation names another pairing: an
    /// authenticated protocol violation (section 4.3 item 4).
    PairIdMismatch,
    /// Activity was claimed before both storage confirmations.
    StorageUnconfirmed,
}

impl fmt::Display for PairingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl core::error::Error for PairingError {}
