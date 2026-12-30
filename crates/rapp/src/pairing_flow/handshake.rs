// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

use crate::{
    BinaryFrame, EndpointRole, HandshakeChannel, HandshakeRole, PairKeyMaterial,
    PairingHandshakeParameters, PairingOffer, PairingSecret, ProfileName, TransportCandidate,
};

use super::{PairingConfirmation, PairingError};

/// In-progress mandatory Noise `XXpsk3` handshake.
pub struct PairingHandshake {
    role: EndpointRole,
    offer: PairingOffer,
    offer_hash: [u8; crate::OFFER_HASH_SIZE],
    candidate: TransportCandidate,
    offered_profiles: Vec<ProfileName>,
    local_keys: PairKeyMaterial,
    channel: HandshakeChannel,
}

impl PairingHandshake {
    /// Creates one handshake for exactly one offered transport candidate.
    ///
    /// # Errors
    /// [`PairingAttemptFailure`] returning the still-live offer when the
    /// candidate is not unique, a profile is unregistered, or the handshake
    /// cannot be constructed.
    #[allow(
        clippy::result_large_err,
        reason = "the failure returns ownership of the still-live offer so a later candidate attempt can reuse it"
    )]
    pub fn begin(
        role: EndpointRole,
        offer: PairingOffer,
        candidate_id: &str,
        local_keys: PairKeyMaterial,
        pairing_secret: &PairingSecret,
    ) -> Result<Self, PairingAttemptFailure> {
        let matches = offer
            .transports
            .iter()
            .filter(|candidate| candidate.candidate_id == candidate_id)
            .cloned()
            .collect::<Vec<_>>();
        let [candidate] = matches.as_slice() else {
            return Err(PairingAttemptFailure::new(
                PairingError::CandidateNotUnique,
                offer,
            ));
        };
        let candidate = candidate.clone();
        let mut offered_profiles = offer.profiles.clone();
        offered_profiles
            .sort_by(|left, right| left.as_str().as_bytes().cmp(right.as_str().as_bytes()));
        let offer_hash = match offer.offer_hash().map_err(PairingError::Offer) {
            Ok(hash) => hash,
            Err(error) => return Err(PairingAttemptFailure::new(error, offer)),
        };
        let channel = match HandshakeChannel::pairing(&PairingHandshakeParameters {
            role: handshake_role(role),
            local_keys: &local_keys,
            pairing_secret,
            offer_hash,
            transport_profile: &candidate.profile,
        })
        .map_err(PairingError::Crypto)
        {
            Ok(channel) => channel,
            Err(error) => return Err(PairingAttemptFailure::new(error, offer)),
        };
        Ok(Self {
            role,
            offer,
            offer_hash,
            candidate,
            offered_profiles,
            local_keys,
            channel,
        })
    }

    /// Produce the next role-specific empty-payload handshake frame.
    ///
    /// # Errors
    /// [`PairingError::Crypto`] when it is not this role's turn or the
    /// handshake already failed.
    pub fn write_message(&mut self) -> Result<BinaryFrame, PairingError> {
        self.channel.write_message().map_err(PairingError::Crypto)
    }

    /// Consume one role-specific handshake frame and reject payload bytes.
    ///
    /// # Errors
    /// [`PairingError::Crypto`] on a failed handshake message or a non-empty
    /// payload.
    pub fn read_message(&mut self, frame: &BinaryFrame) -> Result<(), PairingError> {
        self.channel
            .read_message(frame)
            .map_err(PairingError::Crypto)
    }

    /// Whether the Noise handshake has completed.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.channel.is_complete()
    }

    /// End an unauthenticated candidate attempt without consuming the active
    /// pairing offer. The caller may start another candidate only after recovering
    /// this value, so two attempts cannot share the one-use secret.
    #[must_use]
    pub fn abort(self) -> PairingOffer {
        self.offer
    }

    /// Complete Noise, destroy the pairing secret, and enter authenticated explicit
    /// confirmation. If Noise is not complete, the failure returns ownership
    /// of the still-live offer for a later candidate attempt.
    ///
    /// # Errors
    /// [`PairingAttemptFailure`] returning the still-live offer when Noise is
    /// incomplete or the channel identifiers are missing.
    #[allow(
        clippy::result_large_err,
        reason = "the failure returns ownership of the still-live offer so a later candidate attempt can reuse it"
    )]
    pub fn into_confirmation(self) -> Result<PairingConfirmation, PairingAttemptFailure> {
        let Self {
            role,
            offer,
            offer_hash,
            candidate,
            offered_profiles,
            local_keys,
            channel,
        } = self;
        let completion = match channel.complete().map_err(PairingError::Crypto) {
            Ok(completion) => completion,
            Err(error) => return Err(PairingAttemptFailure::new(error, offer)),
        };
        let Some(pair_id) = completion.pair_id else {
            return Err(PairingAttemptFailure::new(
                PairingError::MissingPairId,
                offer,
            ));
        };
        drop(offer);
        Ok(PairingConfirmation {
            role,
            pair_id,
            offer_hash,
            candidate,
            offered_profiles,
            local_keys,
            remote_static_public: completion.remote_static_key,
            channel: completion.secure_channel,
            local_hello_sent: false,
            peer_hello: None,
            local_grants: None,
            peer_grants: None,
        })
    }
}

/// An unauthenticated candidate failure that returns the active pairing offer.
///
/// The offer is intentionally not printable or clonable. Recover it with
/// [`Self::into_parts`] before beginning a replacement candidate attempt.
pub struct PairingAttemptFailure {
    error: PairingError,
    offer: PairingOffer,
}

impl PairingAttemptFailure {
    const fn new(error: PairingError, offer: PairingOffer) -> Self {
        Self { error, offer }
    }

    /// Failure that ended the candidate attempt.
    #[must_use]
    pub const fn error(&self) -> &PairingError {
        &self.error
    }

    /// Recover the failure and the still-live offer.
    #[must_use]
    pub fn into_parts(self) -> (PairingError, PairingOffer) {
        (self.error, self.offer)
    }
}

impl fmt::Debug for PairingAttemptFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PairingAttemptFailure")
            .field("error", &self.error)
            .field("offer", &"<redacted active offer>")
            .finish()
    }
}

impl fmt::Debug for PairingHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PairingHandshake")
            .field("role", &self.role)
            .field("offer", &"[secret-bearing offer]")
            .field("candidate", &self.candidate.candidate_id)
            .field("offered_profiles", &self.offered_profiles)
            .field("local_keys", &"[pair key material]")
            .field("complete", &self.channel.is_complete())
            .finish_non_exhaustive()
    }
}

pub(crate) const fn handshake_role(role: EndpointRole) -> HandshakeRole {
    match role {
        EndpointRole::Requester => HandshakeRole::Initiator,
        EndpointRole::Proxy => HandshakeRole::Responder,
    }
}
