// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

use crate::{
    BinaryFrame, DisplayName, DisplayText, EndpointRole, NegotiatedParameters, PairId,
    PairKeyMaterial, PairRecord, PairingConfirmMessage, PairingHelloMessage, ProfileName,
    SecureChannel, TransportCandidate, TypedMessage, compute_grants_hash,
};

use super::{PairingError, PairingStorage, open_typed, seal_typed};

/// Authenticated pairing channel awaiting hello and equal grant confirmation.
pub struct PairingConfirmation {
    pub(super) role: EndpointRole,
    pub(super) pair_id: PairId,
    pub(super) offer_hash: [u8; 32],
    pub(super) candidate: TransportCandidate,
    pub(super) offered_profiles: Vec<ProfileName>,
    pub(super) local_keys: PairKeyMaterial,
    pub(super) remote_static_public: [u8; 32],
    pub(super) channel: SecureChannel,
    pub(super) local_hello_sent: bool,
    pub(super) peer_hello: Option<PairingHelloMessage>,
    pub(super) local_grants: Option<Vec<ProfileName>>,
    pub(super) peer_grants: Option<Vec<ProfileName>>,
}

impl PairingConfirmation {
    /// Pair identifier derived from the authenticated transcript.
    #[must_use]
    pub const fn pair_id(&self) -> PairId {
        self.pair_id
    }

    /// Send this endpoint's display name and platform description with the
    /// exact negotiated-parameter echo (section 4.3 item 3).
    ///
    /// # Errors
    /// [`PairingError`] on a duplicate hello, a platform description that
    /// is blank or longer than 256 bytes, or a seal failure.
    pub fn send_hello(
        &mut self,
        display_name: DisplayName,
        platform: DisplayText,
    ) -> Result<BinaryFrame, PairingError> {
        if self.local_hello_sent {
            return Err(PairingError::DuplicateMessage);
        }
        let requested_profiles =
            (self.role == EndpointRole::Requester).then(|| self.offered_profiles.clone());
        let message = TypedMessage::PairingHello(PairingHelloMessage {
            parameters: NegotiatedParameters {
                offer_hash: self.offer_hash,
                transport_profile: self.candidate.profile.clone(),
                candidate_id: self.candidate.candidate_id.clone(),
            },
            display_name,
            platform,
            requested_profiles,
        });
        let frame = seal_typed(&mut self.channel, &message)?;
        self.local_hello_sent = true;
        Ok(frame)
    }

    /// Receive and verify the authenticated peer hello and full parameter echo.
    ///
    /// # Errors
    /// [`PairingError`] on a duplicate or unexpected message, a parameter
    /// mismatch, or a role violation.
    ///
    /// # Panics
    /// Never; the hello is stored before it is borrowed back.
    pub fn receive_hello(
        &mut self,
        frame: &BinaryFrame,
        now_ms: u64,
    ) -> Result<&PairingHelloMessage, PairingError> {
        if self.peer_hello.is_some() {
            return Err(PairingError::DuplicateMessage);
        }
        let TypedMessage::PairingHello(hello) = open_typed(&mut self.channel, frame, now_ms)?
        else {
            return Err(PairingError::UnexpectedMessage);
        };
        let expected = NegotiatedParameters {
            offer_hash: self.offer_hash,
            transport_profile: self.candidate.profile.clone(),
            candidate_id: self.candidate.candidate_id.clone(),
        };
        if hello.parameters != expected {
            return Err(PairingError::ParameterMismatch);
        }
        match self.role {
            EndpointRole::Requester if hello.requested_profiles.is_some() => {
                return Err(PairingError::RoleViolation);
            }
            EndpointRole::Proxy => {
                let requested = hello
                    .requested_profiles
                    .as_ref()
                    .ok_or(PairingError::RoleViolation)?;
                if requested != &self.offered_profiles {
                    return Err(PairingError::GrantMismatch);
                }
            }
            EndpointRole::Requester => {}
        }
        Ok(self.peer_hello.insert(hello))
    }

    /// Send the locally confirmed, sorted grant set.
    ///
    /// # Errors
    /// [`PairingError`] before both hellos complete, on a duplicate
    /// confirmation, an invalid grant set, or a grant mismatch.
    pub fn send_confirmation(
        &mut self,
        mut granted_profiles: Vec<ProfileName>,
    ) -> Result<BinaryFrame, PairingError> {
        if !self.local_hello_sent || self.peer_hello.is_none() {
            return Err(PairingError::HelloIncomplete);
        }
        if self.local_grants.is_some() {
            return Err(PairingError::DuplicateMessage);
        }
        validate_grants(&granted_profiles, &self.offered_profiles)?;
        granted_profiles
            .sort_by(|left, right| left.as_str().as_bytes().cmp(right.as_str().as_bytes()));
        if let Some(peer) = self.peer_grants.as_ref()
            && peer != &granted_profiles
        {
            return Err(PairingError::GrantMismatch);
        }
        let message = TypedMessage::PairingConfirm(PairingConfirmMessage {
            granted_profiles: granted_profiles.clone(),
        });
        let frame = seal_typed(&mut self.channel, &message)?;
        self.local_grants = Some(granted_profiles);
        Ok(frame)
    }

    /// Receive the peer's explicit grant confirmation.
    ///
    /// # Errors
    /// [`PairingError`] on a duplicate or unexpected message, an invalid
    /// grant set, or a grant mismatch.
    ///
    /// # Panics
    /// Never; the grant set is stored before it is borrowed back.
    pub fn receive_confirmation(
        &mut self,
        frame: &BinaryFrame,
        now_ms: u64,
    ) -> Result<&[ProfileName], PairingError> {
        if self.peer_grants.is_some() {
            return Err(PairingError::DuplicateMessage);
        }
        let TypedMessage::PairingConfirm(confirm) = open_typed(&mut self.channel, frame, now_ms)?
        else {
            return Err(PairingError::UnexpectedMessage);
        };
        validate_grants(&confirm.granted_profiles, &self.offered_profiles)?;
        if let Some(local) = self.local_grants.as_ref()
            && local != &confirm.granted_profiles
        {
            return Err(PairingError::GrantMismatch);
        }
        Ok(self.peer_grants.insert(confirm.granted_profiles))
    }

    /// Build the only persistable record after both explicit confirmations,
    /// keeping the pairing channel open for the storage confirmation
    /// (section 4.3 item 4). The caller stores the record durably and then
    /// confirms the storage with [`PairingStorage::send_stored`].
    ///
    /// # Errors
    /// [`PairingError`] before both hellos and both equal confirmations
    /// complete, or when the record cannot be constructed.
    pub fn into_storage(
        self,
        created_at_ms: u64,
    ) -> Result<(PairRecord, PairingStorage), PairingError> {
        if !self.local_hello_sent || self.peer_hello.is_none() {
            return Err(PairingError::HelloIncomplete);
        }
        let local_grants = self
            .local_grants
            .ok_or(PairingError::ConfirmationIncomplete)?;
        let peer_grants = self
            .peer_grants
            .ok_or(PairingError::ConfirmationIncomplete)?;
        if local_grants != peer_grants {
            return Err(PairingError::GrantMismatch);
        }
        let grants_hash = compute_grants_hash(&local_grants).map_err(PairingError::Crypto)?;
        let peer_display_name = self
            .peer_hello
            .map(|hello| hello.display_name)
            .ok_or(PairingError::HelloIncomplete)?;
        let local_private = self.local_keys.with_private_key(|bytes| *bytes);
        let record = PairRecord::new(
            self.pair_id,
            self.role,
            local_private,
            *self.local_keys.public_key(),
            self.remote_static_public,
            grants_hash,
            local_grants,
            peer_display_name,
            created_at_ms,
        )
        .map_err(PairingError::PairRecord)?
        .awaiting_storage_confirmation();
        Ok((record, PairingStorage::new(self.pair_id, self.channel)))
    }
}

impl fmt::Debug for PairingConfirmation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PairingConfirmation")
            .field("role", &self.role)
            .field("pair_id", &self.pair_id)
            .field("candidate", &self.candidate.candidate_id)
            .field("local_keys", &"[pair key material]")
            .field("channel", &"[secure channel]")
            .field("local_hello_sent", &self.local_hello_sent)
            .field("peer_hello_received", &self.peer_hello.is_some())
            .field("local_grants", &self.local_grants)
            .field("peer_grants", &self.peer_grants)
            .finish_non_exhaustive()
    }
}

fn validate_grants(grants: &[ProfileName], offered: &[ProfileName]) -> Result<(), PairingError> {
    let mut names = grants
        .iter()
        .map(|profile| profile.as_str())
        .collect::<Vec<_>>();
    names.sort_unstable();
    if grants.is_empty()
        || names.windows(2).any(|pair| pair[0] == pair[1])
        || grants.iter().any(|grant| !offered.contains(grant))
    {
        return Err(PairingError::InvalidGrantSet);
    }
    Ok(())
}
