// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Public cryptographic parameter, key-material, and error types for RAPP.

use zeroize::ZeroizeOnDrop;

use crate::{FrameError, GrantsHash, PairId, PairingSecret, SessionId, WireError, X25519_KEY_SIZE};

use super::channel::SecureChannel;

/// Local endpoint role in the fixed RAPP Noise patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    /// Noise initiator. RAPP fixes this as the requester.
    Initiator,
    /// Noise responder. RAPP fixes this as the authorization proxy.
    Responder,
}

/// Fresh pair-specific X25519 key material.
#[derive(ZeroizeOnDrop)]
pub struct PairKeyMaterial {
    pub(super) private_key: [u8; X25519_KEY_SIZE],
    public_key: [u8; X25519_KEY_SIZE],
}

impl PairKeyMaterial {
    /// Reconstruct bytes obtained from a device-only platform key store.
    #[must_use]
    pub const fn reconstruct(
        private_key: [u8; X25519_KEY_SIZE],
        public_key: [u8; X25519_KEY_SIZE],
    ) -> Self {
        Self {
            private_key,
            public_key,
        }
    }

    /// Pair-specific public key.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; X25519_KEY_SIZE] {
        &self.public_key
    }

    /// Give a platform key-store adapter a scoped view of private bytes.
    ///
    /// The adapter must store them device-only, excluded from backup and
    /// synchronization, and must not retain the borrowed slice.
    pub fn with_private_key<R>(&self, use_key: impl FnOnce(&[u8; X25519_KEY_SIZE]) -> R) -> R {
        use_key(&self.private_key)
    }
}

impl core::fmt::Debug for PairKeyMaterial {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PairKeyMaterial")
            .field("private_key", &"[redacted]")
            .field("public_key", &self.public_key)
            .finish()
    }
}

/// Pairing-handshake transcript parameters known before Noise starts.
pub struct PairingHandshakeParameters<'a> {
    /// Fixed local Noise role.
    pub role: HandshakeRole,
    /// Fresh pair-specific local static key.
    pub local_keys: &'a PairKeyMaterial,
    /// Pairing pre-shared key from CPace, mixed as `psk3`.
    pub pairing_secret: &'a PairingSecret,
    /// Hash of the canonical pairing offer.
    pub offer_hash: [u8; crate::OFFER_HASH_SIZE],
    /// Selected registered transport profile.
    pub transport_profile: &'a str,
}

/// Session-handshake transcript parameters known before Noise starts.
pub struct SessionHandshakeParameters<'a> {
    /// Fixed local Noise role.
    pub role: HandshakeRole,
    /// Stored pair-specific local key.
    pub local_keys: &'a PairKeyMaterial,
    /// Stored public key of the paired peer.
    pub remote_public_key: &'a [u8; X25519_KEY_SIZE],
    /// Pair identifier derived during pairing.
    pub pair_id: PairId,
    /// Hash of the mutually confirmed grant set.
    pub grants_hash: GrantsHash,
    /// Selected registered transport profile.
    pub transport_profile: &'a str,
}

impl core::fmt::Debug for PairingHandshakeParameters<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PairingHandshakeParameters")
            .field("role", &self.role)
            .field("transport_profile", &self.transport_profile)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SessionHandshakeParameters<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionHandshakeParameters")
            .field("role", &self.role)
            .field("pair_id", &self.pair_id)
            .field("transport_profile", &self.transport_profile)
            .finish_non_exhaustive()
    }
}

/// Result of a completed Noise handshake.
pub struct HandshakeCompletion {
    /// Encrypted transport channel with fresh directional sequences.
    pub secure_channel: SecureChannel,
    /// Identifier derived from this fresh authenticated handshake.
    pub session_id: SessionId,
    /// Pairing-only identifier derived from the transcript.
    pub pair_id: Option<PairId>,
    /// Authenticated remote pair-specific static key.
    pub remote_static_key: [u8; X25519_KEY_SIZE],
}

impl core::fmt::Debug for HandshakeCompletion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeCompletion")
            .field("session_id", &self.session_id)
            .field("pair_id", &self.pair_id)
            .finish_non_exhaustive()
    }
}

/// Cryptographic construction failure before or during authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Mandatory suite could not be configured.
    Configuration,
    /// Resolver returned unexpected key material.
    InvalidKeyLength,
    /// Noise handshake processing failed.
    NoiseHandshake,
    /// A handshake message carried forbidden payload data.
    NonEmptyHandshakePayload,
    /// Transport conversion was requested too early.
    HandshakeIncomplete,
    /// Completed handshake did not expose the authenticated remote static key.
    MissingRemoteStatic,
    /// Frame crossed a named resource limit.
    Frame(FrameError),
    /// Transcript or outgoing envelope was not valid RAPP CBOR.
    Wire(WireError),
}

impl From<WireError> for CryptoError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

/// Failure while opening a post-handshake frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// Not attributable to the peer: close only this session.
    SessionIntegrityFailure,
    /// Successfully decrypted nonconforming traffic: revoke the pairing.
    AuthenticatedProtocolViolation(WireError),
}
