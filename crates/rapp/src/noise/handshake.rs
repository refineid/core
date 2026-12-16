// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `Noise_KK_25519_ChaChaPoly_SHA512` handshake state machine.

use super::keys::{X25519PrivateKey, X25519PublicKey};
use super::symmetric::{
    NOISE_HASH_SIZE, NoiseCipherState, NoiseSymmetricState, NoiseTransport, ProtocolName,
};
use crate::{CryptoError, HandshakeRole, MANDATORY_SESSION_SUITE, NOISE_TAG_SIZE, X25519_KEY_SIZE};

/// Length of each `Noise_KK` handshake message: one ephemeral public key and
/// the tag over the empty payload.
pub const KK_HANDSHAKE_MESSAGE_SIZE: usize = X25519_KEY_SIZE + NOISE_TAG_SIZE;

/// Number of handshake messages in `Noise_KK`.
const KK_HANDSHAKE_MESSAGE_COUNT: usize = 2;

/// Validated `Noise_KK` wire handshake message (`e || encrypted_payload`).
struct HandshakeMessage<'a> {
    ephemeral: X25519PublicKey,
    encrypted_payload: &'a [u8],
}

impl<'a> HandshakeMessage<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, CryptoError> {
        if bytes.len() < KK_HANDSHAKE_MESSAGE_SIZE {
            return Err(CryptoError::NoiseHandshake);
        }
        let (ephemeral_bytes, encrypted_payload) = bytes.split_at(X25519_KEY_SIZE);
        let ephemeral: [u8; X25519_KEY_SIZE] = ephemeral_bytes
            .try_into()
            .map_err(|_| CryptoError::NoiseHandshake)?;
        Ok(Self {
            ephemeral: X25519PublicKey::from_bytes(ephemeral),
            encrypted_payload,
        })
    }
}

/// Handshake state machine for `Noise_KK_25519_ChaChaPoly_SHA512`.
pub struct KkHandshakeState {
    role: HandshakeRole,
    symmetric: NoiseSymmetricState,
    local_static_priv: X25519PrivateKey,
    remote_static_pub: X25519PublicKey,
    local_ephemeral_priv: Option<X25519PrivateKey>,
    remote_ephemeral_pub: Option<X25519PublicKey>,
    #[cfg(feature = "test-vectors")]
    fixed_ephemeral_priv: Option<X25519PrivateKey>,
    message_index: usize,
    finished: bool,
}

impl KkHandshakeState {
    /// Initialize a `Noise_KK` session handshake state with both static
    /// public keys as pre-messages.
    ///
    /// # Errors
    /// Returns [`CryptoError::Configuration`] if prologue mixing or keys fail.
    pub fn new(
        role: HandshakeRole,
        local_static_priv: &[u8; X25519_KEY_SIZE],
        remote_static_pub: &[u8; X25519_KEY_SIZE],
        prologue: &[u8],
    ) -> Result<Self, CryptoError> {
        let local_static_priv = X25519PrivateKey::from_bytes(*local_static_priv);
        let remote_static_pub = X25519PublicKey::from_bytes(*remote_static_pub);
        let mut symmetric = NoiseSymmetricState::new(ProtocolName::new(MANDATORY_SESSION_SUITE));
        symmetric.mix_hash(prologue);

        let local_static_pub = local_static_priv.public_key();
        // Pre-messages: -> s, <- s
        match role {
            HandshakeRole::Initiator => {
                symmetric.mix_public_key(&local_static_pub);
                symmetric.mix_public_key(&remote_static_pub);
            }
            HandshakeRole::Responder => {
                symmetric.mix_public_key(&remote_static_pub);
                symmetric.mix_public_key(&local_static_pub);
            }
        }

        Ok(Self {
            role,
            symmetric,
            local_static_priv,
            remote_static_pub,
            local_ephemeral_priv: None,
            remote_ephemeral_pub: None,
            #[cfg(feature = "test-vectors")]
            fixed_ephemeral_priv: None,
            message_index: 0,
            finished: false,
        })
    }

    /// Fix the ephemeral private key for known-answer vectors.
    #[cfg(feature = "test-vectors")]
    pub fn set_fixed_ephemeral_for_testing(&mut self, fixed: [u8; X25519_KEY_SIZE]) {
        self.fixed_ephemeral_priv = Some(X25519PrivateKey::from_bytes(fixed));
    }

    /// Transcript handshake hash.
    #[must_use]
    pub const fn handshake_hash(&self) -> [u8; NOISE_HASH_SIZE] {
        self.symmetric.handshake_hash().to_bytes()
    }

    /// Remote static public key.
    #[must_use]
    pub const fn remote_static(&self) -> [u8; X25519_KEY_SIZE] {
        self.remote_static_pub.to_bytes()
    }

    /// Whether the two-message handshake has completed.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Produce the next handshake message frame payload.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseHandshake`] on protocol violation or cipher error.
    pub fn write_message(
        &mut self,
        payload: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if self.finished {
            return Err(CryptoError::NoiseHandshake);
        }
        let message = match (self.role, self.message_index) {
            (HandshakeRole::Initiator, 0) => self.write_initiator_message_1(payload)?,
            (HandshakeRole::Responder, 1) => self.write_responder_message_2(payload)?,
            _ => return Err(CryptoError::NoiseHandshake),
        };
        if output.len() < message.len() {
            return Err(CryptoError::NoiseHandshake);
        }
        output[..message.len()].copy_from_slice(&message);
        self.advance();
        Ok(message.len())
    }

    /// Consume the incoming handshake message frame payload.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseHandshake`] on protocol violation or decryption error.
    pub fn read_message(
        &mut self,
        message: &[u8],
        payload_out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if self.finished {
            return Err(CryptoError::NoiseHandshake);
        }
        let parsed = HandshakeMessage::parse(message)?;
        let payload = match (self.role, self.message_index) {
            (HandshakeRole::Responder, 0) => self.read_responder_message_1(&parsed)?,
            (HandshakeRole::Initiator, 1) => self.read_initiator_message_2(&parsed)?,
            _ => return Err(CryptoError::NoiseHandshake),
        };
        if payload_out.len() < payload.len() {
            return Err(CryptoError::NoiseHandshake);
        }
        payload_out[..payload.len()].copy_from_slice(&payload);
        self.advance();
        Ok(payload.len())
    }

    fn advance(&mut self) {
        self.message_index += 1;
        if self.message_index == KK_HANDSHAKE_MESSAGE_COUNT {
            self.finished = true;
            // Dropping the Option<X25519PrivateKey> zeroizes the ephemeral scalar.
            let _ = self.local_ephemeral_priv.take();
        }
    }

    /// Draws the ephemeral key, writes `e` and mixes it.
    fn write_ephemeral(&mut self, buffer: &mut Vec<u8>) -> Result<(), CryptoError> {
        let ephemeral_priv = self.next_ephemeral_private()?;
        let ephemeral_pub = ephemeral_priv.public_key();
        self.local_ephemeral_priv = Some(ephemeral_priv);
        buffer.extend_from_slice(ephemeral_pub.as_bytes());
        self.symmetric.mix_public_key(&ephemeral_pub);
        Ok(())
    }

    /// The pinned ephemeral private key when one is set, a fresh one otherwise.
    #[cfg(feature = "test-vectors")]
    fn next_ephemeral_private(&mut self) -> Result<X25519PrivateKey, CryptoError> {
        match self.fixed_ephemeral_priv.take() {
            Some(fixed) => Ok(fixed),
            None => X25519PrivateKey::generate(),
        }
    }

    /// A fresh ephemeral private key for every handshake.
    #[cfg(not(feature = "test-vectors"))]
    fn next_ephemeral_private(&mut self) -> Result<X25519PrivateKey, CryptoError> {
        X25519PrivateKey::generate()
    }

    /// Records the peer's ephemeral public key `e` and mixes it into the transcript.
    fn accept_remote_ephemeral(&mut self, ephemeral: X25519PublicKey) {
        self.remote_ephemeral_pub = Some(ephemeral);
        self.symmetric.mix_public_key(&ephemeral);
    }

    /// Message 1: `e, es, ss`
    fn write_initiator_message_1(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut buffer = Vec::with_capacity(KK_HANDSHAKE_MESSAGE_SIZE + payload.len());
        self.write_ephemeral(&mut buffer)?;
        let ephemeral_priv = self
            .local_ephemeral_priv
            .as_ref()
            .ok_or(CryptoError::NoiseHandshake)?;
        let es = ephemeral_priv.diffie_hellman(&self.remote_static_pub)?;
        let ss = self
            .local_static_priv
            .diffie_hellman(&self.remote_static_pub)?;
        self.symmetric.mix_key(&es);
        self.symmetric.mix_key(&ss);
        buffer.extend_from_slice(&self.symmetric.encrypt_and_hash(payload)?);
        Ok(buffer)
    }

    /// Read Message 1: `e, es, ss`
    fn read_responder_message_1(
        &mut self,
        message: &HandshakeMessage<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.accept_remote_ephemeral(message.ephemeral);
        let es = self.local_static_priv.diffie_hellman(&message.ephemeral)?;
        let ss = self
            .local_static_priv
            .diffie_hellman(&self.remote_static_pub)?;
        self.symmetric.mix_key(&es);
        self.symmetric.mix_key(&ss);
        self.symmetric.decrypt_and_hash(message.encrypted_payload)
    }

    /// Message 2: `e, ee, se`
    fn write_responder_message_2(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let remote_ephemeral = self
            .remote_ephemeral_pub
            .ok_or(CryptoError::NoiseHandshake)?;
        let mut buffer = Vec::with_capacity(KK_HANDSHAKE_MESSAGE_SIZE + payload.len());
        self.write_ephemeral(&mut buffer)?;
        let ephemeral_priv = self
            .local_ephemeral_priv
            .as_ref()
            .ok_or(CryptoError::NoiseHandshake)?;
        let ee = ephemeral_priv.diffie_hellman(&remote_ephemeral)?;
        let se = ephemeral_priv.diffie_hellman(&self.remote_static_pub)?;
        self.symmetric.mix_key(&ee);
        self.symmetric.mix_key(&se);
        buffer.extend_from_slice(&self.symmetric.encrypt_and_hash(payload)?);
        Ok(buffer)
    }

    /// Read Message 2: `e, ee, se`
    fn read_initiator_message_2(
        &mut self,
        message: &HandshakeMessage<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        let local_ephemeral = self
            .local_ephemeral_priv
            .as_ref()
            .ok_or(CryptoError::NoiseHandshake)?;
        let ee = local_ephemeral.diffie_hellman(&message.ephemeral)?;
        let se = self.local_static_priv.diffie_hellman(&message.ephemeral)?;
        self.accept_remote_ephemeral(message.ephemeral);
        self.symmetric.mix_key(&ee);
        self.symmetric.mix_key(&se);
        self.symmetric.decrypt_and_hash(message.encrypted_payload)
    }

    /// Enter transport mode once the handshake has completed.
    ///
    /// # Errors
    /// Returns [`CryptoError::HandshakeIncomplete`] if called before the handshake finishes.
    pub fn into_transport(self) -> Result<NoiseTransport, CryptoError> {
        if !self.finished {
            return Err(CryptoError::HandshakeIncomplete);
        }
        let (c1, c2) = self.symmetric.split();
        let mut send = NoiseCipherState::new();
        let mut receive = NoiseCipherState::new();
        match self.role {
            HandshakeRole::Initiator => {
                send.initialize_key(c1);
                receive.initialize_key(c2);
            }
            HandshakeRole::Responder => {
                send.initialize_key(c2);
                receive.initialize_key(c1);
            }
        }
        Ok(NoiseTransport::new(send, receive))
    }
}
