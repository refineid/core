// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Noise handshake, encrypted transport channel, and transcript-bound hashes.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256, Sha512};
use snow::{Builder, HandshakeState, TransportState, params::NoiseParams};

use crate::{
    BinaryFrame, CPACE_KC2_SUITE, Envelope, GRANTS_HASH_SIZE, GrantsHash, MANDATORY_PAIRING_SUITE,
    MANDATORY_SESSION_SUITE, MAX_FRAME_PLAINTEXT, MAX_FRAME_SIZE, MessageType, NOISE_TAG_SIZE,
    PAIR_ID_SIZE, PairId, ProfileName, SESSION_ID_SIZE, SequenceGuard, SessionId, WIRE_VERSION,
    WireValue, X25519_KEY_SIZE, encode_deterministic_cbor,
    noise::{KkHandshakeState, NoiseTransport},
};

use super::{
    resolver::noise_builder,
    types::{
        CryptoError, HandshakeCompletion, HandshakeRole, OpenError, PairingHandshakeParameters,
        SessionHandshakeParameters,
    },
};

enum HandshakeChannelState {
    Snow(Box<HandshakeState>),
    Kk(Box<KkHandshakeState>),
}

/// Noise handshake plus the values derived on completion.
pub struct HandshakeChannel {
    state: HandshakeChannelState,
    derive_pair: bool,
}

impl core::fmt::Debug for HandshakeChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeChannel")
            .field("derive_pair", &self.derive_pair)
            .finish_non_exhaustive()
    }
}

enum TransportMode {
    Snow(Box<TransportState>),
    Native(NoiseTransport),
}

/// Mutually authenticated encrypted RAPP transport channel.
pub struct SecureChannel {
    transport: TransportMode,
    sequence: SequenceGuard,
}

impl core::fmt::Debug for SecureChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecureChannel")
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

/// Pre-shared key slot index for `Noise_XXpsk3` (Noise rev 34 section 9.2).
const NOISE_PSK3_INDEX: u8 = 3;

impl HandshakeChannel {
    /// Begin the mandatory `XXpsk3` pairing handshake.
    ///
    /// # Errors
    /// [`CryptoError`] when the suite, keys, or prologue cannot be
    /// configured.
    pub fn pairing(parameters: &PairingHandshakeParameters<'_>) -> Result<Self, CryptoError> {
        let prologue = pairing_prologue(parameters.offer_hash, parameters.transport_profile)?;
        let params: NoiseParams = MANDATORY_PAIRING_SUITE
            .parse()
            .map_err(|_| CryptoError::Configuration)?;
        let builder = noise_builder(params)
            .local_private_key(&parameters.local_keys.private_key)
            .map_err(|_| CryptoError::Configuration)?
            .psk(NOISE_PSK3_INDEX, parameters.pairing_secret.expose())
            .map_err(|_| CryptoError::Configuration)?
            .prologue(&prologue)
            .map_err(|_| CryptoError::Configuration)?;
        Ok(Self {
            state: HandshakeChannelState::Snow(Box::new(build(builder, parameters.role)?)),
            derive_pair: true,
        })
    }

    /// Begin the mandatory pair-specific `Noise_KK` session handshake.
    ///
    /// # Errors
    /// [`CryptoError`] when the suite, keys, or prologue cannot be
    /// configured.
    pub fn session(parameters: &SessionHandshakeParameters<'_>) -> Result<Self, CryptoError> {
        let prologue = session_prologue(
            parameters.pair_id,
            parameters.grants_hash,
            parameters.transport_profile,
        )?;
        let state = KkHandshakeState::new(
            parameters.role,
            &parameters.local_keys.private_key,
            parameters.remote_public_key,
            &prologue,
        )?;
        Ok(Self {
            state: HandshakeChannelState::Kk(Box::new(state)),
            derive_pair: false,
        })
    }

    /// Produce one Noise handshake frame with the required empty payload.
    ///
    /// # Errors
    /// [`CryptoError`] when Noise refuses the message or the frame crosses a
    /// resource limit.
    pub fn write_message(&mut self) -> Result<BinaryFrame, CryptoError> {
        let mut output = vec![0_u8; MAX_FRAME_SIZE];
        let length = match &mut self.state {
            HandshakeChannelState::Snow(state) => state
                .write_message(&[], &mut output)
                .map_err(|_| CryptoError::NoiseHandshake)?,
            HandshakeChannelState::Kk(state) => state
                .write_message(&[], &mut output)
                .map_err(|_| CryptoError::NoiseHandshake)?,
        };
        output.truncate(length);
        BinaryFrame::reconstruct(output).map_err(CryptoError::Frame)
    }

    /// Consume one Noise handshake frame and require an empty payload.
    ///
    /// # Errors
    /// [`CryptoError`] on a failed handshake message or a non-empty payload.
    pub fn read_message(&mut self, frame: &BinaryFrame) -> Result<(), CryptoError> {
        let mut payload = zeroize::Zeroizing::new(vec![0_u8; MAX_FRAME_SIZE]);
        let length = match &mut self.state {
            HandshakeChannelState::Snow(state) => state
                .read_message(frame.as_bytes(), &mut payload)
                .map_err(|_| CryptoError::NoiseHandshake)?,
            HandshakeChannelState::Kk(state) => state
                .read_message(frame.as_bytes(), &mut payload)
                .map_err(|_| CryptoError::NoiseHandshake)?,
        };
        if length != 0 {
            return Err(CryptoError::NonEmptyHandshakePayload);
        }
        Ok(())
    }

    /// Whether the role-specific handshake pattern has completed.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        match &self.state {
            HandshakeChannelState::Snow(state) => state.is_handshake_finished(),
            HandshakeChannelState::Kk(state) => state.is_finished(),
        }
    }

    /// Derive identifiers and enter Noise transport mode.
    ///
    /// # Errors
    /// [`CryptoError`] when the handshake is incomplete or exposes no
    /// authenticated remote static key.
    pub fn complete(self) -> Result<HandshakeCompletion, CryptoError> {
        if !self.is_complete() {
            return Err(CryptoError::HandshakeIncomplete);
        }
        match self.state {
            HandshakeChannelState::Snow(state) => {
                let session_id = derive_session_id(state.get_handshake_hash());
                let pair_id = self
                    .derive_pair
                    .then(|| derive_pair_id(state.get_handshake_hash()));
                let remote_static: [u8; X25519_KEY_SIZE] = state
                    .get_remote_static()
                    .ok_or(CryptoError::MissingRemoteStatic)?
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?;
                let noise = state
                    .into_transport_mode()
                    .map_err(|_| CryptoError::NoiseHandshake)?;
                Ok(HandshakeCompletion {
                    secure_channel: SecureChannel {
                        transport: TransportMode::Snow(Box::new(noise)),
                        sequence: SequenceGuard::new(session_id),
                    },
                    session_id,
                    pair_id,
                    remote_static_key: remote_static,
                })
            }
            HandshakeChannelState::Kk(state) => {
                let handshake_hash = state.handshake_hash();
                let session_id = derive_session_id(&handshake_hash);
                let remote_static = state.remote_static();
                let transport = state.into_transport()?;
                Ok(HandshakeCompletion {
                    secure_channel: SecureChannel {
                        transport: TransportMode::Native(transport),
                        sequence: SequenceGuard::new(session_id),
                    },
                    session_id,
                    pair_id: None,
                    remote_static_key: remote_static,
                })
            }
        }
    }
}

impl SecureChannel {
    /// Encrypt one validated envelope. The send sequence advances only once
    /// the envelope has encoded within one frame and encrypted, so a refused
    /// body or a failed encryption leaves the sequence equal to the Noise
    /// nonce (section 7.2 item 3).
    ///
    /// # Errors
    /// [`CryptoError`] on an invalid body, a body that does not fit one
    /// frame, sequence exhaustion, or an encryption failure.
    pub fn seal(
        &mut self,
        message_type: MessageType,
        body: BTreeMap<String, WireValue>,
    ) -> Result<BinaryFrame, CryptoError> {
        let transport = &mut self.transport;
        let output = self.sequence.seal_next(message_type, body, |plaintext| {
            let mut output = vec![0_u8; plaintext.len() + NOISE_TAG_SIZE];
            let length = match transport {
                TransportMode::Snow(s) => s
                    .write_message(plaintext, &mut output)
                    .map_err(|_| CryptoError::NoiseHandshake)?,
                TransportMode::Native(n) => n
                    .write_message(plaintext, &mut output)
                    .map_err(|_| CryptoError::NoiseHandshake)?,
            };
            output.truncate(length);
            Ok::<_, CryptoError>(output)
        })?;
        BinaryFrame::reconstruct(output).map_err(CryptoError::Frame)
    }

    /// Authenticate, decrypt, parse, and sequence-check one frame.
    ///
    /// # Errors
    /// [`OpenError`] separating unattributable decryption failures from
    /// authenticated protocol violations.
    pub fn open(&mut self, frame: &BinaryFrame) -> Result<Envelope, OpenError> {
        let maximum_plaintext = frame.as_bytes().len().saturating_sub(NOISE_TAG_SIZE);
        let mut plaintext =
            zeroize::Zeroizing::new(vec![0_u8; maximum_plaintext.min(MAX_FRAME_PLAINTEXT)]);
        let length = match &mut self.transport {
            TransportMode::Snow(s) => s
                .read_message(frame.as_bytes(), &mut plaintext)
                .map_err(|_| OpenError::SessionIntegrityFailure)?,
            TransportMode::Native(n) => n
                .read_message(frame.as_bytes(), &mut plaintext)
                .map_err(|_| OpenError::SessionIntegrityFailure)?,
        };
        plaintext.truncate(length);
        let envelope =
            Envelope::decode(&plaintext).map_err(OpenError::AuthenticatedProtocolViolation)?;
        self.sequence
            .accept_incoming(&envelope)
            .map_err(OpenError::AuthenticatedProtocolViolation)?;
        Ok(envelope)
    }
}

fn build(builder: Builder<'_>, role: HandshakeRole) -> Result<HandshakeState, CryptoError> {
    match role {
        HandshakeRole::Initiator => builder.build_initiator(),
        HandshakeRole::Responder => builder.build_responder(),
    }
    .map_err(|_| CryptoError::Configuration)
}

/// Derive a session identifier from a completed Noise transcript.
#[must_use]
pub fn derive_session_id(handshake_hash: &[u8]) -> SessionId {
    let mut bytes = [0_u8; SESSION_ID_SIZE];
    let digest = Sha512::new()
        .chain_update(b"rapp-session-id")
        .chain_update(handshake_hash)
        .finalize();
    bytes.copy_from_slice(&digest[..SESSION_ID_SIZE]);
    SessionId::from_array(bytes)
}

/// Derive a permanent pair identifier from a completed pairing transcript.
#[must_use]
pub fn derive_pair_id(handshake_hash: &[u8]) -> PairId {
    let mut bytes = [0_u8; PAIR_ID_SIZE];
    let digest = Sha512::new()
        .chain_update(b"rapp-pair-id")
        .chain_update(handshake_hash)
        .finalize();
    bytes.copy_from_slice(&digest[..PAIR_ID_SIZE]);
    PairId::from_array(bytes)
}

/// Hash the lexicographically sorted granted-profile registry names.
///
/// # Errors
/// [`CryptoError::Wire`] when deterministic encoding fails.
pub fn compute_grants_hash(profiles: &[ProfileName]) -> Result<GrantsHash, CryptoError> {
    let mut names = profiles
        .iter()
        .map(|profile| profile.as_str())
        .collect::<Vec<_>>();
    names.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    names.dedup();
    let value = WireValue::Array(
        names
            .into_iter()
            .map(|name| WireValue::Text(name.to_owned()))
            .collect(),
    );
    let encoded = encode_deterministic_cbor(&value).map_err(CryptoError::Wire)?;
    let digest = Sha256::digest(encoded);
    let mut bytes = [0_u8; GRANTS_HASH_SIZE];
    bytes.copy_from_slice(&digest);
    Ok(GrantsHash::from_array(bytes))
}

pub(super) fn pairing_prologue(
    offer_hash: [u8; 32],
    transport_profile: &str,
) -> Result<Vec<u8>, CryptoError> {
    encode_deterministic_cbor(&WireValue::Array(vec![
        WireValue::Text("rapp-pairing".to_owned()),
        version_value(),
        WireValue::Text(CPACE_KC2_SUITE.to_owned()),
        WireValue::Bytes(offer_hash.to_vec()),
        WireValue::Text(transport_profile.to_owned()),
    ]))
    .map_err(CryptoError::Wire)
}

fn session_prologue(
    pair_id: PairId,
    grants_hash: GrantsHash,
    transport_profile: &str,
) -> Result<Vec<u8>, CryptoError> {
    encode_deterministic_cbor(&WireValue::Array(vec![
        WireValue::Text("rapp-session".to_owned()),
        version_value(),
        WireValue::Text(MANDATORY_SESSION_SUITE.to_owned()),
        WireValue::Bytes(pair_id.as_bytes().to_vec()),
        WireValue::Bytes(grants_hash.as_bytes().to_vec()),
        WireValue::Text(transport_profile.to_owned()),
    ]))
    .map_err(CryptoError::Wire)
}

fn version_value() -> WireValue {
    WireValue::Array(vec![
        WireValue::Unsigned(u64::from(WIRE_VERSION.0)),
        WireValue::Unsigned(u64::from(WIRE_VERSION.1)),
        WireValue::Unsigned(u64::from(WIRE_VERSION.2)),
    ])
}
