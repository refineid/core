// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Native Noise implementation for the operational session handshake.
//!
//! Implements `Noise_KK_25519_ChaChaPoly_SHA512` (RAPP v26.11.8 section 6.3):
//! Curve25519 Diffie-Hellman, ChaCha20-Poly1305, and SHA-512 per Noise
//! Protocol Framework revision 34.

use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use curve25519_dalek::{montgomery::MontgomeryPoint, traits::Identity};
use hmac::digest::Mac;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{CryptoError, HandshakeRole, MANDATORY_SESSION_SUITE, NOISE_TAG_SIZE, X25519_KEY_SIZE};

/// Length of each `Noise_KK` handshake message: one ephemeral public key and
/// the tag over the empty payload.
pub const KK_HANDSHAKE_MESSAGE_SIZE: usize = X25519_KEY_SIZE + NOISE_TAG_SIZE;

/// Symmetric cipher key length in bytes (ChaCha20-Poly1305).
pub const NOISE_KEY_SIZE: usize = 32;

/// Hash and chaining-key length in bytes (SHA-512).
pub const NOISE_HASH_SIZE: usize = 64;

/// AEAD nonce length in bytes (ChaCha20-Poly1305).
const NOISE_NONCE_SIZE: usize = 12;

/// Nonce zero-prefix length in bytes for ChaCha20Poly1305 in Noise.
const NONCE_ZERO_PREFIX_LEN: usize = 4;

/// HKDF-SHA512 domain counter byte for the first derived block.
const HKDF_COUNTER_ONE: [u8; 1] = [1];

/// HKDF-SHA512 domain counter byte for the second derived block.
const HKDF_COUNTER_TWO: [u8; 1] = [2];

/// Number of handshake messages in `Noise_KK`.
const KK_HANDSHAKE_MESSAGE_COUNT: usize = 2;

/// Secret X25519 private scalar, zeroized on drop.
pub struct X25519PrivateKey([u8; X25519_KEY_SIZE]);

impl Drop for X25519PrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for X25519PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519PrivateKey([REDACTED])")
    }
}

impl X25519PrivateKey {
    /// Wrap raw private scalar bytes as a typed X25519 private key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; X25519_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Sample a fresh ephemeral X25519 private key from the OS RNG.
    ///
    /// # Errors
    /// Returns [`CryptoError::Configuration`] if the OS RNG fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0_u8; X25519_KEY_SIZE];
        getrandom::fill(&mut bytes).map_err(|_| CryptoError::Configuration)?;
        Ok(Self(bytes))
    }

    /// Derive the corresponding clamped X25519 public key.
    #[must_use]
    pub fn public_key(&self) -> X25519PublicKey {
        X25519PublicKey(MontgomeryPoint::mul_base_clamped(self.0).0)
    }

    /// Compute constant-time X25519 Diffie-Hellman agreement, rejecting the
    /// low-order identity point.
    ///
    /// # Errors
    /// Returns [`CryptoError::Configuration`] if the agreement yields the identity point.
    pub fn diffie_hellman(&self, peer: &X25519PublicKey) -> Result<DhSharedSecret, CryptoError> {
        let shared = MontgomeryPoint(peer.0).mul_clamped(self.0);
        if shared == MontgomeryPoint::identity() {
            return Err(CryptoError::Configuration);
        }
        Ok(DhSharedSecret(shared.0))
    }
}

/// Public X25519 Montgomery point.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct X25519PublicKey([u8; X25519_KEY_SIZE]);

impl core::fmt::Debug for X25519PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("X25519PublicKey").field(&self.0).finish()
    }
}

impl X25519PublicKey {
    /// Wrap raw public key bytes as a typed X25519 public key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; X25519_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 32-byte public point.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_SIZE] {
        &self.0
    }

    /// Extract the underlying 32-byte public point.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; X25519_KEY_SIZE] {
        self.0
    }
}

/// Validated non-identity X25519 Diffie-Hellman shared secret, zeroized on drop.
pub struct DhSharedSecret([u8; X25519_KEY_SIZE]);

impl Drop for DhSharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for DhSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DhSharedSecret([REDACTED])")
    }
}

impl PartialEq for DhSharedSecret {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for DhSharedSecret {}

impl DhSharedSecret {
    /// Borrow the shared secret bytes for key derivation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_SIZE] {
        &self.0
    }
}

/// Secret 32-byte ChaCha20-Poly1305 cipher key, zeroized on drop.
pub struct CipherKey([u8; NOISE_KEY_SIZE]);

impl Drop for CipherKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for CipherKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CipherKey([REDACTED])")
    }
}

impl PartialEq for CipherKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for CipherKey {}

impl CipherKey {
    /// Wrap raw 32-byte key material as a typed cipher key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; NOISE_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    fn as_bytes(&self) -> &[u8; NOISE_KEY_SIZE] {
        &self.0
    }
}

/// Secret 64-byte Noise chaining key (`ck`), zeroized on drop.
struct ChainingKey([u8; NOISE_HASH_SIZE]);

impl Drop for ChainingKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ChainingKey {
    fn from_protocol_name(name: ProtocolName<'_>) -> Self {
        Self(name.initial_hash_bytes())
    }

    /// HKDF-SHA512 two-output derivation: `(ck', k) = HKDF(ck, ikm, 2)`.
    fn derive_2(&self, ikm: Option<&DhSharedSecret>) -> (Self, CipherKey) {
        let mut temp_mac = crate::cpace::hmac_sha512(&self.0);
        if let Some(secret) = ikm {
            temp_mac.update(secret.as_bytes());
        }
        let temp_key: Zeroizing<[u8; NOISE_HASH_SIZE]> =
            Zeroizing::new(temp_mac.finalize().into_bytes().into());

        let mut mac1 = crate::cpace::hmac_sha512(temp_key.as_slice());
        mac1.update(&HKDF_COUNTER_ONE);
        let output1: Zeroizing<[u8; NOISE_HASH_SIZE]> =
            Zeroizing::new(mac1.finalize().into_bytes().into());

        let mut mac2 = crate::cpace::hmac_sha512(temp_key.as_slice());
        mac2.update(output1.as_slice());
        mac2.update(&HKDF_COUNTER_TWO);
        let output2: Zeroizing<[u8; NOISE_HASH_SIZE]> =
            Zeroizing::new(mac2.finalize().into_bytes().into());

        let key: [u8; NOISE_KEY_SIZE] = core::array::from_fn(|i| output2[i]);
        (Self(*output1), CipherKey(key))
    }

    /// Split chaining key into two transport cipher keys: `(c1, c2) = HKDF(ck, zerolen, 2)`.
    fn split(&self) -> (CipherKey, CipherKey) {
        let (out1, c2) = self.derive_2(None);
        let c1: [u8; NOISE_KEY_SIZE] = core::array::from_fn(|i| out1.0[i]);
        (CipherKey(c1), c2)
    }
}

/// 64-byte Noise transcript hash (`h`), zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct HandshakeHash([u8; NOISE_HASH_SIZE]);

impl Drop for HandshakeHash {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for HandshakeHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("HandshakeHash").field(&self.0).finish()
    }
}

impl HandshakeHash {
    fn from_protocol_name(name: ProtocolName<'_>) -> Self {
        Self(name.initial_hash_bytes())
    }

    fn mix(&mut self, data: &[u8]) {
        let mut hasher = Sha512::new();
        hasher.update(self.0);
        hasher.update(data);
        self.0.copy_from_slice(&hasher.finalize());
    }

    /// Borrow the 64-byte transcript hash.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; NOISE_HASH_SIZE] {
        &self.0
    }

    /// Copy out the 64-byte transcript hash.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; NOISE_HASH_SIZE] {
        self.0
    }
}

/// Noise protocol name string used to initialize symmetric state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolName<'a>(&'a str);

impl<'a> ProtocolName<'a> {
    /// Wrap a Noise protocol name string.
    #[must_use]
    pub const fn new(name: &'a str) -> Self {
        Self(name)
    }

    fn initial_hash_bytes(self) -> [u8; NOISE_HASH_SIZE] {
        let bytes = self.0.as_bytes();
        if bytes.len() <= NOISE_HASH_SIZE {
            // Noise spec zero-pads protocol names up to the hash length.
            core::array::from_fn(|i| bytes.get(i).copied().unwrap_or(0))
        } else {
            Sha512::digest(bytes).into()
        }
    }
}

/// Associated authenticated data passed to AEAD operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssociatedData<'a>(&'a [u8]);

impl<'a> AssociatedData<'a> {
    /// Empty associated data (used in Noise transport mode).
    pub const EMPTY: Self = Self(&[]);

    /// Use a Noise transcript hash as associated authenticated data.
    #[must_use]
    pub const fn from_handshake_hash(hash: &'a HandshakeHash) -> Self {
        Self(hash.as_bytes().as_slice())
    }

    const fn as_bytes(self) -> &'a [u8] {
        self.0
    }
}

/// 64-bit Noise nonce counter enforcing the rev 34 §5.1 reservation of `u64::MAX`.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
struct NoiseNonce(u64);

impl NoiseNonce {
    const ZERO: Self = Self(0);

    /// Encode the current counter as a 12-byte Noise AEAD nonce, rejecting
    /// the reserved `u64::MAX` value before any encryption or decryption.
    fn to_aead_nonce(self) -> Result<[u8; NOISE_NONCE_SIZE], CryptoError> {
        if self.0 == u64::MAX {
            return Err(CryptoError::NoiseHandshake);
        }
        let le = self.0.to_le_bytes();
        Ok(core::array::from_fn(|i| {
            if i < NONCE_ZERO_PREFIX_LEN {
                0
            } else {
                le[i - NONCE_ZERO_PREFIX_LEN]
            }
        }))
    }

    /// Advance the nonce counter after a successful AEAD operation.
    fn increment(&mut self) -> Result<(), CryptoError> {
        self.0 = self.0.checked_add(1).ok_or(CryptoError::NoiseHandshake)?;
        Ok(())
    }
}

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

/// Constant-time equality over equal-length secret byte slices.
fn constant_time_eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff = 0_u8;
    for i in 0..N {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Single cipher state holding an optional [`CipherKey`] and 64-bit nonce counter.
#[derive(Default)]
pub struct NoiseCipherState {
    key: Option<CipherKey>,
    nonce: NoiseNonce,
}

impl NoiseCipherState {
    /// Create a new cipher state without a key.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            key: None,
            nonce: NoiseNonce::ZERO,
        }
    }

    /// Initialize the cipher state with key material and reset the nonce counter.
    pub fn initialize_key(&mut self, key: CipherKey) {
        self.key = Some(key);
        self.nonce = NoiseNonce::ZERO;
    }

    /// Whether a cipher key has been initialized.
    #[must_use]
    pub const fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// Encrypt plaintext with associated authenticated data.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseHandshake`] on encryption failure or counter overflow.
    pub fn encrypt(
        &mut self,
        ad: AssociatedData<'_>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let Some(ref key) = self.key else {
            return Ok(plaintext.to_vec());
        };
        let nonce_bytes = self.nonce.to_aead_nonce()?;
        let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
        let ciphertext = cipher
            .encrypt(
                (&nonce_bytes).into(),
                Payload {
                    msg: plaintext,
                    aad: ad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::NoiseHandshake)?;
        self.nonce.increment()?;
        Ok(ciphertext)
    }

    /// Decrypt ciphertext with associated authenticated data.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseHandshake`] on decryption failure or counter overflow.
    pub fn decrypt(
        &mut self,
        ad: AssociatedData<'_>,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let Some(ref key) = self.key else {
            return Ok(ciphertext.to_vec());
        };
        if ciphertext.len() < NOISE_TAG_SIZE {
            return Err(CryptoError::NoiseHandshake);
        }
        let nonce_bytes = self.nonce.to_aead_nonce()?;
        let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
        let plaintext = cipher
            .decrypt(
                (&nonce_bytes).into(),
                Payload {
                    msg: ciphertext,
                    aad: ad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::NoiseHandshake)?;
        self.nonce.increment()?;
        Ok(plaintext)
    }
}

/// Noise symmetric state tracking chaining key, transcript hash, and cipher.
pub struct NoiseSymmetricState {
    chaining_key: ChainingKey,
    handshake_hash: HandshakeHash,
    cipher: NoiseCipherState,
}

impl NoiseSymmetricState {
    /// Initialize symmetric state with a Noise protocol name.
    #[must_use]
    pub fn new(protocol_name: ProtocolName<'_>) -> Self {
        Self {
            chaining_key: ChainingKey::from_protocol_name(protocol_name),
            handshake_hash: HandshakeHash::from_protocol_name(protocol_name),
            cipher: NoiseCipherState::new(),
        }
    }

    /// Transcript handshake hash.
    #[must_use]
    pub const fn handshake_hash(&self) -> &HandshakeHash {
        &self.handshake_hash
    }

    /// Mix raw bytes (such as prologue or ciphertext) into transcript hash: `h = HASH(h || data)`.
    pub fn mix_hash(&mut self, data: &[u8]) {
        self.handshake_hash.mix(data);
    }

    /// Mix an X25519 public key into the transcript hash.
    pub fn mix_public_key(&mut self, key: &X25519PublicKey) {
        self.handshake_hash.mix(key.as_bytes());
    }

    /// Mix a validated Diffie-Hellman shared secret into the chaining key and
    /// rekey the cipher: `(ck, k) = HKDF(ck, secret, 2)`.
    pub fn mix_key(&mut self, secret: &DhSharedSecret) {
        let (next_ck, k) = self.chaining_key.derive_2(Some(secret));
        self.chaining_key = next_ck;
        self.cipher.initialize_key(k);
    }

    /// Encrypt plaintext with current handshake hash as associated data, then mix ciphertext.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseHandshake`] on encryption failure.
    pub fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let ad = AssociatedData::from_handshake_hash(&self.handshake_hash);
        let ciphertext = self.cipher.encrypt(ad, plaintext)?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    /// Decrypt ciphertext with current handshake hash as associated data, then mix ciphertext.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseHandshake`] on decryption failure.
    pub fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let ad = AssociatedData::from_handshake_hash(&self.handshake_hash);
        let plaintext = self.cipher.decrypt(ad, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    /// Split chaining key into two transport cipher keys: `(c1, c2) = HKDF(ck, zerolen, 2)`.
    #[must_use]
    pub fn split(&self) -> (CipherKey, CipherKey) {
        self.chaining_key.split()
    }
}

/// Compute public X25519 point from private scalar with standard clamping.
#[must_use]
pub fn x25519_public_key(private_key: &[u8; X25519_KEY_SIZE]) -> [u8; X25519_KEY_SIZE] {
    X25519PrivateKey::from_bytes(*private_key)
        .public_key()
        .to_bytes()
}

/// Two-way transport cipher state for post-handshake message encryption.
pub struct NoiseTransport {
    send: NoiseCipherState,
    receive: NoiseCipherState,
}

impl core::fmt::Debug for NoiseTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NoiseTransport").finish_non_exhaustive()
    }
}

impl NoiseTransport {
    /// Create a transport channel from send and receive cipher states.
    #[must_use]
    pub const fn new(send: NoiseCipherState, receive: NoiseCipherState) -> Self {
        Self { send, receive }
    }

    /// Encrypt application plaintext into the provided output slice.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseHandshake`] on encryption failure or insufficient buffer.
    pub fn write_message(
        &mut self,
        payload: &[u8],
        message: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let required = if self.send.has_key() {
            payload
                .len()
                .checked_add(NOISE_TAG_SIZE)
                .ok_or(CryptoError::NoiseHandshake)?
        } else {
            payload.len()
        };
        if message.len() < required {
            return Err(CryptoError::NoiseHandshake);
        }
        let ciphertext = self.send.encrypt(AssociatedData::EMPTY, payload)?;
        debug_assert_eq!(ciphertext.len(), required);
        message[..ciphertext.len()].copy_from_slice(&ciphertext);
        Ok(ciphertext.len())
    }

    /// Decrypt transport ciphertext into the provided output slice.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseHandshake`] on decryption failure or insufficient buffer.
    pub fn read_message(
        &mut self,
        payload: &[u8],
        message: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let required = if self.receive.has_key() {
            payload
                .len()
                .checked_sub(NOISE_TAG_SIZE)
                .ok_or(CryptoError::NoiseHandshake)?
        } else {
            payload.len()
        };
        if message.len() < required {
            return Err(CryptoError::NoiseHandshake);
        }
        let plaintext = Zeroizing::new(self.receive.decrypt(AssociatedData::EMPTY, payload)?);
        debug_assert_eq!(plaintext.len(), required);
        message[..plaintext.len()].copy_from_slice(&plaintext);
        Ok(plaintext.len())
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

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY_A_BYTES: [u8; NOISE_KEY_SIZE] = [0x5A; NOISE_KEY_SIZE];
    const TEST_KEY_TX_BYTES: [u8; NOISE_KEY_SIZE] = [0x33; NOISE_KEY_SIZE];
    const TEST_KEY_RX_BYTES: [u8; NOISE_KEY_SIZE] = [0x44; NOISE_KEY_SIZE];
    const SAMPLE_CIPHERTEXT_LEN: usize = NOISE_TAG_SIZE + 5;
    const SHORT_CIPHER_BUF_LEN: usize = 4;
    const SHORT_PLAIN_BUF_LEN: usize = 3;
    const FULL_BUF_LEN: usize = 64;

    #[test]
    fn cipher_state_refuses_reserved_max_nonce_without_encrypting() {
        let mut state = NoiseCipherState::new();
        state.initialize_key(CipherKey::from_bytes(TEST_KEY_A_BYTES));
        state.nonce = NoiseNonce(u64::MAX);
        assert!(matches!(
            state.encrypt(AssociatedData::EMPTY, b"hello"),
            Err(CryptoError::NoiseHandshake)
        ));
        assert_eq!(state.nonce, NoiseNonce(u64::MAX));
        assert!(matches!(
            state.decrypt(AssociatedData::EMPTY, &[0_u8; SAMPLE_CIPHERTEXT_LEN]),
            Err(CryptoError::NoiseHandshake)
        ));
        assert_eq!(state.nonce, NoiseNonce(u64::MAX));
    }

    #[test]
    fn transport_short_buffer_preserves_nonce_state() {
        let mut send_a = NoiseCipherState::new();
        let mut recv_a = NoiseCipherState::new();
        let mut send_b = NoiseCipherState::new();
        let mut recv_b = NoiseCipherState::new();
        send_a.initialize_key(CipherKey::from_bytes(TEST_KEY_TX_BYTES));
        recv_b.initialize_key(CipherKey::from_bytes(TEST_KEY_TX_BYTES));
        send_b.initialize_key(CipherKey::from_bytes(TEST_KEY_RX_BYTES));
        recv_a.initialize_key(CipherKey::from_bytes(TEST_KEY_RX_BYTES));

        let mut tx = NoiseTransport::new(send_a, recv_a);
        let mut rx = NoiseTransport::new(send_b, recv_b);

        let mut too_small = [0_u8; SHORT_CIPHER_BUF_LEN];
        assert!(matches!(
            tx.write_message(b"payload", &mut too_small),
            Err(CryptoError::NoiseHandshake)
        ));

        let mut wire = [0_u8; FULL_BUF_LEN];
        let n = tx
            .write_message(b"payload", &mut wire)
            .expect("retry with full buffer succeeds at nonce 0");

        let mut too_small_plain = [0_u8; SHORT_PLAIN_BUF_LEN];
        assert!(matches!(
            rx.read_message(&wire[..n], &mut too_small_plain),
            Err(CryptoError::NoiseHandshake)
        ));

        let mut plain = [0_u8; FULL_BUF_LEN];
        let m = rx
            .read_message(&wire[..n], &mut plain)
            .expect("retry decrypt with full buffer succeeds at nonce 0");
        assert_eq!(&plain[..m], b"payload");
    }
}
