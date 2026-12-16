// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Noise symmetric state, cipher state, and transport channel.

use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use hmac::digest::Mac;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use super::keys::{CipherKey, DhSharedSecret, NOISE_KEY_SIZE, X25519PublicKey};
use crate::{CryptoError, NOISE_TAG_SIZE};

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
        (Self(*output1), CipherKey::from_bytes(key))
    }

    /// Split chaining key into two transport cipher keys: `(c1, c2) = HKDF(ck, zerolen, 2)`.
    fn split(&self) -> (CipherKey, CipherKey) {
        let (out1, c2) = self.derive_2(None);
        let c1: [u8; NOISE_KEY_SIZE] = core::array::from_fn(|i| out1.0[i]);
        (CipherKey::from_bytes(c1), c2)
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
pub(super) struct NoiseNonce(pub(super) u64);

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

/// Single cipher state holding an optional [`CipherKey`] and 64-bit nonce counter.
#[derive(Default)]
pub struct NoiseCipherState {
    key: Option<CipherKey>,
    pub(super) nonce: NoiseNonce,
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
