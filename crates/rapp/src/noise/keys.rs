// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! X25519 key types, Diffie-Hellman shared secrets, and symmetric cipher keys.

use curve25519_dalek::{montgomery::MontgomeryPoint, traits::Identity};
use zeroize::Zeroize;

use crate::{CryptoError, X25519_KEY_SIZE};

/// Symmetric cipher key length in bytes (ChaCha20-Poly1305).
pub const NOISE_KEY_SIZE: usize = 32;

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

    pub(super) fn as_bytes(&self) -> &[u8; NOISE_KEY_SIZE] {
        &self.0
    }
}

/// Compute public X25519 point from private scalar with standard clamping.
#[must_use]
pub fn x25519_public_key(private_key: &[u8; X25519_KEY_SIZE]) -> [u8; X25519_KEY_SIZE] {
    X25519PrivateKey::from_bytes(*private_key)
        .public_key()
        .to_bytes()
}

/// Constant-time equality over equal-length secret byte slices.
fn constant_time_eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff = 0_u8;
    for i in 0..N {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
