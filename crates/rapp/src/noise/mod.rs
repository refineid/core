// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Native Noise implementation for the operational session handshake.
//!
//! Implements `Noise_KK_25519_ChaChaPoly_SHA512` (RAPP v26.12.26 section 6.3):
//! Curve25519 Diffie-Hellman, ChaCha20-Poly1305, and SHA-512 per Noise
//! Protocol Framework revision 34.

mod handshake;
mod keys;
mod symmetric;

pub use handshake::{KK_HANDSHAKE_MESSAGE_SIZE, KkHandshakeState};
pub use keys::{
    CipherKey, DhSharedSecret, NOISE_KEY_SIZE, X25519PrivateKey, X25519PublicKey, x25519_public_key,
};
pub use symmetric::{
    AssociatedData, HandshakeHash, NOISE_HASH_SIZE, NoiseCipherState, NoiseSymmetricState,
    NoiseTransport, ProtocolName,
};

#[cfg(test)]
use crate::{CryptoError, NOISE_TAG_SIZE};
#[cfg(test)]
use symmetric::NoiseNonce;

#[cfg(test)]
mod tests;
