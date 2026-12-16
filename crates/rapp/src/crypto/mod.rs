// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Mandatory Noise construction and transcript-bound hashes.

mod channel;
mod resolver;
mod types;

pub use channel::{
    HandshakeChannel, SecureChannel, compute_grants_hash, derive_pair_id, derive_session_id,
};
pub use resolver::generate_pair_key_material;
#[cfg(feature = "test-vectors")]
pub use resolver::snow_builder_for_testing;
pub use types::{
    CryptoError, HandshakeCompletion, HandshakeRole, OpenError, PairKeyMaterial,
    PairingHandshakeParameters, SessionHandshakeParameters,
};

#[cfg(test)]
use crate::{NOISE_TAG_SIZE, X25519_KEY_SIZE};
#[cfg(test)]
use channel::pairing_prologue;
#[cfg(test)]
use resolver::{
    CHACHA20_KEY_SIZE, CHACHA20_NONCE_SIZE, CipherChaChaPoly, Dh25519, NOISE_NONCE_ZERO_PREFIX_LEN,
    RappCryptoResolver, SHA512_HASH_LEN,
};

#[cfg(test)]
mod tests;
