// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Workspace-primitive Noise crypto resolver and keypair generation.

use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Tag, aead::AeadInOut};
use curve25519_dalek::{montgomery::MontgomeryPoint, traits::Identity};
use sha2::{Digest, Sha512};
use snow::{
    Builder,
    params::{CipherChoice, DHChoice, HashChoice, NoiseParams},
    resolvers::CryptoResolver,
    types::{Cipher, Dh, Hash as NoiseHash, Random},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{MANDATORY_PAIRING_SUITE, NOISE_TAG_SIZE, X25519_KEY_SIZE};

use super::types::{CryptoError, PairKeyMaterial};

/// Byte length of a ChaCha20-Poly1305 cipher key (RFC 8439 §2.4).
pub(super) const CHACHA20_KEY_SIZE: usize = 32;
/// Byte length of a ChaCha20-Poly1305 nonce (RFC 8439 §2.4).
pub(super) const CHACHA20_NONCE_SIZE: usize = 12;
/// Leading zero bytes in a Noise ChaChaPoly nonce (Noise rev 34 §12.3).
pub(super) const NOISE_NONCE_ZERO_PREFIX_LEN: usize = 4;
/// SHA-512 block length in bytes (FIPS 180-4 §6.4).
const SHA512_BLOCK_LEN: usize = 128;
/// SHA-512 digest length in bytes (FIPS 180-4 §6.4).
pub(super) const SHA512_HASH_LEN: usize = 64;

/// Noise crypto resolver backed solely by the workspace primitives for the
/// mandatory RAPP suite (`25519`, `ChaChaPoly`, `SHA512`, OS RNG).
pub(super) struct RappCryptoResolver;

impl CryptoResolver for RappCryptoResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(OsRandom))
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match *choice {
            DHChoice::Curve25519 => Some(Box::<Dh25519>::default()),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn NoiseHash>> {
        match *choice {
            HashChoice::SHA512 => Some(Box::<HashSha512>::default()),
            _ => None,
        }
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        match *choice {
            CipherChoice::ChaChaPoly => Some(Box::<CipherChaChaPoly>::default()),
            _ => None,
        }
    }
}

struct OsRandom;

impl Random for OsRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        getrandom::fill(dest).map_err(|_| snow::Error::Rng)
    }
}

#[derive(Default, ZeroizeOnDrop)]
pub(super) struct Dh25519 {
    privkey: [u8; X25519_KEY_SIZE],
    pubkey: [u8; X25519_KEY_SIZE],
}

impl Dh25519 {
    fn derive_pubkey(&mut self) {
        self.pubkey = MontgomeryPoint::mul_base_clamped(self.privkey).to_bytes();
    }
}

/// Noise Diffie-Hellman function name for X25519 (Noise rev 34 section 12.1).
const NOISE_DH_NAME_25519: &str = "25519";

impl Dh for Dh25519 {
    fn name(&self) -> &'static str {
        NOISE_DH_NAME_25519
    }

    fn pub_len(&self) -> usize {
        X25519_KEY_SIZE
    }

    fn priv_len(&self) -> usize {
        X25519_KEY_SIZE
    }

    fn set(&mut self, privkey: &[u8]) {
        assert_eq!(
            privkey.len(),
            X25519_KEY_SIZE,
            "X25519 private key must match X25519_KEY_SIZE"
        );
        self.privkey.copy_from_slice(privkey);
        self.derive_pubkey();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        let mut bytes = Zeroizing::new([0_u8; X25519_KEY_SIZE]);
        rng.try_fill_bytes(bytes.as_mut())?;
        self.privkey.copy_from_slice(bytes.as_ref());
        self.derive_pubkey();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        let peer_bytes: [u8; X25519_KEY_SIZE] = pubkey
            .get(..X25519_KEY_SIZE)
            .and_then(|slice| slice.try_into().ok())
            .ok_or(snow::Error::Dh)?;
        let Some(dest) = out.get_mut(..X25519_KEY_SIZE) else {
            return Err(snow::Error::Dh);
        };
        let shared = Zeroizing::new(MontgomeryPoint(peer_bytes).mul_clamped(self.privkey));
        if *shared == MontgomeryPoint::identity() {
            return Err(snow::Error::Dh);
        }
        dest.copy_from_slice(shared.as_bytes());
        Ok(())
    }
}

#[derive(Default, ZeroizeOnDrop)]
pub(super) struct CipherChaChaPoly {
    key: [u8; CHACHA20_KEY_SIZE],
}

impl Cipher for CipherChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; CHACHA20_KEY_SIZE]) {
        self.key.copy_from_slice(key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let mut nonce_bytes = [0_u8; CHACHA20_NONCE_SIZE];
        nonce_bytes[NOISE_NONCE_ZERO_PREFIX_LEN..].copy_from_slice(&nonce.to_le_bytes());

        #[expect(
            clippy::expect_used,
            reason = "snow::Cipher::encrypt has an infallible signature; Noise caps frame length at 65,535 bytes so len + 16 cannot overflow usize"
        )]
        let total_len = plaintext
            .len()
            .checked_add(NOISE_TAG_SIZE)
            .expect("Noise plaintext length plus tag cannot overflow");
        let (ciphertext_out, tag_out) = out[..total_len].split_at_mut(plaintext.len());
        ciphertext_out.copy_from_slice(plaintext);
        #[expect(
            clippy::expect_used,
            reason = "snow::Cipher::encrypt has an infallible signature; Noise frame limits (65,535 bytes) stay far below ChaCha20-Poly1305's 256 GiB limit"
        )]
        let tag = ChaCha20Poly1305::new((&self.key).into())
            .encrypt_inout_detached((&nonce_bytes).into(), authtext, ciphertext_out.into())
            .expect("ChaCha20-Poly1305 encryption cannot fail within Noise frame limits");
        tag_out.copy_from_slice(tag.as_slice());

        total_len
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let Some(message_len) = ciphertext.len().checked_sub(NOISE_TAG_SIZE) else {
            return Err(snow::Error::Decrypt);
        };
        let Some(out_plain) = out.get_mut(..message_len) else {
            return Err(snow::Error::Decrypt);
        };

        let mut nonce_bytes = [0_u8; CHACHA20_NONCE_SIZE];
        nonce_bytes[NOISE_NONCE_ZERO_PREFIX_LEN..].copy_from_slice(&nonce.to_le_bytes());

        let tag = Tag::try_from(&ciphertext[message_len..]).map_err(|_| snow::Error::Decrypt)?;
        out_plain.copy_from_slice(&ciphertext[..message_len]);
        if ChaCha20Poly1305::new((&self.key).into())
            .decrypt_inout_detached((&nonce_bytes).into(), authtext, out_plain.into(), &tag)
            .is_err()
        {
            out_plain.zeroize();
            return Err(snow::Error::Decrypt);
        }

        Ok(message_len)
    }
}

#[derive(Default, ZeroizeOnDrop)]
struct HashSha512 {
    hasher: Sha512,
}

impl NoiseHash for HashSha512 {
    fn name(&self) -> &'static str {
        "SHA512"
    }

    fn block_len(&self) -> usize {
        SHA512_BLOCK_LEN
    }

    fn hash_len(&self) -> usize {
        SHA512_HASH_LEN
    }

    fn reset(&mut self) {
        self.hasher = Sha512::new();
    }

    fn input(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        let mut digest = self.hasher.finalize_reset();
        out[..SHA512_HASH_LEN].copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
    }
}

pub(super) fn noise_builder<'a>(params: NoiseParams) -> Builder<'a> {
    Builder::with_resolver(params, Box::new(RappCryptoResolver))
}

/// Construct a `snow` builder wired to the workspace's RAPP crypto resolver.
///
/// Exposed only under the test-only `test-vectors` feature so integration tests
/// can cross-check fixed Noise transcripts against `snow`.
#[cfg(feature = "test-vectors")]
#[must_use]
pub fn snow_builder_for_testing<'a>(params: NoiseParams) -> Builder<'a> {
    noise_builder(params)
}

/// Generate a fresh pair-specific X25519 key pair using the Noise resolver.
///
/// # Errors
/// [`CryptoError`] when the mandatory suite or resolver key generation fails.
pub fn generate_pair_key_material() -> Result<PairKeyMaterial, CryptoError> {
    let params: NoiseParams = MANDATORY_PAIRING_SUITE
        .parse()
        .map_err(|_| CryptoError::Configuration)?;
    let keypair = noise_builder(params)
        .generate_keypair()
        .map_err(|_| CryptoError::Configuration)?;
    let private_vec = Zeroizing::new(keypair.private);
    let private_key: [u8; X25519_KEY_SIZE] = private_vec
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let public_key: [u8; X25519_KEY_SIZE] = keypair
        .public
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    Ok(PairKeyMaterial::reconstruct(private_key, public_key))
}
