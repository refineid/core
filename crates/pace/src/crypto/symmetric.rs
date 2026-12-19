// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! AES and CMAC primitives PACE and secure messaging need.
//!
//! ICAO Doc 9303 Part 11 section 9.7.1 defines the key-derivation
//! function the FINEID PACE handshake uses. For the AES-256 variant the
//! hash is SHA-256 and a counter distinguishes the derived keys: one for
//! encryption, two for message authentication, three for the
//! password-derived key used during the encrypted-nonce step.

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{
    BlockCipherEncrypt as _, BlockModeDecrypt as _, BlockModeEncrypt as _, KeyInit, KeyIvInit as _,
};
use cmac::{Cmac, Mac as _};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::container::{AesCbc, Ciphertext, CmacAesTruncated, Mac};

/// AES block size, in bytes.
pub const AES_BLOCK: usize = 16;

/// AES-256 key length, in bytes.
pub const AES_KEY_LEN: usize = 32;

/// Secure messaging truncates the CMAC tag to this length for the
/// message-authentication object (BSI TR-03110-3 section F.2).
pub const CMAC_TAG_TRUNCATED: usize = 8;

/// KDF counter for the encryption key.
const KDF_COUNTER_ENCRYPTION: u8 = 1;
/// KDF counter for the message-authentication key.
const KDF_COUNTER_MAC: u8 = 2;
/// KDF counter for the password-derived key.
const KDF_COUNTER_PASSWORD: u8 = 3;

/// Which key the KDF derives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfParam {
    /// The encryption key.
    Encryption,
    /// The message-authentication key.
    Mac,
    /// The PACE password-derived key.
    Password,
}

impl KdfParam {
    /// The counter byte for this derived key.
    const fn counter(self) -> u8 {
        match self {
            Self::Encryption => KDF_COUNTER_ENCRYPTION,
            Self::Mac => KDF_COUNTER_MAC,
            Self::Password => KDF_COUNTER_PASSWORD,
        }
    }
}

/// Thirty-two bytes of AES-256 key material.
///
/// Secret keying material with hygiene the type enforces: zeroized on
/// drop and redacted from any formatter, so the bytes never linger and
/// never leak through a debug rendering. Distinct from any other
/// thirty-two-byte array so a key cannot be swapped for a digest or an
/// initialisation vector by accident. The bytes are reachable only
/// through [`Aes256Key::as_bytes`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Aes256Key([u8; AES_KEY_LEN]);

impl Aes256Key {
    /// Borrow the raw key bytes for an AES primitive. Crate-private: a
    /// session key never leaves the crate as bytes.
    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &[u8; AES_KEY_LEN] {
        &self.0
    }

    /// Wrap key bytes that did not come from the KDF. Test-only: in
    /// production a session key is only ever produced by [`kdf_aes256`],
    /// so there is no non-test caller for a bytes-in constructor.
    #[cfg(test)]
    #[must_use]
    pub fn from_bytes(bytes: [u8; AES_KEY_LEN]) -> Option<Self> {
        let all_zero = bytes.iter().all(|&byte| byte == 0);
        let all_ones = bytes.iter().all(|&byte| byte == u8::MAX);
        if all_zero || all_ones {
            None
        } else {
            Some(Self(bytes))
        }
    }
}

impl core::fmt::Debug for Aes256Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Aes256Key([redacted])")
    }
}

/// ICAO Doc 9303 Part 11 section 9.7.1.2 key derivation for AES-256:
/// `SHA-256(K || counter)` with the counter as a four-byte big-endian
/// value. The digest is exactly the AES-256 key length.
#[must_use]
pub fn kdf_aes256(key_material: &[u8], param: KdfParam) -> Aes256Key {
    let mut hasher = Sha256::new();
    hasher.update(key_material);
    let counter = u32::from(param.counter());
    hasher.update(counter.to_be_bytes());
    let mut digest = hasher.finalize();
    let key: [u8; AES_KEY_LEN] = digest.into();
    digest.as_mut_slice().zeroize();
    Aes256Key(key)
}

/// AES-CBC input was not a whole number of blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnalignedInput {
    /// The offending buffer length.
    pub len: usize,
}

impl core::fmt::Display for UnalignedInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "AES-CBC input length {} is not a multiple of {AES_BLOCK}",
            self.len
        )
    }
}

impl core::error::Error for UnalignedInput {}

/// AES-256-CBC encryption with no padding; the caller pre-pads. The
/// initialisation vector is explicit so the secure-messaging derivation
/// stays in the state machine.
///
/// # Errors
///
/// [`UnalignedInput`] when the plaintext is not a whole number of
/// blocks.
pub fn aes256_cbc_encrypt_no_padding(
    key: &[u8; AES_KEY_LEN],
    initialization_vector: &[u8; AES_BLOCK],
    plaintext: &[u8],
) -> Result<Ciphertext<AesCbc>, UnalignedInput> {
    type Encryptor = cbc::Encryptor<aes::Aes256>;
    if !plaintext.len().is_multiple_of(AES_BLOCK) {
        return Err(UnalignedInput {
            len: plaintext.len(),
        });
    }
    let cipher = Encryptor::new(key.into(), initialization_vector.into());
    let mut buffer = Zeroizing::new(plaintext.to_vec());
    let plaintext_len = plaintext.len();
    cipher
        .encrypt_padded::<NoPadding>(buffer.as_mut_slice(), plaintext_len)
        .map_err(|_pad| UnalignedInput { len: plaintext_len })?;
    Ok(Ciphertext::new(core::mem::take(&mut *buffer)))
}

/// AES-256-CBC decryption with no padding.
///
/// # Errors
///
/// [`UnalignedInput`] when the ciphertext is not a whole number of
/// blocks.
pub fn aes256_cbc_decrypt_no_padding(
    key: &[u8; AES_KEY_LEN],
    initialization_vector: &[u8; AES_BLOCK],
    ciphertext: &Ciphertext<AesCbc>,
) -> Result<Zeroizing<Vec<u8>>, UnalignedInput> {
    type Decryptor = cbc::Decryptor<aes::Aes256>;
    let mut buffer = Zeroizing::new(ciphertext.as_bytes().to_vec());
    let buffer_len = buffer.len();
    if !buffer_len.is_multiple_of(AES_BLOCK) {
        return Err(UnalignedInput { len: buffer_len });
    }
    let cipher = Decryptor::new(key.into(), initialization_vector.into());
    cipher
        .decrypt_padded::<NoPadding>(buffer.as_mut_slice())
        .map_err(|_unpad| UnalignedInput { len: buffer_len })?;
    Ok(buffer)
}

/// AES-256-ECB encryption of one block. Secure messaging derives each
/// per-message initialisation vector as the ECB encryption of the send
/// sequence counter.
#[must_use]
pub fn aes256_ecb_encrypt_block(
    key: &[u8; AES_KEY_LEN],
    block: &[u8; AES_BLOCK],
) -> [u8; AES_BLOCK] {
    let cipher = <aes::Aes256 as KeyInit>::new(key.into());
    let mut buffer = *block;
    cipher.encrypt_block((&mut buffer).into());
    buffer
}

/// AES-256-CMAC producing the full sixteen-byte tag.
#[must_use]
pub fn aes256_cmac(key: &[u8; AES_KEY_LEN], message: &[u8]) -> [u8; AES_BLOCK] {
    let mut mac = <Cmac<aes::Aes256> as KeyInit>::new(key.into());
    mac.update(message);
    let tag = mac.finalize().into_bytes();
    let mut out = [0_u8; AES_BLOCK];
    out.copy_from_slice(&tag);
    out
}

/// AES-256-CMAC truncated to the secure-messaging length, in the typed
/// container that keeps it from standing in for a full tag.
#[must_use]
pub fn aes256_cmac_truncated(key: &[u8; AES_KEY_LEN], message: &[u8]) -> Mac<CmacAesTruncated> {
    let full = aes256_cmac(key, message);
    Mac::new(full[..CMAC_TAG_TRUNCATED].to_vec())
}

#[cfg(test)]
mod tests;
