// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! RSASSA-PSS-SHA256 signature verification (RFC 8017 §8.1 / §9.1).

use sha2::{Digest as _, Sha256};

use super::key::{BITS_PER_BYTE_USIZE, RsaPublicKey, RsaVerifyError};
use crate::container::{RsaPssSha256, Signature};

/// SHA-256 output width used by the fixed RSA-PSS profile (FIPS 180-4 section 1).
pub(super) const SHA256_OUTPUT_BYTES: usize = refineid_digest::SHA256_LEN;

/// Salt width in the EU trusted-list RSA-PSS profile.
const PSS_SHA256_SALT_BYTES: usize = SHA256_OUTPUT_BYTES;

/// Eight zero octets prefixed to `mHash || salt` by EMSA-PSS.
const PSS_ZERO_PREFIX_BYTES: usize = 8;

/// EMSA-PSS trailer field value, 188 decimal (RFC 8017 sec. 9.1.1).
const PSS_TRAILER_FIELD: u8 = 0xBC;

/// Separator between the zero padding string and salt in EMSA-PSS DB.
const PSS_DB_SEPARATOR: u8 = 0x01;

/// Mask whose every bit is one, used to inspect the unused high bits.
const FULL_BYTE_MASK: u8 = 0xFF;

/// EMSA-PSS bytes outside the hash and the salt-bearing data
/// block: the [`PSS_DB_SEPARATOR`] byte and the trailer field.
/// This is the additive term in RFC 8017 sec. 9.1.2 step 3's
/// "emLen < hLen + sLen + 2" consistency check.
const PSS_SEPARATOR_AND_TRAILER_BYTES: usize = 2;

impl RsaPublicKey {
    /// Verify RSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt.
    ///
    /// This is the fixed profile identified by the EU trusted-list XML
    /// signature algorithms. Parameters are not caller-selectable: an
    /// XML signature that names another salt length, mask digest or
    /// trailer is rejected before it reaches this method.
    ///
    /// # Errors
    /// [`RsaVerifyError`] for a signature outside the modulus, malformed
    /// EMSA-PSS encoding, or digest mismatch.
    pub fn verify_pss_sha256(
        &self,
        message: &[u8],
        signature: &Signature<RsaPssSha256>,
    ) -> Result<(), RsaVerifyError> {
        let digest = Sha256::digest(message);
        self.verify_pss_sha256_digest(digest.as_ref(), signature)
    }

    /// Verify the fixed RSA-PSS profile against an existing SHA-256
    /// message digest.
    ///
    /// # Errors
    /// As for [`Self::verify_pss_sha256`].
    pub fn verify_pss_sha256_digest(
        &self,
        digest: &[u8],
        signature: &Signature<RsaPssSha256>,
    ) -> Result<(), RsaVerifyError> {
        if digest.len() != SHA256_OUTPUT_BYTES {
            return Err(RsaVerifyError::BadDigest);
        }
        let recovered = self.raw_recover(signature.as_bytes())?;
        let modulus_bits = self.modulus.bit_length();
        let encoded_bits = modulus_bits
            .checked_sub(1)
            .ok_or(RsaVerifyError::BadModulus)?;
        let encoded_len = encoded_bits
            .checked_add(BITS_PER_BYTE_USIZE - 1)
            .and_then(|bits| bits.checked_div(BITS_PER_BYTE_USIZE))
            .ok_or(RsaVerifyError::BadModulus)?;
        let encoded = recovered
            .get(recovered.len().saturating_sub(encoded_len)..)
            .ok_or(RsaVerifyError::BadPadding)?;
        let leading_len = recovered
            .len()
            .checked_sub(encoded.len())
            .ok_or(RsaVerifyError::BadPadding)?;
        if recovered
            .get(..leading_len)
            .is_none_or(|leading| leading.iter().any(|byte| *byte != 0))
        {
            return Err(RsaVerifyError::BadPadding);
        }
        verify_pss_encoded_sha256(encoded, encoded_bits, digest)
    }
}

pub(super) fn verify_pss_encoded_sha256(
    encoded: &[u8],
    encoded_bits: usize,
    message_digest: &[u8],
) -> Result<(), RsaVerifyError> {
    let minimum = SHA256_OUTPUT_BYTES
        .checked_add(PSS_SHA256_SALT_BYTES)
        .and_then(|length| length.checked_add(PSS_SEPARATOR_AND_TRAILER_BYTES))
        .ok_or(RsaVerifyError::BadPadding)?;
    if encoded.len() < minimum || encoded.last().copied() != Some(PSS_TRAILER_FIELD) {
        return Err(RsaVerifyError::BadPadding);
    }
    let db_len = encoded
        .len()
        .checked_sub(SHA256_OUTPUT_BYTES + 1)
        .ok_or(RsaVerifyError::BadPadding)?;
    let (masked_db, hash_and_trailer) = encoded.split_at(db_len);
    let hash = hash_and_trailer
        .get(..SHA256_OUTPUT_BYTES)
        .ok_or(RsaVerifyError::BadPadding)?;

    let total_bits = encoded
        .len()
        .checked_mul(BITS_PER_BYTE_USIZE)
        .ok_or(RsaVerifyError::BadPadding)?;
    let unused_bits = total_bits
        .checked_sub(encoded_bits)
        .ok_or(RsaVerifyError::BadPadding)?;
    if unused_bits >= BITS_PER_BYTE_USIZE {
        return Err(RsaVerifyError::BadPadding);
    }
    let high_mask = if unused_bits == 0 {
        0
    } else {
        FULL_BYTE_MASK << (BITS_PER_BYTE_USIZE - unused_bits)
    };
    if masked_db
        .first()
        .is_none_or(|first| *first & high_mask != 0)
    {
        return Err(RsaVerifyError::BadPadding);
    }

    let mask = mgf1_sha256(hash, db_len)?;
    let mut db: Vec<u8> = masked_db
        .iter()
        .zip(mask)
        .map(|(encoded_byte, mask_byte)| encoded_byte ^ mask_byte)
        .collect();
    if let Some(first) = db.first_mut() {
        *first &= !high_mask;
    } else {
        return Err(RsaVerifyError::BadPadding);
    }

    let padding_len = db_len
        .checked_sub(PSS_SHA256_SALT_BYTES + 1)
        .ok_or(RsaVerifyError::BadPadding)?;
    if db
        .get(..padding_len)
        .is_none_or(|padding| padding.iter().any(|byte| *byte != 0))
        || db.get(padding_len).copied() != Some(PSS_DB_SEPARATOR)
    {
        return Err(RsaVerifyError::BadPadding);
    }
    let salt = db
        .get(padding_len.saturating_add(1)..)
        .filter(|salt| salt.len() == PSS_SHA256_SALT_BYTES)
        .ok_or(RsaVerifyError::BadPadding)?;
    let mut hasher = Sha256::new();
    hasher.update([0_u8; PSS_ZERO_PREFIX_BYTES]);
    hasher.update(message_digest);
    hasher.update(salt);
    if hasher.finalize().as_slice() != hash {
        return Err(RsaVerifyError::BadDigest);
    }
    Ok(())
}

fn mgf1_sha256(seed: &[u8], output_len: usize) -> Result<Vec<u8>, RsaVerifyError> {
    let blocks = output_len
        .checked_add(SHA256_OUTPUT_BYTES - 1)
        .and_then(|length| length.checked_div(SHA256_OUTPUT_BYTES))
        .ok_or(RsaVerifyError::BadPadding)?;
    let mut mask = Vec::with_capacity(output_len);
    for index in 0..blocks {
        let counter = u32::try_from(index).map_err(|_error| RsaVerifyError::BadPadding)?;
        let mut hasher = Sha256::new();
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        mask.extend_from_slice(&hasher.finalize());
    }
    mask.truncate(output_len);
    Ok(mask)
}

/// Encode `message` and `salt` into an `encoded_bits`-wide EMSA-PSS
/// message block with SHA-256 and MGF1-SHA-256 (RFC 8017 sec. 9.1.1).
#[cfg(any(test, feature = "testkit"))]
#[allow(
    clippy::expect_used,
    reason = "testkit-only PSS encoder; panics on invalid synthetic fixture"
)]
pub(super) fn emsa_pss_sha256_encode(message: &[u8], salt: &[u8], encoded_bits: usize) -> Vec<u8> {
    let encoded_len = encoded_bits.div_ceil(BITS_PER_BYTE_USIZE);
    let mut hasher = Sha256::new();
    hasher.update([0_u8; PSS_ZERO_PREFIX_BYTES]);
    hasher.update(Sha256::digest(message));
    hasher.update(salt);
    let hash = hasher.finalize();
    let db_len = encoded_len
        .checked_sub(SHA256_OUTPUT_BYTES + 1)
        .expect("test encoded_bits holds SHA-256 hash and trailer");
    let padding_len = db_len
        .checked_sub(salt.len() + 1)
        .expect("test encoded_bits holds salt and separator");
    let mut db = vec![0_u8; padding_len];
    db.push(PSS_DB_SEPARATOR);
    db.extend_from_slice(salt);
    let mask = mgf1_sha256(&hash, db_len).expect("the mask length is in range");
    let mut encoded: Vec<u8> = db
        .iter()
        .zip(mask)
        .map(|(byte, mask)| byte ^ mask)
        .collect();
    let unused_bits = encoded_len * BITS_PER_BYTE_USIZE - encoded_bits;
    if let Some(first) = encoded.first_mut()
        && unused_bits != 0
    {
        *first &= FULL_BYTE_MASK >> unused_bits;
    }
    encoded.extend_from_slice(&hash);
    encoded.push(PSS_TRAILER_FIELD);
    encoded
}
