// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Fixed SHA-2 profiles for RSASSA-PSS signature verification (RFC 8017 sections 8.1 and 9.1).

use refineid_digest::{Sha256 as DigestSha256, Sha384 as DigestSha384, Sha512 as DigestSha512};
use sha2::{Digest, Sha256, Sha384, Sha512, digest::Output};

use super::key::{BITS_PER_BYTE_USIZE, RsaPublicKey, RsaVerifyError};
use crate::container::{RsaPssSha256, RsaPssSha384, RsaPssSha512, Signature};

/// Eight zero octets prefixed to `mHash || salt` by RFC 8017 section 9.1.2 step 12.
const PSS_ZERO_PREFIX_BYTES: usize = 8;

/// EMSA-PSS trailer field value, 188 decimal (RFC 8017 sec. 9.1.1).
const PSS_TRAILER_FIELD: u8 = 0xBC;

/// Separator between PS and salt (RFC 8017 section 9.1.2 step 10).
const PSS_DB_SEPARATOR: u8 = 0x01;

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
        self.verify_pss_sha256_digest(DigestSha256::of(message), signature)
    }

    /// Verify the fixed RSA-PSS profile against an existing SHA-256
    /// message digest.
    ///
    /// # Errors
    /// As for [`Self::verify_pss_sha256`].
    pub fn verify_pss_sha256_digest(
        &self,
        digest: DigestSha256,
        signature: &Signature<RsaPssSha256>,
    ) -> Result<(), RsaVerifyError> {
        self.verify_pss_digest::<Sha256>(digest.as_bytes().into(), signature.as_bytes())
    }

    /// Verify a SHA-384 prehash with MGF1-SHA-384 and a 48-byte salt.
    ///
    /// # Errors
    /// As for [Self::verify_pss_sha256].
    ///
    /// A SHA-512 signature cannot be supplied under this profile.
    /// ```compile_fail
    /// use refineid_cms::{container::{RsaPssSha512, Signature}, rsa::RsaPublicKey};
    /// fn wrong(key: &RsaPublicKey, hash: refineid_digest::Sha384, sig: &Signature<RsaPssSha512>) {
    ///     let _ = key.verify_pss_sha384_digest(hash, sig);
    /// }
    /// ```
    pub fn verify_pss_sha384_digest(
        &self,
        digest: DigestSha384,
        signature: &Signature<RsaPssSha384>,
    ) -> Result<(), RsaVerifyError> {
        self.verify_pss_digest::<Sha384>(digest.as_bytes().into(), signature.as_bytes())
    }

    /// Verify a SHA-512 prehash with MGF1-SHA-512 and a 64-byte salt.
    ///
    /// # Errors
    /// As for [Self::verify_pss_sha256].
    pub fn verify_pss_sha512_digest(
        &self,
        digest: DigestSha512,
        signature: &Signature<RsaPssSha512>,
    ) -> Result<(), RsaVerifyError> {
        self.verify_pss_digest::<Sha512>(digest.as_bytes().into(), signature.as_bytes())
    }

    fn verify_pss_digest<H: Digest>(
        &self,
        digest: &Output<H>,
        signature: &[u8],
    ) -> Result<(), RsaVerifyError> {
        let recovered = self.raw_recover(signature)?;
        let modulus_bits = self.modulus.bit_length();
        let encoded_bits = modulus_bits
            .checked_sub(1)
            .ok_or(RsaVerifyError::BadModulus)?;
        let encoded_len = encoded_bits.div_ceil(BITS_PER_BYTE_USIZE);
        let leading_len = recovered
            .len()
            .checked_sub(encoded_len)
            .ok_or(RsaVerifyError::BadPadding)?;
        let (leading, encoded) = recovered.split_at(leading_len);
        if leading.iter().any(|byte| *byte != 0) {
            return Err(RsaVerifyError::BadPadding);
        }
        verify_pss_encoded::<H>(encoded, encoded_bits, digest)
    }
}

pub(super) fn verify_pss_encoded<H: Digest>(
    encoded: &[u8],
    encoded_bits: usize,
    message_digest: &Output<H>,
) -> Result<(), RsaVerifyError> {
    // RFC 8017 section 9.1.2 steps 3-5. The salt and hash have equal
    // widths in all supported profiles. Split off the trailer first.
    let width = message_digest.len();
    let Some((&PSS_TRAILER_FIELD, body)) = encoded.split_last() else {
        return Err(RsaVerifyError::BadPadding);
    };
    let db_len = body
        .len()
        .checked_sub(width)
        .ok_or(RsaVerifyError::BadPadding)?;
    if db_len <= width {
        return Err(RsaVerifyError::BadPadding);
    }
    let (masked_db, hash) = body.split_at(db_len);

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
        u8::MAX << (BITS_PER_BYTE_USIZE - unused_bits)
    };
    if masked_db
        .first()
        .is_none_or(|first| *first & high_mask != 0)
    {
        return Err(RsaVerifyError::BadPadding);
    }

    let mask = mgf1::<H>(hash, db_len)?;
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

    let (padding, salt) = db.split_at(db_len - width);
    let Some((&PSS_DB_SEPARATOR, zeros)) = padding.split_last() else {
        return Err(RsaVerifyError::BadPadding);
    };
    if zeros.iter().any(|byte| *byte != 0) {
        return Err(RsaVerifyError::BadPadding);
    }
    let mut hasher = H::new();
    hasher.update([0_u8; PSS_ZERO_PREFIX_BYTES]);
    hasher.update(message_digest);
    hasher.update(salt);
    if hasher.finalize().as_slice() != hash {
        return Err(RsaVerifyError::BadDigest);
    }
    Ok(())
}

// RFC 8017 appendix B.2.1. Use the same hash as the message profile.
fn mgf1<H: Digest>(seed: &[u8], output_len: usize) -> Result<Vec<u8>, RsaVerifyError> {
    let blocks = output_len.div_ceil(<H as Digest>::output_size());
    let mut mask = Vec::with_capacity(output_len);
    for index in 0..blocks {
        let counter = u32::try_from(index).map_err(|_error| RsaVerifyError::BadPadding)?;
        let mut hasher = H::new();
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        mask.extend_from_slice(&hasher.finalize());
    }
    mask.truncate(output_len);
    Ok(mask)
}

/// Encode `message` and `salt` into an `encoded_bits`-wide EMSA-PSS
/// message block with matching message and MGF1 hashes (RFC 8017 sec. 9.1.1).
#[cfg(any(test, feature = "testkit"))]
#[allow(
    clippy::expect_used,
    reason = "testkit-only PSS encoder; panics on invalid synthetic fixture"
)]
pub(super) fn emsa_pss_encode<H: Digest>(
    message: &[u8],
    salt: &[u8],
    encoded_bits: usize,
) -> Vec<u8> {
    let encoded_len = encoded_bits.div_ceil(BITS_PER_BYTE_USIZE);
    let mut hasher = H::new();
    hasher.update([0_u8; PSS_ZERO_PREFIX_BYTES]);
    hasher.update(H::digest(message));
    hasher.update(salt);
    let hash = hasher.finalize();
    let db_len = encoded_len
        .checked_sub(hash.len() + 1)
        .expect("test encoded_bits holds hash and trailer");
    let padding_len = db_len
        .checked_sub(salt.len() + 1)
        .expect("test encoded_bits holds salt and separator");
    let mut db = vec![0_u8; padding_len];
    db.push(PSS_DB_SEPARATOR);
    db.extend_from_slice(salt);
    let mask = mgf1::<H>(&hash, db_len).expect("the mask length is in range");
    let mut encoded: Vec<u8> = db
        .iter()
        .zip(mask)
        .map(|(byte, mask)| byte ^ mask)
        .collect();
    let unused_bits = encoded_len * BITS_PER_BYTE_USIZE - encoded_bits;
    if let Some(first) = encoded.first_mut()
        && unused_bits != 0
    {
        *first &= u8::MAX >> unused_bits;
    }
    encoded.extend_from_slice(&hash);
    encoded.push(PSS_TRAILER_FIELD);
    encoded
}
