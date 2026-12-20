// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! RSASSA-PKCS1-v1_5 signature verification (RFC 8017 §8.2).

use super::key::{RsaPublicKey, RsaVerifyError};
use crate::container::{RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, Signature};
use refineid_digest::{Sha256, Sha384, Sha512};

/// `DigestInfo` prefix (RFC 8017 §9.2 note 1) followed by the
/// hash itself.
pub(super) const SHA256_DIGEST_INFO: &[u8] = &[
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
/// PKCS#1 v1.5 `DigestInfo` prefix for SHA-384 (RFC 8017 §9.2
/// step 2 / appendix B.1). The final byte is the OCTET STRING
/// length octet, 48 decimal, introducing the hash itself.
pub(super) const SHA384_DIGEST_INFO: &[u8] = &[
    0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
/// PKCS#1 v1.5 `DigestInfo` prefix for SHA-512 (RFC 8017 §9.2
/// step 2 / appendix B.1). The final byte is the OCTET STRING
/// length octet, 64 decimal, introducing the hash itself.
pub(super) const SHA512_DIGEST_INFO: &[u8] = &[
    0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// First byte of an EMSA-PKCS1-v1_5 encoded message (RFC 8017
/// sec. 9.2): a zero octet keeping the encoded value below the
/// modulus.
pub(super) const EMSA_PKCS1_V15_LEADING_BYTE: u8 = 0x00;

/// Second byte of an EMSA-PKCS1-v1_5 encoded message: the block
/// type marking private-key (signature) operations (RFC 8017
/// sec. 9.2 step 5).
pub(super) const EMSA_PKCS1_V15_BLOCK_TYPE: u8 = 0x01;

/// Fill byte of the EMSA-PKCS1-v1_5 padding string `PS` -- every
/// bit set (RFC 8017 sec. 9.2 step 4).
pub(super) const EMSA_PKCS1_V15_PS_FILL: u8 = 0xFF;

/// Zero separator byte between the padding string `PS` and the
/// `DigestInfo` payload `T` (RFC 8017 sec. 9.2 step 5).
pub(super) const EMSA_PKCS1_V15_SEPARATOR: u8 = 0x00;

/// Offset of the padding string `PS` inside the encoded message:
/// the leading zero byte and the block-type byte come first.
pub(super) const EMSA_PKCS1_V15_PS_OFFSET: usize = 2;

/// Minimum length of the padding string `PS` -- at least eight
/// octets (RFC 8017 sec. 9.2 step 3).
const EMSA_PKCS1_V15_MIN_PS_BYTES: usize = 8;

/// Fixed EMSA-PKCS1-v1_5 overhead around the `DigestInfo`
/// payload: leading zero byte, block-type byte, minimum padding
/// string and the zero separator -- the eleven bytes behind
/// RFC 8017 sec. 9.2 step 3's "intended encoded message length
/// too short" check.
const EMSA_PKCS1_V15_MIN_OVERHEAD_BYTES: usize =
    EMSA_PKCS1_V15_PS_OFFSET + EMSA_PKCS1_V15_MIN_PS_BYTES + 1;

/// Verify a PKCS#1 v1.5 signature over `SHA-384(message)`.
///
/// # Errors
/// As for `verify_pkcs1v15_sha256`.
pub(crate) fn verify_pkcs1v15_sha384(
    key: &RsaPublicKey,
    message: &[u8],
    signature: &Signature<RsaPkcs1Sha384>,
) -> Result<(), RsaVerifyError> {
    key.verify_pkcs1v15_sha384_digest(Sha384::of(message), signature)
}

/// Verify a PKCS#1 v1.5 signature over `SHA-512(message)`.
///
/// # Errors
/// As for `verify_pkcs1v15_sha256`.
pub(crate) fn verify_pkcs1v15_sha512(
    key: &RsaPublicKey,
    message: &[u8],
    signature: &Signature<RsaPkcs1Sha512>,
) -> Result<(), RsaVerifyError> {
    key.verify_pkcs1v15_sha512_digest(Sha512::of(message), signature)
}

/// Typed RSASSA-PKCS1-v1_5 digest pairing each SHA-2 digest directly with
/// its RFC 8017 section 9.2 `DigestInfo` prefix so the internal verifier
/// cannot receive an unrelated prefix and digest slice.
#[derive(Debug, Clone, Copy)]
enum Pkcs1Digest {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Pkcs1Digest {
    /// Expected DER `DigestInfo` prefix preceding the digest octets.
    const fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256(_) => SHA256_DIGEST_INFO,
            Self::Sha384(_) => SHA384_DIGEST_INFO,
            Self::Sha512(_) => SHA512_DIGEST_INFO,
        }
    }

    /// Borrow the digest octets at the final encoding comparison.
    const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(digest) => digest.as_bytes(),
            Self::Sha384(digest) => digest.as_bytes(),
            Self::Sha512(digest) => digest.as_bytes(),
        }
    }
}

/// PKCS#1 v1.5 verifier core. Computes `s^e mod n`, strips
/// padding, and matches the `DigestInfo` prefix derived from
/// `digest` followed by `digest` itself.
fn verify_pkcs1v15(
    key: &RsaPublicKey,
    digest: Pkcs1Digest,
    signature: &[u8],
) -> Result<(), RsaVerifyError> {
    let digest_info_prefix = digest.digest_info_prefix();
    let digest_bytes = digest.as_bytes();
    let em = key.raw_recover(signature)?;

    // PKCS#1 v1.5 EMSA shape (RFC 8017 sec. 9.2): the leading
    // zero byte, the block-type byte, a padding string PS of at
    // least eight fill bytes, the zero separator, then
    // T = DigestInfo || H(M).
    let min_em_len = digest_info_prefix
        .len()
        .checked_add(digest_bytes.len())
        .and_then(|n| n.checked_add(EMSA_PKCS1_V15_MIN_OVERHEAD_BYTES))
        .ok_or(RsaVerifyError::BadPadding)?;
    if em.len() < min_em_len
        || em.first().copied() != Some(EMSA_PKCS1_V15_LEADING_BYTE)
        || em.get(1).copied() != Some(EMSA_PKCS1_V15_BLOCK_TYPE)
    {
        return Err(RsaVerifyError::BadPadding);
    }
    let mut i: usize = EMSA_PKCS1_V15_PS_OFFSET;
    while em.get(i).copied() == Some(EMSA_PKCS1_V15_PS_FILL) {
        i = i.checked_add(1).ok_or(RsaVerifyError::BadPadding)?;
    }
    let ps_len = i
        .checked_sub(EMSA_PKCS1_V15_PS_OFFSET)
        .ok_or(RsaVerifyError::BadPadding)?;
    if ps_len < EMSA_PKCS1_V15_MIN_PS_BYTES || em.get(i).copied() != Some(EMSA_PKCS1_V15_SEPARATOR)
    {
        return Err(RsaVerifyError::BadPadding);
    }
    let payload_start = i.checked_add(1).ok_or(RsaVerifyError::BadPadding)?;
    let payload = em.get(payload_start..).ok_or(RsaVerifyError::BadPadding)?;

    let expected_payload_len = digest_info_prefix
        .len()
        .checked_add(digest_bytes.len())
        .ok_or(RsaVerifyError::BadDigestInfo)?;
    if payload.len() != expected_payload_len {
        return Err(RsaVerifyError::BadDigestInfo);
    }
    let (prefix, embedded) = payload.split_at(digest_info_prefix.len());
    if prefix != digest_info_prefix {
        return Err(RsaVerifyError::BadDigestInfo);
    }
    if embedded != digest_bytes {
        return Err(RsaVerifyError::BadDigest);
    }
    Ok(())
}

impl RsaPublicKey {
    /// Verify a PKCS#1 v1.5 signature over `SHA-256(message)`
    /// against this key.
    ///
    /// # Errors
    /// Padding / digest mismatches as listed in
    /// [`RsaVerifyError`].
    pub fn verify_pkcs1v15_sha256(
        &self,
        message: &[u8],
        signature: &Signature<RsaPkcs1Sha256>,
    ) -> Result<(), RsaVerifyError> {
        self.verify_pkcs1v15_sha256_digest(Sha256::of(message), signature)
    }

    /// Verify PKCS#1 v1.5 against an already-computed SHA-256 digest.
    ///
    /// # Errors
    /// Returns [`RsaVerifyError`] when the signature has invalid padding,
    /// length, or an embedded digest that does not match.
    pub fn verify_pkcs1v15_sha256_digest(
        &self,
        digest: Sha256,
        signature: &Signature<RsaPkcs1Sha256>,
    ) -> Result<(), RsaVerifyError> {
        verify_pkcs1v15(self, Pkcs1Digest::Sha256(digest), signature.as_bytes())
    }

    /// Verify PKCS#1 v1.5 against an already-computed SHA-384 digest.
    ///
    /// # Errors
    /// Returns [`RsaVerifyError`] when the signature has invalid padding,
    /// length, or an embedded digest that does not match.
    pub fn verify_pkcs1v15_sha384_digest(
        &self,
        digest: Sha384,
        signature: &Signature<RsaPkcs1Sha384>,
    ) -> Result<(), RsaVerifyError> {
        verify_pkcs1v15(self, Pkcs1Digest::Sha384(digest), signature.as_bytes())
    }

    /// Verify PKCS#1 v1.5 against an already-computed SHA-512 digest.
    ///
    /// # Errors
    /// Returns [`RsaVerifyError`] when the signature has invalid padding,
    /// length, or an embedded digest that does not match.
    pub fn verify_pkcs1v15_sha512_digest(
        &self,
        digest: Sha512,
        signature: &Signature<RsaPkcs1Sha512>,
    ) -> Result<(), RsaVerifyError> {
        verify_pkcs1v15(self, Pkcs1Digest::Sha512(digest), signature.as_bytes())
    }

    /// Verify a PKCS#1 v1.5 signature over `SHA-384(message)`.
    ///
    /// # Errors
    /// Padding, length or digest mismatch as listed in
    /// [`RsaVerifyError`].
    pub fn verify_pkcs1v15_sha384(
        &self,
        message: &[u8],
        signature: &Signature<RsaPkcs1Sha384>,
    ) -> Result<(), RsaVerifyError> {
        verify_pkcs1v15_sha384(self, message, signature)
    }

    /// Verify a PKCS#1 v1.5 signature over `SHA-512(message)`.
    ///
    /// # Errors
    /// Padding, length or digest mismatch as listed in
    /// [`RsaVerifyError`].
    pub fn verify_pkcs1v15_sha512(
        &self,
        message: &[u8],
        signature: &Signature<RsaPkcs1Sha512>,
    ) -> Result<(), RsaVerifyError> {
        verify_pkcs1v15_sha512(self, message, signature)
    }
}
