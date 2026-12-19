// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO/IEC 9796-2 Digital Signature Scheme 1 (ICAO 9303-11 Active Authentication).

use super::key::{RsaPublicKey, RsaVerifyError};
use refineid_digest::{HashAlg, SHA1_LEN};

/// Length in bytes of the leading byte of an ISO/IEC 9796-2 DS1 message.
pub(super) const ISO9796_DS1_LEADING_LEN: usize = 1;
/// Leading byte of an ISO/IEC 9796-2 DS1 recoverable message.
pub(super) const ISO9796_DS1_LEADING_BYTE: u8 = 0x6A;
/// Length in bytes of the implicit SHA-1 trailer in ISO/IEC 9796-2 DS1.
pub(super) const ISO9796_DS1_IMPLICIT_TRAILER_LEN: usize = 1;
/// Implicit single-byte trailer for SHA-1 in ISO/IEC 9796-2 DS1.
pub(super) const ISO9796_DS1_TRAILER_IMPLICIT_SHA1: u8 = 0xBC;
/// Explicit two-byte trailer terminator in ISO/IEC 9796-2 DS1.
pub(super) const ISO9796_DS1_TRAILER_EXPLICIT_END: u8 = 0xCC;
/// Length of an explicit two-byte ISO/IEC 9796-2 DS1 trailer (`HFI || CC`).
pub(super) const ISO9796_DS1_EXPLICIT_TRAILER_LEN: usize = 2;
/// ISO/IEC 10118-3 hash-function identifier for SHA-256.
pub(super) const ISO10118_HFI_SHA256: u8 = 0x34;
/// ISO/IEC 10118-3 hash-function identifier for SHA-384.
pub(super) const ISO10118_HFI_SHA384: u8 = 0x36;
/// ISO/IEC 10118-3 hash-function identifier for SHA-512.
pub(super) const ISO10118_HFI_SHA512: u8 = 0x35;
/// Minimum length of a recovered ISO/IEC 9796-2 DS1 message: leading byte,
/// shortest supported digest (SHA-1), and single-byte implicit trailer.
const ISO9796_DS1_MIN_RECOVERED_LEN: usize =
    ISO9796_DS1_LEADING_LEN + SHA1_LEN + ISO9796_DS1_IMPLICIT_TRAILER_LEN;

/// Recovered message from an ISO/IEC 9796-2 Digital Signature Scheme 1
/// verification (used by ICAO 9303-11 Active Authentication).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso9796Ds1Recovered {
    /// Random recoverable message padding (`M1`) emitted by the chip.
    pub m1: Vec<u8>,
    /// Hash algorithm decoded from the ISO/IEC 9796-2 trailer.
    pub hash: HashAlg,
}

impl RsaPublicKey {
    /// Verify an ISO/IEC 9796-2 Digital Signature Scheme 1 signature with
    /// message recovery (ICAO 9303-11 Active Authentication).
    ///
    /// # Errors
    /// [`RsaVerifyError::BadPadding`] for structural or trailer mismatches,
    /// [`RsaVerifyError::BadDigest`] when the embedded hash disagrees with
    /// `H(M1 || challenge_m2)`, or [`RsaVerifyError::BadModulus`] /
    /// [`RsaVerifyError::SignatureOutOfRange`] on RSA recovery failure.
    pub fn verify_iso9796_2_ds1(
        &self,
        challenge_m2: &[u8],
        signature: &[u8],
    ) -> Result<Iso9796Ds1Recovered, RsaVerifyError> {
        let recovered = self.raw_recover(signature)?;
        let k = recovered.len();
        if k < ISO9796_DS1_MIN_RECOVERED_LEN
            || recovered.first().copied() != Some(ISO9796_DS1_LEADING_BYTE)
        {
            return Err(RsaVerifyError::BadPadding);
        }
        let last_idx = k
            .checked_sub(ISO9796_DS1_IMPLICIT_TRAILER_LEN)
            .ok_or(RsaVerifyError::BadPadding)?;
        let last = recovered
            .get(last_idx)
            .copied()
            .ok_or(RsaVerifyError::BadPadding)?;
        let (hash, trailer_len) = match last {
            ISO9796_DS1_TRAILER_IMPLICIT_SHA1 => (HashAlg::Sha1, ISO9796_DS1_IMPLICIT_TRAILER_LEN),
            ISO9796_DS1_TRAILER_EXPLICIT_END => {
                let hfi_idx = k
                    .checked_sub(ISO9796_DS1_EXPLICIT_TRAILER_LEN)
                    .ok_or(RsaVerifyError::BadPadding)?;
                let hfi = recovered
                    .get(hfi_idx)
                    .copied()
                    .ok_or(RsaVerifyError::BadPadding)?;
                let alg = match hfi {
                    ISO10118_HFI_SHA256 => HashAlg::Sha256,
                    ISO10118_HFI_SHA384 => HashAlg::Sha384,
                    ISO10118_HFI_SHA512 => HashAlg::Sha512,
                    _ => return Err(RsaVerifyError::BadPadding),
                };
                (alg, ISO9796_DS1_EXPLICIT_TRAILER_LEN)
            }
            _ => return Err(RsaVerifyError::BadPadding),
        };
        let digest_len = hash.digest_len();
        let footer = digest_len
            .checked_add(trailer_len)
            .and_then(|n| n.checked_add(ISO9796_DS1_LEADING_LEN))
            .ok_or(RsaVerifyError::BadPadding)?;
        if k < footer {
            return Err(RsaVerifyError::BadPadding);
        }
        let hash_end = k
            .checked_sub(trailer_len)
            .ok_or(RsaVerifyError::BadPadding)?;
        let m1_end = hash_end
            .checked_sub(digest_len)
            .ok_or(RsaVerifyError::BadPadding)?;
        let m1 = recovered
            .get(ISO9796_DS1_LEADING_LEN..m1_end)
            .ok_or(RsaVerifyError::BadPadding)?
            .to_vec();
        let embedded_hash = recovered
            .get(m1_end..hash_end)
            .ok_or(RsaVerifyError::BadPadding)?;
        let mut message = Vec::with_capacity(m1.len().saturating_add(challenge_m2.len()));
        message.extend_from_slice(&m1);
        message.extend_from_slice(challenge_m2);
        if hash.digest(&message).as_bytes() != embedded_hash {
            return Err(RsaVerifyError::BadDigest);
        }
        Ok(Iso9796Ds1Recovered { m1, hash })
    }
}
