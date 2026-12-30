// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BITS_PER_BYTE, BOXED_UINT_LIMB_BITS, EMSA_PKCS1_V15_BLOCK_TYPE, EMSA_PKCS1_V15_LEADING_BYTE,
    EMSA_PKCS1_V15_PS_FILL, EMSA_PKCS1_V15_PS_OFFSET, EMSA_PKCS1_V15_SEPARATOR, HashAlg,
    ISO9796_DS1_EXPLICIT_TRAILER_LEN, ISO9796_DS1_IMPLICIT_TRAILER_LEN, ISO9796_DS1_LEADING_BYTE,
    ISO9796_DS1_LEADING_LEN, ISO9796_DS1_TRAILER_EXPLICIT_END, ISO9796_DS1_TRAILER_IMPLICIT_SHA1,
    ISO10118_HFI_SHA256, ISO10118_HFI_SHA384, ISO10118_HFI_SHA512, RsaModulus, RsaPublicExponent,
    SHA256_DIGEST_INFO, SHA384_DIGEST_INFO, SHA512_DIGEST_INFO, emsa_pss_encode,
};
use crate::signed_data::HashAlgorithm;
use crypto_bigint::{
    BoxedUint, Odd,
    modular::{BoxedMontyForm, BoxedMontyParams},
};

/// An RSA private key: the public modulus and exponent and the
/// private exponent `d`.
#[derive(Clone)]
pub(crate) struct RsaSigningKey {
    /// `n`.
    modulus: RsaModulus,
    /// `e`.
    exponent: RsaPublicExponent,
    /// `d`, at the modulus precision.
    private_exponent: BoxedUint,
    /// Montgomery parameters for `n`.
    params: BoxedMontyParams,
}

impl core::fmt::Debug for RsaSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaSigningKey")
            .field("modulus_bits", &self.modulus.bit_length())
            .finish_non_exhaustive()
    }
}

impl RsaSigningKey {
    /// The key with big-endian magnitudes `modulus`,
    /// `public_exponent` and `private_exponent`; `None` when the
    /// public parts are not an RSA public key or `d` is not below
    /// `n`.
    pub(crate) fn from_parts(
        modulus: &[u8],
        public_exponent: &[u8],
        private_exponent: &[u8],
    ) -> Option<Self> {
        let modulus = RsaModulus::try_from_pkcs1(modulus).ok()?;
        let exponent = RsaPublicExponent::try_from_pkcs1(public_exponent).ok()?;
        let precision = Self::precision(&modulus)?;
        let n = BoxedUint::from_be_slice(modulus.as_bytes(), precision).ok()?;
        let d = BoxedUint::from_be_slice(private_exponent, precision).ok()?;
        if d >= n {
            return None;
        }
        let odd: Odd<BoxedUint> = Option::from(Odd::new(n))?;
        Some(Self {
            modulus,
            exponent,
            private_exponent: d,
            params: BoxedMontyParams::new(odd),
        })
    }

    /// The limb-aligned bit precision of `modulus`.
    fn precision(modulus: &RsaModulus) -> Option<u32> {
        Some(
            u32::try_from(modulus.byte_len())
                .ok()?
                .checked_mul(BITS_PER_BYTE)?
                .next_multiple_of(BOXED_UINT_LIMB_BITS),
        )
    }

    /// The modulus.
    pub(crate) const fn modulus(&self) -> &RsaModulus {
        &self.modulus
    }

    /// The public exponent.
    pub(crate) const fn exponent(&self) -> &RsaPublicExponent {
        &self.exponent
    }

    /// `encoded^d mod n` as exactly modulus-length octets.
    fn private_operation(&self, encoded: &[u8]) -> Vec<u8> {
        let precision = Self::precision(&self.modulus).expect("the key's own precision");
        let m = BoxedUint::from_be_slice(encoded, precision).expect("encoded fits the modulus");
        let s = BoxedMontyForm::new(m, &self.params)
            .pow(&self.private_exponent)
            .retrieve();
        let bytes = s.to_be_bytes();
        let width = self.modulus.byte_len();
        let start = bytes.len().saturating_sub(width);
        let mut out = vec![EMSA_PKCS1_V15_LEADING_BYTE; width.saturating_sub(bytes.len())];
        out.extend_from_slice(bytes.get(start..).unwrap_or_default());
        out
    }

    /// The RSASSA-PKCS1-v1_5 signature over `message` hashed with
    /// `hash` (RFC 8017 sec.8.2.1, EMSA-PKCS1-v1_5 sec.9.2).
    pub(crate) fn sign_pkcs1v15(&self, hash: HashAlgorithm, message: &[u8]) -> Vec<u8> {
        self.sign_pkcs1v15_digest(hash, &hash.digest(message))
    }

    /// As [`Self::sign_pkcs1v15`], over `digest`, a digest under
    /// `hash` the caller computed: what a card signs after PSO:HASH.
    pub(crate) fn sign_pkcs1v15_digest(&self, hash: HashAlgorithm, digest: &[u8]) -> Vec<u8> {
        let prefix = match hash {
            HashAlgorithm::Sha256 => SHA256_DIGEST_INFO,
            HashAlgorithm::Sha384 => SHA384_DIGEST_INFO,
            HashAlgorithm::Sha512 => SHA512_DIGEST_INFO,
        };
        let mut digest_info = prefix.to_vec();
        digest_info.extend_from_slice(digest);
        let width = self.modulus.byte_len();
        let fill = width
            .checked_sub(digest_info.len() + EMSA_FRAME_BYTES)
            .expect("a test modulus holds the DigestInfo");
        let mut encoded = vec![EMSA_PKCS1_V15_LEADING_BYTE, EMSA_PKCS1_V15_BLOCK_TYPE];
        encoded.resize(encoded.len() + fill, EMSA_PKCS1_V15_PS_FILL);
        encoded.push(EMSA_PKCS1_V15_SEPARATOR);
        encoded.extend_from_slice(&digest_info);
        self.private_operation(&encoded)
    }

    /// The RSASSA-PSS signature over `message` with SHA-256,
    /// MGF1-SHA-256 and `salt` of any length the modulus holds (RFC
    /// 8017 sec.8.1.1, EMSA-PSS sec.9.1.1).
    pub(crate) fn sign_pss_sha256(&self, message: &[u8], salt: &[u8]) -> Vec<u8> {
        let encoded_bits = self.modulus.bit_length().saturating_sub(1);
        let encoded = emsa_pss_encode::<sha2::Sha256>(message, salt, encoded_bits);
        self.private_operation(&encoded)
    }

    /// An ISO/IEC 9796-2 DS1 signature over `challenge_m2` under `hash`
    /// using deterministic `M1` bytes, or `None` if the modulus cannot
    /// hold the DS1 frame.
    pub(crate) fn sign_iso9796_2_ds1(&self, hash: HashAlg, challenge_m2: &[u8]) -> Option<Vec<u8>> {
        let trailer: &[u8] = match hash {
            HashAlg::Sha1 => &ISO9796_DS1_TRAILER_SHA1,
            HashAlg::Sha256 => &ISO9796_DS1_TRAILER_SHA256,
            HashAlg::Sha384 => &ISO9796_DS1_TRAILER_SHA384,
            HashAlg::Sha512 => &ISO9796_DS1_TRAILER_SHA512,
        };
        let width = self.modulus.byte_len();
        let frame_overhead = ISO9796_DS1_LEADING_LEN
            .checked_add(hash.digest_len())?
            .checked_add(trailer.len())?;
        let m1_len = width.checked_sub(frame_overhead)?;
        let m1 = vec![ISO9796_DS1_TEST_M1_FILL; m1_len];
        let mut message = Vec::with_capacity(m1.len().saturating_add(challenge_m2.len()));
        message.extend_from_slice(&m1);
        message.extend_from_slice(challenge_m2);
        let digest = hash.digest(&message);
        let mut encoded = Vec::with_capacity(width);
        encoded.push(ISO9796_DS1_LEADING_BYTE);
        encoded.extend_from_slice(&m1);
        encoded.extend_from_slice(digest.as_bytes());
        encoded.extend_from_slice(trailer);
        Some(self.private_operation(&encoded))
    }

    /// Sign a raw modulus-width encoded block for negative unit tests.
    #[cfg(test)]
    pub(crate) fn sign_raw_encoded(&self, encoded: &[u8]) -> Vec<u8> {
        self.private_operation(encoded)
    }
}

/// EMSA-PKCS1-v1_5 octets around the padding string and the
/// `DigestInfo`: the leading zero, the block type and the
/// separator.
const EMSA_FRAME_BYTES: usize = EMSA_PKCS1_V15_PS_OFFSET + 1;

/// Deterministic fill byte for the `M1` recoverable section in
/// test ISO/IEC 9796-2 DS1 signatures.
const ISO9796_DS1_TEST_M1_FILL: u8 = 0xA5;

/// Implicit single-byte trailer for SHA-1.
const ISO9796_DS1_TRAILER_SHA1: [u8; ISO9796_DS1_IMPLICIT_TRAILER_LEN] =
    [ISO9796_DS1_TRAILER_IMPLICIT_SHA1];
/// Explicit two-byte trailer for SHA-256.
const ISO9796_DS1_TRAILER_SHA256: [u8; ISO9796_DS1_EXPLICIT_TRAILER_LEN] =
    [ISO10118_HFI_SHA256, ISO9796_DS1_TRAILER_EXPLICIT_END];
/// Explicit two-byte trailer for SHA-384.
const ISO9796_DS1_TRAILER_SHA384: [u8; ISO9796_DS1_EXPLICIT_TRAILER_LEN] =
    [ISO10118_HFI_SHA384, ISO9796_DS1_TRAILER_EXPLICIT_END];
/// Explicit two-byte trailer for SHA-512.
const ISO9796_DS1_TRAILER_SHA512: [u8; ISO9796_DS1_EXPLICIT_TRAILER_LEN] =
    [ISO10118_HFI_SHA512, ISO9796_DS1_TRAILER_EXPLICIT_END];
