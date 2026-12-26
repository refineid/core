// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Sign path: parse the caller's input for the active mechanism,
//! then drive the FINEID card's pre-hashed PSO chain via
//! `refineid-lib-core`'s [`SignOps`].
//!
//! The authentication key determines the available mechanisms:
//!
//! - [`Mechanism::RsaPkcs`] ([`crate::ck::CKM_RSA_PKCS`]) for the
//!   RSA-3072 card (S4-1 v3.1). NSS hands us a full PKCS#1 v1.5
//!   `DigestInfo` DER; we accept exactly SHA-256, extract the
//!   32-byte digest, and the card produces the 384-byte PKCS#1
//!   signature.
//! - RSA-PSS takes a bare SHA-256 digest. The ABI has already admitted
//!   SHA-256, MGF1-SHA256 and digest-sized salt (RFC 8446 §4.2.3).
//! - [`Mechanism::Ecdsa`] ([`crate::ck::CKM_ECDSA`]) for the ECC
//!   P-384 card (v4.0). NSS hands us a precomputed digest whose hash
//!   algorithm is not named by PKCS#11; we validate it as an
//!   [`EcdsaPrehash`] and convert it once into a [`P384PrehashInt`]
//!   before commanding the card. The card returns the raw `r || s`
//!   (96 bytes), which is already the PKCS#11 `CKM_ECDSA` output
//!   format -- no DER wrapping (contrast the TLS backend, which
//!   DER-wraps for the wire).
//!
//! The digest parser is pure and unit-tested here; the card leg is
//! generic over any [`CardTransport`], so it sits behind a mockable
//! seam even though we do not ship a full-chain hardware mock.

use refineid_apdu::CardTransport;
use refineid_digest::{
    EcdsaPrehash, EcdsaPrehashError, Sha2Alg, Sha2Digest, Sha256, Sha384, Sha512, UnvalidatedDigest,
};
use refineid_pkcs15::AuthenticationKeyReference;
use refineid_remote::RsaPkcs1Digest;
use refineid_sign::{P384PrehashInt, SignError, SignOps, SignScheme};

use crate::ck::{
    CKM_ECDSA, CKM_RSA_PKCS, CKM_RSA_PKCS_PSS, CKR_DATA_INVALID, CKR_DATA_LEN_RANGE,
    CkMechanismType, CkRv, CkUlong,
};

/// RSA-3072 modulus length in bits (FINEID S4-1 v3.1 auth key).
pub const RSA3072_MODULUS_BITS: CkUlong = 3072;
/// RSA-3072 signature length in bytes (modulus `k`, RFC 8017 s3.1).
/// FINEID S4-1 v3.1 auth key; the two-call `C_Sign` size query
/// answers with this without touching the card.
pub const RSA3072_SIGNATURE_BYTES: usize = 384;
/// ECDSA P-384 raw signature length in bytes: `r || s`, each the
/// 48-byte field size (FIPS 186-4 / SEC1). This is the PKCS#11
/// `CKM_ECDSA` output length.
pub const ECDSA_P384_SIGNATURE_BYTES: usize = 96;

/// ASN.1 DER tag for `SEQUENCE` (X.690 s8.9; universal 16,
/// constructed).
const DER_TAG_SEQUENCE: u8 = 0x30;
/// ASN.1 DER tag for `OBJECT IDENTIFIER` (X.690 s8.19; universal 6).
const DER_TAG_OID: u8 = 0x06;
/// ASN.1 DER tag for `NULL` (X.690 s8.8; universal 5).
const DER_TAG_NULL: u8 = 0x05;
/// ASN.1 DER tag for `OCTET STRING` (X.690 s8.7; universal 4).
const DER_TAG_OCTET_STRING: u8 = 0x04;
/// X.690 s8.1.3.5: a length octet with bit 8 set marks long-form /
/// indefinite length. Every structure this parser accepts is short
/// (well under 128 bytes), so a value at or above this is rejected.
const DER_LONG_FORM_FLAG: u8 = 0x80;

/// DER value bytes of the SHA-256 OID `2.16.840.1.101.3.4.2.1`
/// (RFC 5754 s2.2; NIST). These are the OID contents (no tag/length)
/// carried inside a PKCS#1 v1.5 `DigestInfo` `AlgorithmIdentifier`.
const SHA256_OID_VALUE: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// DER value bytes of the SHA-384 OID `2.16.840.1.101.3.4.2.2`
/// (RFC 5754 s2.3).
const SHA384_OID_VALUE: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
/// DER value bytes of the SHA-512 OID `2.16.840.1.101.3.4.2.3`
/// (RFC 5754 s2.4).
const SHA512_OID_VALUE: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// External DER-encoded PKCS#1 v1.5 `DigestInfo` bytes arriving from a
/// `CKM_RSA_PKCS` caller prior to ASN.1 structure, OID, length, and
/// degenerate-sentinel validation.
///
/// Distinct from [`UnvalidatedDigest`], which represents bare precomputed
/// digest octets (such as `CKM_ECDSA` input or the extracted `OCTET STRING`
/// inside `DigestInfo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnvalidatedDigestInfo<'a>(&'a [u8]);

impl<'a> UnvalidatedDigestInfo<'a> {
    /// Wrap unvalidated DER `DigestInfo` octets at the PKCS#11 FFI boundary.
    #[must_use]
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Borrow the unvalidated DER octets.
    #[must_use]
    const fn as_bytes(self) -> &'a [u8] {
        self.0
    }
}

/// Mechanism-tagged unvalidated caller input arriving from `C_Sign` or
/// `C_Verify`, separating DER `DigestInfo` framing from raw ECDSA prehashes
/// at the FFI boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnvalidatedPkcs11Input<'a> {
    /// DER-encoded PKCS#1 v1.5 `DigestInfo` for `CKM_RSA_PKCS`.
    RsaPkcs(UnvalidatedDigestInfo<'a>),
    /// Bare digest of a PSS request with admitted SHA-256 parameters.
    RsaPssSha256(UnvalidatedDigest<'a>),
    /// Bare precomputed digest octets for `CKM_ECDSA`.
    Ecdsa(UnvalidatedDigest<'a>),
}

impl<'a> UnvalidatedPkcs11Input<'a> {
    /// Classify caller bytes according to the active [`Mechanism`] at the
    /// PKCS#11 FFI boundary.
    #[must_use]
    pub(crate) const fn for_mechanism(mechanism: Mechanism, bytes: &'a [u8]) -> Self {
        match mechanism {
            Mechanism::RsaPkcs => Self::RsaPkcs(UnvalidatedDigestInfo::new(bytes)),
            Mechanism::RsaPssSha256 => Self::RsaPssSha256(UnvalidatedDigest::new(bytes)),
            Mechanism::Ecdsa => Self::Ecdsa(UnvalidatedDigest::new(bytes)),
        }
    }
}

/// Inner representation of a validated PKCS#1 v1.5 `DigestInfo`; kept
/// private to this module so sibling modules cannot construct an unchecked
/// [`RsaDigestInfo`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RsaDigestInfoKind {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

/// A structurally parsed PKCS#1 v1.5 `DigestInfo` (RFC 8017 section 9.2)
/// carrying one of the three RFC 5754 SHA-2 digests.
///
/// Constructible only through [`parse_digest_info`] in this module.
/// Signing-only degenerate-sentinel enforcement happens once at each signing
/// boundary ([`parse_sha256_digest_info`] for local signing,
/// [`refineid_remote::SignatureRequest::rsa_pkcs1`] for remote signing), so
/// neither remote signing nor `C_Verify` duplicates or misapplies sentinel
/// checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RsaDigestInfo(RsaDigestInfoKind);

impl RsaDigestInfo {
    /// Convert the validated digest into the remote-signing RSASSA-PKCS1-v1_5
    /// digest representation.
    #[must_use]
    pub(super) const fn into_rsa_pkcs1_digest(self) -> RsaPkcs1Digest {
        match self.0 {
            RsaDigestInfoKind::Sha256(digest) => RsaPkcs1Digest::Sha256(digest),
            RsaDigestInfoKind::Sha384(digest) => RsaPkcs1Digest::Sha384(digest),
            RsaDigestInfoKind::Sha512(digest) => RsaPkcs1Digest::Sha512(digest),
        }
    }
}

/// Map a DER OID value slice from a PKCS#1 v1.5 `DigestInfo`
/// `AlgorithmIdentifier` to its supported SHA-2 algorithm.
const fn sha2_alg_from_digest_info_oid(oid: &[u8]) -> Option<Sha2Alg> {
    if slices_equal(oid, &SHA256_OID_VALUE) {
        Some(Sha2Alg::Sha256)
    } else if slices_equal(oid, &SHA384_OID_VALUE) {
        Some(Sha2Alg::Sha384)
    } else if slices_equal(oid, &SHA512_OID_VALUE) {
        Some(Sha2Alg::Sha512)
    } else {
        None
    }
}

/// Byte-wise equality usable in a `const fn`.
const fn slices_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index = index.saturating_add(1);
    }
    true
}

/// Public key family. PIN policy depends on the key, independently of padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyProfile {
    Rsa,
    P384,
}

impl KeyProfile {
    pub(crate) const fn mechanisms(self) -> &'static [Mechanism] {
        match self {
            Self::Rsa => &[Mechanism::RsaPkcs, Mechanism::RsaPssSha256],
            Self::P384 => &[Mechanism::Ecdsa],
        }
    }
}

/// One operation selected by a validated Cryptoki mechanism descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    /// `CKM_RSA_PKCS`: input is a PKCS#1 v1.5 `DigestInfo`; the local
    /// card leg accepts SHA-256 and the remote leg accepts SHA-256,
    /// SHA-384, and SHA-512.
    RsaPkcs,
    /// RSASSA-PSS, SHA-256, MGF1-SHA256, 32 octets of salt.
    RsaPssSha256,
    /// `CKM_ECDSA`: input is a precomputed digest whose hash algorithm
    /// is not named by PKCS#11; validated as an [`EcdsaPrehash`] and
    /// reduced once to a [`P384PrehashInt`] before card access.
    Ecdsa,
}

impl Mechanism {
    /// Signature length this mechanism yields on its FINEID card
    /// profile. Used to answer the two-call `C_Sign` size query
    /// without a card round trip.
    #[must_use]
    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Self::RsaPkcs | Self::RsaPssSha256 => RSA3072_SIGNATURE_BYTES,
            Self::Ecdsa => ECDSA_P384_SIGNATURE_BYTES,
        }
    }

    /// The PKCS#11 mechanism type constant for this mechanism.
    #[must_use]
    pub(crate) const fn ck_type(self) -> CkMechanismType {
        match self {
            Self::RsaPkcs => CKM_RSA_PKCS,
            Self::RsaPssSha256 => CKM_RSA_PKCS_PSS,
            Self::Ecdsa => CKM_ECDSA,
        }
    }
}

/// PKCS#11 Current Mechanisms, RSASSA-PSS without hashing. The descriptor
/// supplies the algorithm. No DER framing or second hash is permitted.
pub(crate) fn pss_digest(input: UnvalidatedDigest<'_>) -> Result<Sha256, CkRv> {
    input
        .as_bytes()
        .try_into()
        .map(Sha256::from_bytes)
        .map_err(|_| CKR_DATA_LEN_RANGE)
}

/// Reject signing sentinels before any login checkout or reader operation.
fn signing_digest(digest: Sha256) -> Result<Sha256, CkRv> {
    if UnvalidatedDigest::new(digest.as_bytes()).is_degenerate() {
        return Err(CKR_DATA_INVALID);
    }
    Ok(digest)
}

/// Split one DER TLV off the front of `data`, returning
/// `(tag, value, rest)`. Short-form lengths only (see
/// [`DER_LONG_FORM_FLAG`]); returns `None` on any truncation or
/// long-form length.
fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, after_tag) = data.split_first()?;
    let (len_byte, after_len) = after_tag.split_first()?;
    if *len_byte >= DER_LONG_FORM_FLAG {
        return None;
    }
    let len = usize::from(*len_byte);
    let value = after_len.get(..len)?;
    let rest = after_len.get(len..)?;
    Some((*tag, value, rest))
}

/// Parse a PKCS#1 v1.5 `DigestInfo` for local card signing and return the
/// embedded non-degenerate SHA-256 digest; the local card leg signs SHA-256
/// only.
///
/// # Errors
/// [`CKR_DATA_INVALID`] on any structural mismatch, degenerate sentinel, or a
/// hash other than SHA-256.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling token module and tests; plain pub would violate the public-surface typing grep"
)]
pub(super) fn parse_sha256_digest_info(input: UnvalidatedDigestInfo<'_>) -> Result<Sha256, CkRv> {
    match parse_digest_info(input)?.0 {
        RsaDigestInfoKind::Sha256(digest) => signing_digest(digest),
        RsaDigestInfoKind::Sha384(_) | RsaDigestInfoKind::Sha512(_) => Err(CKR_DATA_INVALID),
    }
}

/// Parse a canonical RFC 8017 section 9.2 Note 1 SHA-256 `DigestInfo`
/// requiring explicit `NULL` algorithm parameters, for exact-input
/// `CKM_RSA_PKCS` verification (without signing-only sentinel refusal).
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling token module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn parse_sha256_digest_info_strict_null(
    input: UnvalidatedDigestInfo<'_>,
) -> Result<Sha256, CkRv> {
    match parse_digest_info_with_policy(input, true)?.0 {
        RsaDigestInfoKind::Sha256(digest) => Ok(digest),
        RsaDigestInfoKind::Sha384(_) | RsaDigestInfoKind::Sha512(_) => Err(CKR_DATA_INVALID),
    }
}

/// Parse a PKCS#1 v1.5 `DigestInfo` (RFC 8017 s9.2) and return the
/// validated nominal digest it carries.
///
/// Accepts both the NULL-parameters and absent-parameters encodings
/// of the `AlgorithmIdentifier` (RFC 5754 s2 notes both appear in
/// the wild). A digest OID outside SHA-256 / SHA-384 / SHA-512, a
/// malformed structure, or a digest of the wrong length is rejected
/// with [`CKR_DATA_INVALID`]: the mechanism (`CKM_RSA_PKCS`) is valid;
/// the caller data is not something this sign-only auth key will
/// produce.
///
/// # Errors
/// [`CKR_DATA_INVALID`] on any structural or digest-algorithm mismatch.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling token module and tests; plain pub would violate the public-surface typing grep"
)]
pub(super) fn parse_digest_info(input: UnvalidatedDigestInfo<'_>) -> Result<RsaDigestInfo, CkRv> {
    parse_digest_info_with_policy(input, false)
}

fn parse_digest_info_with_policy(
    input: UnvalidatedDigestInfo<'_>,
    require_null_params: bool,
) -> Result<RsaDigestInfo, CkRv> {
    let (outer_tag, outer_body, outer_rest) = read_tlv(input.as_bytes()).ok_or(CKR_DATA_INVALID)?;
    if outer_tag != DER_TAG_SEQUENCE || !outer_rest.is_empty() {
        return Err(CKR_DATA_INVALID);
    }
    let (alg_tag, alg_body, after_alg) = read_tlv(outer_body).ok_or(CKR_DATA_INVALID)?;
    if alg_tag != DER_TAG_SEQUENCE {
        return Err(CKR_DATA_INVALID);
    }
    let (oid_tag, oid_body, after_oid) = read_tlv(alg_body).ok_or(CKR_DATA_INVALID)?;
    if oid_tag != DER_TAG_OID {
        return Err(CKR_DATA_INVALID);
    }
    let alg = sha2_alg_from_digest_info_oid(oid_body).ok_or(CKR_DATA_INVALID)?;
    // Algorithm parameters: explicit NULL, or absent when relaxed signing accepts legacy callers.
    match read_tlv(after_oid) {
        None => {
            if require_null_params || !after_oid.is_empty() {
                return Err(CKR_DATA_INVALID);
            }
        }
        Some((null_tag, null_body, after_null)) => {
            if null_tag != DER_TAG_NULL || !null_body.is_empty() || !after_null.is_empty() {
                return Err(CKR_DATA_INVALID);
            }
        }
    }
    let (digest_tag, digest_body, after_digest) = read_tlv(after_alg).ok_or(CKR_DATA_INVALID)?;
    if digest_tag != DER_TAG_OCTET_STRING || !after_digest.is_empty() {
        return Err(CKR_DATA_INVALID);
    }
    let digest = Sha2Digest::from_unvalidated(alg, UnvalidatedDigest::new(digest_body))
        .map_err(|_| CKR_DATA_INVALID)?;
    let kind = match digest {
        Sha2Digest::Sha256(value) => RsaDigestInfoKind::Sha256(value),
        Sha2Digest::Sha384(value) => RsaDigestInfoKind::Sha384(value),
        Sha2Digest::Sha512(value) => RsaDigestInfoKind::Sha512(value),
        Sha2Digest::Sha224(_) => return Err(CKR_DATA_INVALID),
    };
    Ok(RsaDigestInfo(kind))
}

/// Inner representation of a validated local card signing input; kept
/// private to this module so sibling modules cannot bypass
/// [`CardSignInput::parse`].
enum CardSignInputKind {
    /// The non-degenerate SHA-256 digest a `CKM_RSA_PKCS` `DigestInfo` carries.
    RsaSha256(Sha256),
    /// A non-degenerate SHA-256 prehash for the fixed PSS profile.
    RsaPssSha256(Sha256),
    /// A validated unnamed `CKM_ECDSA` prehash reduced once to P-384's
    /// 48-byte subgroup-order integer width.
    EcdsaP384(P384PrehashInt),
}

/// A `C_Sign` input checked against its mechanism and ready for the
/// card, so the card is commanded only for input the module accepts.
///
/// Constructible only through [`Self::parse`] in this module.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling token module; plain pub would violate the public-surface typing grep"
)]
pub(super) struct CardSignInput(CardSignInputKind);

impl CardSignInput {
    /// Check `input` against its mechanism: DER for PKCS#1 v1.5, SHA-256 for PSS, or a
    /// bare precomputed digest reduced once to [`P384PrehashInt`] for ECDSA.
    ///
    /// # Errors
    /// [`CKR_DATA_INVALID`] / [`CKR_DATA_LEN_RANGE`] on bad input.
    pub(super) fn parse(input: UnvalidatedPkcs11Input<'_>) -> Result<Self, CkRv> {
        match input {
            UnvalidatedPkcs11Input::RsaPssSha256(input) => {
                let digest = signing_digest(pss_digest(input)?)?;
                Ok(Self(CardSignInputKind::RsaPssSha256(digest)))
            }
            UnvalidatedPkcs11Input::RsaPkcs(digest_info) => parse_sha256_digest_info(digest_info)
                .map(|digest| Self(CardSignInputKind::RsaSha256(digest))),
            UnvalidatedPkcs11Input::Ecdsa(digest) => {
                let prehash = EcdsaPrehash::from_unvalidated(digest).map_err(|err| match err {
                    EcdsaPrehashError::Empty => CKR_DATA_LEN_RANGE,
                    EcdsaPrehashError::Degenerate => CKR_DATA_INVALID,
                })?;
                let fitted =
                    P384PrehashInt::from_ecdsa_prehash(prehash).map_err(|_| CKR_DATA_INVALID)?;
                Ok(Self(CardSignInputKind::EcdsaP384(fitted)))
            }
        }
    }
}

mod result;
pub(crate) use result::AuthenticationSignature;

/// Run the card sign over a checked input.
///
/// The caller has already opened the card, selected the PKCS#15
/// application, and verified PIN1 on this connection; the card drops
/// that verification after the signature (FINEID S4-1 v4.2 section
/// 8.1.7).
///
/// # Errors
/// The card leg's [`SignError`], typed so the caller can tell a card
/// that left the reader from one that answered or stayed silent.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling token module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn sign_with_card<T: CardTransport>(
    transport: &mut T,
    scheme: SignScheme,
    key_reference: Option<AuthenticationKeyReference>,
    input: CardSignInput,
) -> Result<AuthenticationSignature, SignError<T::Error>> {
    let key = match key_reference {
        Some(reference) => transport.authentication_key_with_reference(scheme, reference),
        None => transport.authentication_key(scheme),
    };
    match input.0 {
        CardSignInputKind::RsaPssSha256(digest) => key
            .sign_prehashed_sha256_rsa_pss(digest)
            .map(AuthenticationSignature::RsaPssSha256),
        CardSignInputKind::RsaSha256(digest) => key
            .sign_prehashed_sha256_rsa(digest)
            .map(AuthenticationSignature::RsaSha256),
        // Raw r || s -- already the CKM_ECDSA output format.
        CardSignInputKind::EcdsaP384(prehash) => key
            .sign_prehashed_ecdsa_p384(prehash)
            .map(AuthenticationSignature::EcdsaP384),
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "unit tests build DigestInfo fixtures from compile-time byte literals and assert on known-good offsets; production code stays panic-free."
)]
pub(crate) mod tests;
