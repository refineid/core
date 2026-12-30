// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Domain types and wire constants shared across the OCSP codec.

use refineid_cms::x509::{Certificate, DateTime, Name};
use spki::der::asn1::ObjectIdentifier;

use crate::identity::CertSerial;

/// `id-sha1` OID (`1.3.14.3.2.26`), the default and
/// MUST-support `CertID.hashAlgorithm` per RFC 6960 §4.3.
/// SHA-1 here is a binding identifier over the issuer Name and
/// key, not a security primitive -- a collision would not let
/// an attacker forge responses (the responder also signs over
/// `tbsResponseData`).
pub(super) const OID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");

/// Octets of a SHA-1 digest (FIPS 180-4 sec.1), the width of every
/// `CertID` hash and of `ResponderID.byKey` (RFC 6960 sec.4.1.1,
/// sec.4.2.1).
pub(super) const SHA1_LEN: usize = crate::digest::SHA1_LEN;

/// Octets of a SHA-256 digest (FIPS 180-4 sec.1).
pub(super) const SHA256_LEN: usize = crate::digest::SHA256_LEN;

/// DER tags this module writes, and dispatches on when reading.
/// Reading a tag is a byte comparison rather than a `der::Tag`
/// match: the byte is what is on the wire, and it does not move when
/// the `der` crate reorganises its tag types.
pub(super) const TAG_INTEGER: u8 = 0x02;

/// Universal BOOLEAN (ITU-T X.680 Table 1).
pub(super) const TAG_BOOLEAN: u8 = 0x01;

/// Universal ENUMERATED (ITU-T X.680 Table 1).
pub(super) const TAG_ENUMERATED: u8 = 0x0A;

/// DER BOOLEAN TRUE (X.690 sec.11.1).
pub(super) const DER_TRUE: u8 = 0xFF;

/// `OCTET STRING`.
pub(super) const TAG_OCTET_STRING: u8 = 0x04;

/// `NULL`, always zero-length.
pub(super) const TAG_NULL: u8 = 0x05;

/// `OBJECT IDENTIFIER`.
pub(super) const TAG_OID: u8 = 0x06;

/// `GeneralizedTime`, written only by the test fixtures.
#[cfg(test)]
pub(super) const TAG_GENERALIZED_TIME: u8 = 0x18;

/// `SEQUENCE`, constructed.
pub(super) const TAG_SEQUENCE: u8 = 0x30;

/// `[0]` primitive -- `certStatus` `good`, an IMPLICIT NULL.
pub(super) const TAG_CONTEXT_0_PRIMITIVE: u8 = 0x80;

/// `[0]` constructed -- `responseBytes`, `nextUpdate`, and
/// `revocationReason` inside `RevokedInfo`.
pub(super) const TAG_CONTEXT_0: u8 = 0xA0;

/// `[1]` constructed -- `certStatus` `revoked`, `responderID` byName,
/// and `responseExtensions`. Which one is meant is decided by where
/// it appears, not by the tag.
pub(super) const TAG_CONTEXT_1: u8 = 0xA1;

/// `[2]` constructed -- `requestExtensions`, EXPLICIT so the inner
/// `Extensions` SEQUENCE is written whole inside it.
pub(super) const TAG_CONTEXT_2: u8 = 0xA2;

/// `[2]` primitive -- `certStatus` `unknown`, an IMPLICIT NULL (RFC 6960 sec.4.2.1).
pub(super) const TAG_CONTEXT_2_PRIMITIVE: u8 = 0x82;

/// `ResponderID.byKey` (RFC 6960 sec.4.2.1): SHA-1 of the responder's
/// `subjectPublicKey` BIT STRING value, which the response names its
/// signer by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResponderKeyHash(pub(super) [u8; SHA1_LEN]);

impl ResponderKeyHash {
    /// The key hash of the responder holding `spki`.
    #[must_use]
    pub fn from_subject_public_key(spki: &crate::x509::SpkiDer<'_>) -> Self {
        Self(crate::digest::Sha1::of(spki.subject_public_key_bits()).into_bytes())
    }
}

/// The nonce a response carries in `responseExtensions` (RFC 8954
/// sec.2.1): one to thirty-two octets, as the responder wrote them.
/// What a responder echoes, not the randomness a request draws; compare
/// it with the request's [`OcspNonce`](super::OcspNonce).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseNonce(Vec<u8>);

impl ResponseNonce {
    /// Most octets RFC 8954 sec.2.1 allows a nonce.
    const MAX_LEN: usize = 32;

    /// The nonce `bytes` spell, `None` for an empty one or one longer
    /// than RFC 8954 allows.
    pub(super) fn new(bytes: &[u8]) -> Option<Self> {
        (!bytes.is_empty() && bytes.len() <= Self::MAX_LEN).then(|| Self(bytes.to_vec()))
    }

    /// The nonce octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Identity of the certificate that signed an OCSP response.
///
/// RFC 6960 sec.4.2.2.3 requires the response signature to verify
/// under a certificate selected by this field. Verifying under any
/// embedded certificate without this match permits signer
/// substitution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponderId<'a> {
    /// `byName [1] Name` -- exact encoded subject name of the signer.
    ByName(Name<'a>),
    /// `byKey [2] KeyHash` -- SHA-1 of the signer's subject-public-key
    /// BIT STRING contents, twenty octets.
    ByKey(ResponderKeyHash),
}

impl ResponderId<'_> {
    /// Whether `certificate` is the signer selected by this identity.
    #[must_use]
    pub fn matches_certificate(self, certificate: Certificate<'_>) -> bool {
        match self {
            Self::ByName(name) => name == certificate.subject,
            Self::ByKey(expected) => {
                ResponderKeyHash::from_subject_public_key(&certificate.spki) == expected
            }
        }
    }
}

/// Top-level `OCSPResponseStatus` (RFC 6960 sec.4.2.1).
///
/// The ENUMERATED values 0..6 are defined; 4 is reserved.
/// Anything else surfaces as [`OcspResponseStatus::Other`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspResponseStatus {
    /// Wire value 0: response generation succeeded (the only
    /// status that carries a `BasicOcspResponse` payload).
    Successful,
    /// Wire value 1: request couldn't be parsed.
    MalformedRequest,
    /// Wire value 2: internal responder error.
    InternalError,
    /// Wire value 3: try again later.
    TryLater,
    /// Wire value 5: request must be signed.
    SigRequired,
    /// Wire value 6: request unauthorized.
    Unauthorized,
    /// Any other ENUMERATED byte the responder returned (4 is
    /// reserved per RFC 6960; unknown values too). Tier 0 `u8`
    /// -- the spec ENUMERATED is open to extension.
    Other(u8),
}

impl OcspResponseStatus {
    /// Decode the raw ENUMERATED byte into the typed enum.
    /// Trust boundary for the OCSP `responseStatus` field.
    #[inline]
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        // RFC 6960 section 4.2.1, OCSPResponseStatus (open ENUMERATED).
        const SUCCESSFUL: u8 = 0;
        const MALFORMED_REQUEST: u8 = 1;
        const INTERNAL_ERROR: u8 = 2;
        const TRY_LATER: u8 = 3;
        const SIG_REQUIRED: u8 = 5;
        const UNAUTHORIZED: u8 = 6;
        match b {
            SUCCESSFUL => Self::Successful,
            MALFORMED_REQUEST => Self::MalformedRequest,
            INTERNAL_ERROR => Self::InternalError,
            TRY_LATER => Self::TryLater,
            SIG_REQUIRED => Self::SigRequired,
            UNAUTHORIZED => Self::Unauthorized,
            other => Self::Other(other),
        }
    }
}

/// One entry in a `BasicOCSPResponse.responses`.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct SingleResponse {
    /// `CertID` identifying which certificate this entry is about.
    pub cert_id: CertId,
    /// `certStatus` CHOICE -- Good / Revoked{at, reason} /
    /// Unknown per RFC 6960 §4.2.1.
    pub status: CertStatus,
    /// `thisUpdate` -- timestamp at which the responder asserts
    /// this status was current.
    pub this_update: DateTime,
    /// `nextUpdate` when the responder commits to a refresh
    /// horizon; `None` for responders that don't.
    pub next_update: Option<DateTime>,
}

/// Hash algorithm and issuer digests of a `CertID` (RFC 6960 sec.4.1.1).
///
/// SHA-1 and SHA-256 digests are length-checked at parse time into fixed
/// arrays, rejecting malformed known-algorithm entries. Other valid
/// `OBJECT IDENTIFIER`s representable as [`ObjectIdentifier`] are preserved
/// with their raw digests as [`Self::Unsupported`] so equality distinguishes
/// them while matching fails closed.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertIdHashes {
    /// `id-sha1` (`1.3.14.3.2.26`), the mandatory RFC 6960 sec.4.3 algorithm.
    Sha1 {
        /// SHA-1 of the issuer `Name` DER.
        issuer_name_hash: [u8; SHA1_LEN],
        /// SHA-1 of the issuer `subjectPublicKey` value.
        issuer_key_hash: [u8; SHA1_LEN],
    },
    /// `id-sha256` (`2.16.840.1.101.3.4.2.1`).
    Sha256 {
        /// SHA-256 of the issuer `Name` DER.
        issuer_name_hash: [u8; SHA256_LEN],
        /// SHA-256 of the issuer `subjectPublicKey` value.
        issuer_key_hash: [u8; SHA256_LEN],
    },
    /// Any other valid hash-algorithm `OBJECT IDENTIFIER` not matched here.
    Unsupported {
        /// `hashAlgorithm.algorithm` OID.
        algorithm: ObjectIdentifier,
        /// `issuerNameHash` octets as encoded.
        issuer_name_hash: Vec<u8>,
        /// `issuerKeyHash` octets as encoded.
        issuer_key_hash: Vec<u8>,
    },
}

/// `CertID` -- which certificate a [`SingleResponse`] is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertId {
    /// Parsed `hashAlgorithm`, `issuerNameHash`, and `issuerKeyHash`.
    hashes: CertIdHashes,
    /// `serialNumber` of the certificate this entry is about.
    serial: CertSerial,
}

impl CertId {
    /// Construct a `CertId` from fields decoded by `parse_cert_id`.
    pub(super) const fn new(hashes: CertIdHashes, serial: CertSerial) -> Self {
        Self { hashes, serial }
    }

    /// The parsed `hashAlgorithm`, `issuerNameHash`, and `issuerKeyHash`.
    #[must_use]
    pub const fn hashes(&self) -> &CertIdHashes {
        &self.hashes
    }

    /// `serialNumber` of the certificate this entry is about.
    #[must_use]
    pub const fn serial(&self) -> &CertSerial {
        &self.serial
    }
}

/// `CertStatus` CHOICE.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    /// Cert is not revoked (`good` per RFC 6960 §4.2.1).
    Good,
    /// Cert is revoked; carries the revocation timestamp and
    /// optional reason code.
    Revoked {
        /// `revocationTime` per RFC 6960 §4.2.2.2.
        revoked_at: DateTime,
        /// `CRLReason` (RFC 5280 sec.5.3.1) when the responder
        /// includes it. `None` means no reason was supplied.
        reason: Option<crate::crl::CrlReason>,
    },
    /// Responder has no information about this cert (out of its
    /// authority, or unknown serial).
    Unknown,
}
