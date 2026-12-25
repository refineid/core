// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! OCSP request types and DER encoding (RFC 6960 / RFC 8954).

use refineid_cms::x509::Name;

use crate::ber::tlv;
use crate::identity::CertSerial;

use super::OID_OCSP_NONCE;
use super::types::{
    OID_SHA1, TAG_CONTEXT_2, TAG_INTEGER, TAG_NULL, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
};

/// The `CertID.issuerNameHash` (RFC 6960 sec.4.1.1).
///
/// SHA-1 of the issuer's DER-encoded `Name`. A distinct type from
/// [`IssuerKeyHash`] so the two same-shaped digests cannot be transposed in
/// a [`build_request`] call: swapping them yields a valid-looking request
/// that silently mis-identifies the cert, and the type makes that a compile
/// error instead.
#[derive(Clone, Copy, Debug)]
pub struct IssuerNameHash([u8; 20]);

/// The `CertID.issuerKeyHash` (RFC 6960 sec.4.1.1).
///
/// SHA-1 of the issuer's `subjectPublicKey` BIT STRING value. The
/// role-distinct sibling of [`IssuerNameHash`]; see that type for why they
/// are not interchangeable.
#[derive(Clone, Copy, Debug)]
pub struct IssuerKeyHash([u8; 20]);

impl IssuerNameHash {
    /// Tag an already-computed SHA-1 digest as the issuer-name hash.
    #[must_use]
    pub const fn new(digest: [u8; 20]) -> Self {
        Self(digest)
    }

    /// The raw SHA-1 digest bytes.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 20] {
        self.0
    }

    /// Compute the issuer-name hash from its exact DER `Name` (RFC 6960
    /// sec.4.1.1).
    #[must_use]
    pub fn from_name(name: Name<'_>) -> Self {
        Self::new(crate::digest::Sha1::of(&name.to_der()).into_bytes())
    }
}

impl IssuerKeyHash {
    /// Tag an already-computed SHA-1 digest as the issuer-key hash.
    #[must_use]
    pub const fn new(digest: [u8; 20]) -> Self {
        Self(digest)
    }

    /// The raw SHA-1 digest bytes.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 20] {
        self.0
    }

    /// Compute the issuer-key hash from a typed
    /// [`SubjectPublicKeyInfo`](crate::x509::SpkiDer): SHA-1 over the
    /// `subjectPublicKey` BIT STRING value (RFC 6960 sec.4.1.1). The
    /// raw key material is reached only here and never escapes as a
    /// bare `&[u8]`. Total -- a constructed `SpkiDer` already
    /// validated its envelope, so there is no failure mode.
    #[must_use]
    pub fn from_subject_public_key(spki: &crate::x509::SpkiDer<'_>) -> Self {
        use sha1::Digest as _;
        let mut digest = [0_u8; 20];
        // codeql[rust/weak-sensitive-data-hashing]: RFC 6960 s4.1.1 mandates SHA-1 over public SPKI for OCSP issuerKeyHash.
        digest.copy_from_slice(&sha1::Sha1::digest(spki.subject_public_key_bits()));
        Self::new(digest)
    }
}

/// A 128-bit OCSP request nonce (RFC 8954).
///
/// Fresh randomness the responder echoes back, so an old signed response
/// can't be replayed. Constructible only from a successful RNG draw via
/// [`OcspNonce::random`], so an all-zero or otherwise unfilled buffer can
/// never reach [`build_request_with_nonce`].
#[derive(Clone, Copy, Debug)]
pub struct OcspNonce([u8; 16]);

impl OcspNonce {
    /// Draw 16 bytes (128 bits -- RFC 8954's minimum) of OS randomness.
    ///
    /// A failed OS RNG means no cryptographic operation on this host can be
    /// trusted, so the caller must propagate the error and abort -- never
    /// drop the nonce and send a replayable request.
    ///
    /// # Errors
    /// Returns [`crate::rng::Failure`] if the OS RNG is unavailable.
    pub fn random() -> Result<Self, crate::rng::Failure> {
        Ok(Self(crate::rng::array::<16>()?))
    }

    /// The 16 nonce bytes, for matching against the responder's echoed
    /// value (RFC 8954 sec.2.1).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The DER bytes of an `OCSPRequest`, ready to POST.
///
/// A domain wrapper over the serialized request (`Content-Type:
/// application/ocsp-request`) so [`build_request`] returns "an OCSP
/// request", not an anonymous `Vec<u8>` a caller could pass anywhere.
#[derive(Clone, Debug)]
pub struct OcspRequest(Vec<u8>);

impl OcspRequest {
    /// The request's DER bytes, for the HTTP POST body.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    /// Encode an `OCSPRequest` for one cert lookup: SHA-1 as the
    /// `CertID.hashAlgorithm`, the optional signature omitted (RFC
    /// 6960 sec.4.1.1 -- responders accept unsigned requests).
    ///
    /// Written out rather than delegated to a typed encoder. The
    /// structure is four nested SEQUENCEs and one extension, and the
    /// serial goes out as the exact INTEGER body the certificate
    /// carried: an encoder that renormalised it would build a
    /// `CertID` the responder answers `unknown` to, which is a hard
    /// failure to diagnose from the far end.
    fn encode(
        issuer_name_sha1: &IssuerNameHash,
        issuer_key_sha1: &IssuerKeyHash,
        serial: &CertSerial,
        nonce: Option<&OcspNonce>,
    ) -> Self {
        // CertID ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier,
        //   issuerNameHash OCTET STRING, issuerKeyHash OCTET STRING,
        //   serialNumber CertificateSerialNumber }
        let mut algorithm = tlv(TAG_OID, OID_SHA1.as_bytes());
        // Explicit NULL parameters: a responder in the field is
        // likelier to match a CertID carrying them than one that
        // leaves the field absent.
        algorithm.extend_from_slice(&tlv(TAG_NULL, &[]));
        let mut cert_id = tlv(TAG_SEQUENCE, &algorithm);
        cert_id.extend_from_slice(&tlv(TAG_OCTET_STRING, &issuer_name_sha1.as_bytes()));
        cert_id.extend_from_slice(&tlv(TAG_OCTET_STRING, &issuer_key_sha1.as_bytes()));
        cert_id.extend_from_slice(&tlv(TAG_INTEGER, serial.as_bytes()));

        // Request ::= SEQUENCE { reqCert CertID, ... } and
        // requestList ::= SEQUENCE OF Request -- one of each here.
        let request = tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &cert_id));
        let mut tbs_request = tlv(TAG_SEQUENCE, &request);

        if let Some(nonce) = nonce {
            // RFC 8954: extnValue is an OCTET STRING whose content is
            // itself the DER OCTET STRING holding the nonce.
            let mut extension = tlv(TAG_OID, OID_OCSP_NONCE.as_bytes());
            extension.extend_from_slice(&tlv(
                TAG_OCTET_STRING,
                &tlv(TAG_OCTET_STRING, nonce.as_bytes()),
            ));
            let extensions = tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &extension));
            // requestExtensions [2] EXPLICIT.
            tbs_request.extend_from_slice(&tlv(TAG_CONTEXT_2, &extensions));
        }

        // OCSPRequest ::= SEQUENCE { tbsRequest TBSRequest, ... }
        Self(tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &tbs_request)))
    }
}

/// Build the DER bytes of an `OCSPRequest` for one cert lookup,
/// using SHA-1 as the `CertID.hashAlgorithm`.
///
/// `issuer_name_sha1` is the SHA-1 hash of the **issuer's
/// DER-encoded `Name`** (the value bytes that an X.509 Name
/// SEQUENCE wraps -- equivalent to OpenSSL
/// `X509_NAME_hash_old`). `issuer_key_sha1` is the SHA-1 hash
/// of the issuer's **`subjectPublicKeyInfo.subjectPublicKey`
/// BIT STRING value** (the key bits with the leading "unused
/// bits" byte stripped, per RFC 6960 sec.4.1.1). `serial` is
/// the target cert's serial INTEGER value bytes.
///
/// Layered above this module: a thin helper that takes a
/// parsed issuer [`crate::x509::Certificate`] and a target
/// [`crate::x509::Certificate`], computes both SHA-1 hashes,
/// and calls in here. That helper lives outside lib-core to
/// keep this crate dep-light.
///
/// Infallible: the body is a fixed nesting of SEQUENCEs over a
/// fixed-size hash and a serial the parser already validated, and
/// the writer imposes no length ceiling. It returned a `Result`
/// while a typed encoder was doing the work, and the error was
/// unreachable then too.
#[inline]
#[must_use]
pub fn build_request(
    issuer_name_sha1: IssuerNameHash,
    issuer_key_sha1: IssuerKeyHash,
    serial: &CertSerial,
) -> OcspRequest {
    OcspRequest::encode(&issuer_name_sha1, &issuer_key_sha1, serial, None)
}

/// `build_request` plus an OCSP nonce extension (RFC 8954).
///
/// The nonce should be 16-32 bytes of fresh randomness drawn via
/// [`OcspNonce::random`] (the `crate::rng` fail-closed seam); the
/// responder echoes it back, defeating replay of an old signed
/// response.
///
/// Infallible, as [`build_request`].
#[inline]
#[must_use]
pub fn build_request_with_nonce(
    issuer_name_sha1: IssuerNameHash,
    issuer_key_sha1: IssuerKeyHash,
    serial: &CertSerial,
    nonce: &OcspNonce,
) -> OcspRequest {
    OcspRequest::encode(&issuer_name_sha1, &issuer_key_sha1, serial, Some(nonce))
}
