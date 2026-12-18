// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic X.509 extensions, certificates and signed DER wrappers.

use super::der::{
    BIT_STRING, BOOLEAN, CONTEXT_0, CONTEXT_3, DER_TRUE, INTEGER, KEY_USAGE_CA,
    KEY_USAGE_CA_UNUSED, NULL, OBJECT_IDENTIFIER, OCTET_STRING, SEQUENCE, X509_VERSION_3,
    bit_string, name, positive_integer, tlv, utc_time,
};
use super::keys::TestKey;
use crate::oid::{Oid, known};
use crate::x509::DateTime;

/// One `Extension`.
#[must_use]
pub fn extension(oid: Oid<'_>, critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = tlv(OBJECT_IDENTIFIER, oid.as_bytes());
    if critical {
        body.extend_from_slice(&tlv(BOOLEAN, &[DER_TRUE]));
    }
    body.extend_from_slice(&tlv(OCTET_STRING, value));
    tlv(SEQUENCE, &body)
}

/// Critical basic constraints asserting `cA`.
#[must_use]
pub fn ca_basic_constraints() -> Vec<u8> {
    extension(
        known::BASIC_CONSTRAINTS,
        true,
        &tlv(SEQUENCE, &tlv(BOOLEAN, &[DER_TRUE])),
    )
}

/// A critical Key Usage whose named-bit octet is `bits` with `unused`
/// trailing bits.
#[must_use]
pub fn key_usage(unused: u8, bits: u8) -> Vec<u8> {
    extension(known::KEY_USAGE, true, &tlv(BIT_STRING, &[unused, bits]))
}

/// The extensions of a CA: critical basic constraints `cA`, and
/// critical Key Usage `keyCertSign` + `cRLSign`.
#[must_use]
pub fn ca_extensions() -> Vec<Vec<u8>> {
    vec![
        ca_basic_constraints(),
        key_usage(KEY_USAGE_CA_UNUSED, KEY_USAGE_CA),
    ]
}

/// A critical Extended Key Usage holding `purpose` alone.
#[must_use]
pub fn extended_key_usage(purpose: Oid<'_>) -> Vec<u8> {
    extended_key_usage_with_criticality(&[purpose], true)
}

/// An Extended Key Usage holding `purposes` with explicit criticality.
#[must_use]
pub fn extended_key_usage_with_criticality(purposes: &[Oid<'_>], critical: bool) -> Vec<u8> {
    let mut sequence_body = Vec::new();
    for purpose in purposes {
        sequence_body.extend_from_slice(&tlv(OBJECT_IDENTIFIER, purpose.as_bytes()));
    }
    extension(
        known::EXT_KEY_USAGE,
        critical,
        &tlv(SEQUENCE, &sequence_body),
    )
}

/// A non-critical Extended Key Usage holding `purpose` alone.
#[must_use]
pub fn non_critical_extended_key_usage(purpose: Oid<'_>) -> Vec<u8> {
    extended_key_usage_with_criticality(&[purpose], false)
}

/// The `id-pkix-ocsp-nocheck` extension (RFC 6960 sec.4.2.2.2.1).
#[must_use]
pub fn ocsp_no_check_extension() -> Vec<u8> {
    extension(known::OCSP_NO_CHECK, false, &tlv(NULL, &[]))
}

/// The extensions of a TSA without `id-pkix-ocsp-nocheck`.
#[must_use]
pub fn timestamping_extensions_without_no_check() -> Vec<Vec<u8>> {
    vec![extended_key_usage(known::KP_TIME_STAMPING)]
}

/// The extensions of a TSA: critical EKU `id-kp-timeStamping` and
/// `id-pkix-ocsp-nocheck` (RFC 3161 sec.2.3; RFC 6960; ETSI EN 319 422
/// clause 4.3.4).
#[must_use]
pub fn timestamping_extensions() -> Vec<Vec<u8>> {
    vec![
        extended_key_usage(known::KP_TIME_STAMPING),
        ocsp_no_check_extension(),
    ]
}

/// What one certificate says about itself.
#[derive(Debug, Clone)]
pub struct CertificateSpec<'a> {
    /// Serial number, encoded as a positive INTEGER (X.690 sec.8.3.2:
    /// a sign octet before a top bit that is set).
    pub serial: u8,
    /// Subject common name.
    pub subject: &'a str,
    /// Issuer common name.
    pub issuer: &'a str,
    /// Start of validity.
    pub not_before: DateTime,
    /// End of validity.
    pub not_after: DateTime,
    /// Complete `Extension` encodings; none for an end entity
    /// without extensions.
    pub extensions: Vec<Vec<u8>>,
}

/// The `TBSCertificate` of `spec` for `subject_key`, its `signature`
/// field naming `issuer_key`'s algorithm.
#[must_use]
pub fn tbs_certificate(
    spec: &CertificateSpec<'_>,
    subject_key: &TestKey,
    issuer_key: &TestKey,
) -> Vec<u8> {
    tbs_certificate_named(spec, &name(spec.subject), subject_key, issuer_key)
}

/// As [`tbs_certificate`], with the complete subject `Name` DER in
/// place of `spec.subject`.
#[must_use]
pub fn tbs_certificate_named(
    spec: &CertificateSpec<'_>,
    subject: &[u8],
    subject_key: &TestKey,
    issuer_key: &TestKey,
) -> Vec<u8> {
    let mut tbs = tlv(CONTEXT_0, &tlv(INTEGER, &[X509_VERSION_3]));
    tbs.extend_from_slice(&positive_integer(&[spec.serial]));
    tbs.extend_from_slice(&issuer_key.algorithm_identifier());
    tbs.extend_from_slice(&name(spec.issuer));
    let mut validity = utc_time(spec.not_before);
    validity.extend_from_slice(&utc_time(spec.not_after));
    tbs.extend_from_slice(&tlv(SEQUENCE, &validity));
    tbs.extend_from_slice(subject);
    tbs.extend_from_slice(&subject_key.spki());
    if !spec.extensions.is_empty() {
        tbs.extend_from_slice(&tlv(CONTEXT_3, &tlv(SEQUENCE, &spec.extensions.concat())));
    }
    tlv(SEQUENCE, &tbs)
}

/// A certificate for `subject_key`, signed by `issuer_key`.
#[must_use]
pub fn certificate(
    spec: &CertificateSpec<'_>,
    subject_key: &TestKey,
    issuer_key: &TestKey,
) -> Vec<u8> {
    signed(&tbs_certificate(spec, subject_key, issuer_key), issuer_key)
}

/// A certificate for `subject_key` whose subject is the `Name` DER
/// `subject`, signed by `issuer_key`.
#[must_use]
pub fn certificate_named(
    spec: &CertificateSpec<'_>,
    subject: &[u8],
    subject_key: &TestKey,
    issuer_key: &TestKey,
) -> Vec<u8> {
    signed(
        &tbs_certificate_named(spec, subject, subject_key, issuer_key),
        issuer_key,
    )
}

/// `SEQUENCE { tbs, signatureAlgorithm, signature }`, the shape of a
/// certificate, a CRL and a `BasicOCSPResponse` without certs.
#[must_use]
pub fn signed(tbs: &[u8], key: &TestKey) -> Vec<u8> {
    tlv(SEQUENCE, &signed_body(tbs, key))
}

/// The contents of [`signed`].
#[must_use]
pub fn signed_body(tbs: &[u8], key: &TestKey) -> Vec<u8> {
    let mut body = tbs.to_vec();
    body.extend_from_slice(&key.algorithm_identifier());
    body.extend_from_slice(&bit_string(&key.sign(tbs)));
    body
}
