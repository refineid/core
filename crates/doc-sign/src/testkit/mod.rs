// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic keys, certificates, CRLs, OCSP responses, timestamp
//! tokens and PDFs for the document verifier's tests.
//!
//! Compiled for this crate's tests and behind the `testkit` feature.
//! The keys, certificates and CMS assembly come from
//! [`refineid_cms::testkit`], re-exported here; this module adds the
//! revocation, timestamp and PDF structures on top. Every byte is
//! assembled from named tag and field constants, every instant comes
//! from [`day`], and nothing here is a real identity.

#![allow(
    clippy::expect_used,
    reason = "testkit-only fixture builder; panics on invalid synthetic fixture"
)]

mod pdf;
mod revocation;
mod timestamp;

pub use refineid_cms::testkit::{
    BIT_STRING, BOOLEAN, CONTEXT_0, CONTEXT_0_PRIMITIVE, CONTEXT_1, CONTEXT_2, CONTEXT_3,
    CertificateSpec, CmsParts, DER_TRUE, ENUMERATED, GENERALIZED_TIME, INTEGER, INTEGER_SIGN_BIT,
    INTEGER_SIGN_PAD, KEY_USAGE_CA, KEY_USAGE_CA_UNUSED, KEY_USAGE_CERT_SIGN,
    KEY_USAGE_CERT_SIGN_UNUSED, KEY_USAGE_DIGITAL_SIGNATURE, KEY_USAGE_DIGITAL_SIGNATURE_UNUSED,
    KEY_USAGE_NON_REPUDIATION, KEY_USAGE_NON_REPUDIATION_UNUSED, NO_UNUSED_BITS, NULL,
    OBJECT_IDENTIFIER, OCTET_STRING, PRINTABLE_STRING, PSS_SALT_LEN, SEQUENCE, SET,
    SIGNED_DATA_VERSION, SIGNER_INFO_VERSION, TestCurve, TestKey, TestKeyKind, UTC_TIME,
    UTF8_STRING, X509_VERSION_3, attribute, attribute_set, bit_string, ca_basic_constraints,
    ca_extensions, certificate, certificate_named, cms, content_attributes, day,
    digest_algorithm_identifier, extended_key_usage, extension, generalized_time, key_usage, name,
    name_of, positive_integer, signed, signed_body, tbs_certificate, tbs_certificate_named,
    timestamping_extensions, tlv, utc_time,
};

pub use pdf::{
    incremental_update, incremental_update_at_generation, incremental_update_with_info,
    incremental_update_with_root, minimal_pdf,
};
pub use revocation::{
    CRL_VERSION_2, CertIdAlgorithm, OCSP_SUCCESSFUL, OcspSpec, ResponderName, crl,
    crl_distribution_points, crl_with_reason, ocsp_access, ocsp_responder_extensions,
    ocsp_response, ocsp_revocation_info, tbs_cert_list, tbs_cert_list_with_reason,
};
pub use timestamp::{
    TEST_POLICY, TST_INFO_VERSION, archive_timestamp_token, archive_timestamp_token_indexed,
    ats_hash_index_v3, signing_certificate_v2, timestamp_token, timestamp_token_imprinting,
};

use crate::cades::{DigestAlgorithm, SignatureAlgorithm};

/// `TSTInfo.serialNumber` of every fixture token, also used as `cRLNumber`.
pub const TOKEN_SERIAL: u8 = 0x01;
/// The last day of the fixture month, for validity that outlasts every
/// fixture instant.
pub const FIXTURE_LAST_DAY: u8 = 30;

/// The `CAdES` writer's name for `key`'s signatures.
#[must_use]
pub const fn cades_algorithm(key: &TestKey) -> SignatureAlgorithm {
    match key.kind() {
        TestKeyKind::Ecdsa(TestCurve::P256) => SignatureAlgorithm::EcdsaSha256,
        TestKeyKind::Ecdsa(TestCurve::P384) => SignatureAlgorithm::EcdsaSha384,
        TestKeyKind::Rsa => SignatureAlgorithm::RsaPkcs1Sha256,
    }
}

/// The digest `key`'s signatures are computed over.
#[must_use]
pub const fn digest_algorithm(key: &TestKey) -> DigestAlgorithm {
    match key.kind() {
        TestKeyKind::Ecdsa(TestCurve::P256) | TestKeyKind::Rsa => DigestAlgorithm::Sha256,
        TestKeyKind::Ecdsa(TestCurve::P384) => DigestAlgorithm::Sha384,
    }
}
