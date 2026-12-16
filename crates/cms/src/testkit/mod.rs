// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic keys, certificates and CMS structures for tests.
//!
//! Compiled for this crate's tests and behind the `testkit` feature,
//! which only dev-dependencies enable. Every ECDSA key is derived from
//! an ASCII seed with the verifier's own curve arithmetic
//! ([`crate::ecdsa`]) and signs with RFC 6979 deterministic nonces;
//! the one RSA key is the published RFC 9500 test key `testRSA2048`.
//! Every byte of structure is assembled from the named tag and field
//! constants below. Nothing here is a real identity.

#![allow(
    clippy::expect_used,
    reason = "testkit-only fixture builder; panics on invalid synthetic fixture"
)]

mod cms;
mod der;
mod keys;
mod x509;

pub use cms::{CmsParts, attribute, attribute_set, cms, content_attributes};
pub use der::{
    BIT_STRING, BOOLEAN, CONTEXT_0, CONTEXT_0_PRIMITIVE, CONTEXT_1, CONTEXT_1_PRIMITIVE, CONTEXT_2,
    CONTEXT_2_PRIMITIVE, CONTEXT_3, DER_TRUE, ENUMERATED, GENERALIZED_TIME, INTEGER,
    INTEGER_SIGN_BIT, INTEGER_SIGN_PAD, KEY_USAGE_CA, KEY_USAGE_CA_UNUSED, KEY_USAGE_CERT_SIGN,
    KEY_USAGE_CERT_SIGN_UNUSED, KEY_USAGE_DIGITAL_SIGNATURE, KEY_USAGE_DIGITAL_SIGNATURE_UNUSED,
    KEY_USAGE_NON_REPUDIATION, KEY_USAGE_NON_REPUDIATION_UNUSED, NO_UNUSED_BITS, NULL,
    OBJECT_IDENTIFIER, OCTET_STRING, PRINTABLE_STRING, SEQUENCE, SET, SIGNED_DATA_VERSION,
    SIGNER_INFO_VERSION, UTC_TIME, UTF8_STRING, X509_VERSION_3, bit_string, day,
    digest_algorithm_identifier, generalized_time, name, name_of, positive_integer, tlv, utc_time,
};
pub use keys::{PSS_SALT_LEN, TestCurve, TestKey, TestKeyKind};
pub use x509::{
    CertificateSpec, ca_basic_constraints, ca_extensions, certificate, certificate_named,
    extended_key_usage, extended_key_usage_with_criticality, extension, key_usage,
    non_critical_extended_key_usage, ocsp_no_check_extension, signed, signed_body, tbs_certificate,
    tbs_certificate_named, timestamping_extensions, timestamping_extensions_without_no_check,
};
