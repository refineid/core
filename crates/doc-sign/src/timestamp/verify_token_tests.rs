// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{TimestampError, verify_token};
use crate::cades::DigestAlgorithm;
use crate::testkit::{self, CertificateSpec, TestCurve, TestKey};

/// The data a fixture token timestamps.
const STAMPED: &[u8] = b"signature value";
/// Data other than [`STAMPED`].
const OTHER: &[u8] = b"another signature value";
/// Serial of the fixture TSA certificate.
const TSA_SERIAL: u8 = 9;
/// First validity day of the TSA certificate.
const VALID_FROM: u8 = 1;
/// Day the token is generated.
const GENERATED: u8 = 10;
/// Last validity day of the TSA certificate.
const VALID_TO: u8 = 28;

/// A TSA key on `curve` and its self-issued end-entity certificate.
fn tsa(curve: TestCurve) -> (TestKey, Vec<u8>) {
    let key = TestKey::derive(curve, b"time stamp authority");
    let certificate = testkit::certificate(
        &CertificateSpec {
            serial: TSA_SERIAL,
            subject: "Test Time Stamp Authority",
            issuer: "Test Time Stamp Authority",
            not_before: testkit::day(VALID_FROM),
            not_after: testkit::day(VALID_TO),
            extensions: testkit::timestamping_extensions(),
        },
        &key,
        &key,
    );
    (key, certificate)
}

#[test]
fn a_token_verifies_under_its_own_imprint_algorithm() {
    for (curve, algorithm) in [
        (TestCurve::P256, DigestAlgorithm::Sha256),
        (TestCurve::P384, DigestAlgorithm::Sha384),
        (TestCurve::P256, DigestAlgorithm::Sha384),
    ] {
        let (key, certificate) = tsa(curve);
        let token = testkit::timestamp_token(
            &certificate,
            &key,
            algorithm,
            &algorithm.digest(STAMPED),
            testkit::day(GENERATED),
        );
        let mut asked = None;
        let verified = verify_token(&token, |named| {
            asked = Some(named);
            named.digest(STAMPED)
        })
        .expect("kit token verifies");
        assert_eq!(asked, Some(algorithm));
        assert_eq!(verified.generated_at, testkit::day(GENERATED));
        assert_eq!(verified.signer_certificate.as_der(), certificate.as_slice());
        assert_eq!(verified.embedded_certificates.len(), 1);
        assert_eq!(verified.token, token);
    }
}

#[test]
fn a_token_over_other_data_is_refused() {
    let (key, certificate) = tsa(TestCurve::P256);
    let token = testkit::timestamp_token(
        &certificate,
        &key,
        DigestAlgorithm::Sha256,
        &DigestAlgorithm::Sha256.digest(STAMPED),
        testkit::day(GENERATED),
    );
    assert_eq!(
        verify_token(&token, |named| named.digest(OTHER)),
        Err(TimestampError::ImprintMismatch)
    );
}

#[test]
fn an_imprint_of_the_wrong_length_is_refused() {
    let (key, certificate) = tsa(TestCurve::P384);
    let token = testkit::timestamp_token(
        &certificate,
        &key,
        DigestAlgorithm::Sha384,
        &DigestAlgorithm::Sha256.digest(STAMPED),
        testkit::day(GENERATED),
    );
    assert_eq!(
        verify_token(&token, |named| named.digest(STAMPED)),
        Err(TimestampError::Malformed(
            "messageImprint length differs from its hash algorithm"
        ))
    );
}

#[test]
fn a_token_outside_its_signer_validity_is_refused() {
    /// A day after the TSA certificate expired.
    const AFTER_EXPIRY: u8 = 29;
    let (key, certificate) = tsa(TestCurve::P256);
    let token = testkit::timestamp_token(
        &certificate,
        &key,
        DigestAlgorithm::Sha256,
        &DigestAlgorithm::Sha256.digest(STAMPED),
        testkit::day(AFTER_EXPIRY),
    );
    assert_eq!(
        verify_token(&token, |named| named.digest(STAMPED)),
        Err(TimestampError::NoUsableTsaCertificate)
    );
}

#[test]
fn a_sha_1_imprint_is_refused() {
    let (key, certificate) = tsa(TestCurve::P256);
    let sha1 = testkit::tlv(
        testkit::SEQUENCE,
        &testkit::tlv(
            testkit::OBJECT_IDENTIFIER,
            refineid_cms::oid::known::SHA1.as_bytes(),
        ),
    );
    let imprint = {
        use sha1::Digest as _;
        sha1::Sha1::digest(STAMPED).to_vec()
    };
    let token = testkit::timestamp_token_imprinting(
        &certificate,
        &key,
        &sha1,
        &imprint,
        testkit::day(GENERATED),
        &[],
    );
    assert_eq!(
        verify_token(&token, |algorithm| algorithm.digest(STAMPED)).map(|_token| ()),
        Err(TimestampError::Malformed("imprint algorithm unsupported"))
    );
}
