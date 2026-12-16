// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{CertStatus, OcspResponse, OcspVerifyError, VerifiedOcspResponse};

pub(super) use crate::testkit::{
    self, CertificateSpec, OcspSpec, ResponderName, TestCurve, TestKey,
};

pub(super) use refineid_cms::x509::OwnedCert;

mod part_1;

mod part_2;

/// Name of the issuing CA.
const CA: &str = "Test Issuing CA";

/// Name of a CA that did not issue the subject.
const FOREIGN_CA: &str = "Test Foreign CA";

/// Name of the delegated responder.
const RESPONDER: &str = "Test OCSP Responder";

/// Serial of the CA certificate.
const CA_SERIAL: u8 = 1;

/// Serial of the certificate asked about.
const SUBJECT_SERIAL: u8 = 5;

/// Serial of the responder certificate.
const RESPONDER_SERIAL: u8 = 6;

/// First validity day of every certificate.
const VALID_FROM: u8 = 1;

/// Day the response is produced.
const PRODUCED: u8 = 10;

/// Day after `PRODUCED` the response expects to be replaced.
const NEXT_UPDATE: u8 = 11;

/// Last validity day of every certificate.
const VALID_TO: u8 = 28;

/// `Version` v1, INTEGER 0 (RFC 6960 sec.4.2.1).
const OCSP_V1: u8 = 0;

/// Twenty ASCII octets standing for a SHA-1 key hash.
const KEY_HASH_FILLER: &[u8] = b"twenty-octet keyhash";

/// Last validity day of a responder that expires before
/// `PRODUCED`.
const EXPIRED_BEFORE_PRODUCED: u8 = 5;

/// The issuing CA, the certificate asked about, and the keys.
struct Pki {
    /// CA key.
    ca_key: TestKey,
    /// CA certificate.
    ca: OwnedCert,
    /// The certificate asked about.
    subject: OwnedCert,
}

fn spec<'a>(
    serial: u8,
    subject: &'a str,
    issuer: &'a str,
    extensions: Vec<Vec<u8>>,
) -> CertificateSpec<'a> {
    CertificateSpec {
        serial,
        subject,
        issuer,
        not_before: testkit::day(VALID_FROM),
        not_after: testkit::day(VALID_TO),
        extensions,
    }
}

fn pki() -> Pki {
    let ca_key = TestKey::derive(TestCurve::P384, b"ocsp issuing ca");
    let subject_key = TestKey::derive(TestCurve::P256, b"ocsp subject");
    let ca = OwnedCert::from_der(&testkit::certificate(
        &spec(CA_SERIAL, CA, CA, testkit::ca_extensions()),
        &ca_key,
        &ca_key,
    ))
    .expect("CA certificate parses");
    let subject = OwnedCert::from_der(&testkit::certificate(
        &spec(SUBJECT_SERIAL, "Test Subject", CA, Vec::new()),
        &subject_key,
        &ca_key,
    ))
    .expect("subject certificate parses");
    Pki {
        ca_key,
        ca,
        subject,
    }
}

/// A good response about the subject, signed by `key` naming
/// `responder`.
fn response(pki: &Pki, key: &TestKey, responder: ResponderName<'_>) -> Vec<u8> {
    testkit::ocsp_response(&OcspSpec {
        responder_key: key,
        responder,
        issuer: &pki.ca,
        serial: SUBJECT_SERIAL,
        revoked: None,
        produced_at: testkit::day(PRODUCED),
        this_update: testkit::day(PRODUCED),
        next_update: Some(testkit::day(NEXT_UPDATE)),
        embedded: Vec::new(),
        cert_id: crate::testkit::CertIdAlgorithm::Sha1,
        revocation_reason: None,
        response_extensions: Vec::new(),
    })
}

/// Verify `der` with `signer` for the CA of `pki`.
fn verify(pki: &Pki, der: &[u8], signer: &OwnedCert) -> Result<CertStatus, OcspVerifyError> {
    let parsed = OcspResponse::parse(der).expect("kit response parses");
    let basic = parsed.basic.expect("successful response");
    let verified = VerifiedOcspResponse::verify(&basic, signer.view(), pki.ca.view())?;
    Ok(verified
        .response_for(pki.subject.view())
        .expect("the response is about the subject")
        .status)
}

/// A responder certificate issued by `issuer_key` under the name
/// `issuer`, with `extensions`.
fn responder(
    key: &TestKey,
    issuer: &str,
    issuer_key: &TestKey,
    extensions: Vec<Vec<u8>>,
) -> OwnedCert {
    OwnedCert::from_der(&testkit::certificate(
        &spec(RESPONDER_SERIAL, RESPONDER, issuer, extensions),
        key,
        issuer_key,
    ))
    .expect("responder certificate parses")
}

/// A responder certificate valid from `from` to `to`.
fn responder_valid(
    key: &TestKey,
    issuer_key: &TestKey,
    extensions: Vec<Vec<u8>>,
    from: u8,
    to: u8,
) -> OwnedCert {
    OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: RESPONDER_SERIAL,
            subject: RESPONDER,
            issuer: CA,
            not_before: testkit::day(from),
            not_after: testkit::day(to),
            extensions,
        },
        key,
        issuer_key,
    ))
    .expect("responder certificate parses")
}
