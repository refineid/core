// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Test doubles: a scripted signing backend and minted P-256
//! certificates, so the protocol tests run without hardware.

use std::sync::Mutex;

use crate::backend::{BackendFailure, SignRequest, SigningBackend};
use crate::purpose::{KeyAlgorithm, SignPurpose};

use refineid_cms::{
    signed_data::HashAlgorithm,
    testkit::{self, CertificateSpec, TestCurve, TestKey},
    x509::OwnedCert,
};
use refineid_digest::HashAlg;

#[derive(Clone)]
pub(crate) struct Recorded {
    pub(crate) purpose: SignPurpose,
    pub(crate) hash: HashAlg,
    pub(crate) data: Vec<u8>,
    pub(crate) operation: crate::SignOperation,
    pub(crate) consent_digest: Option<Vec<u8>>,
    pub(crate) signature: Vec<u8>,
}

pub(crate) struct ScriptedBackend {
    chain: Vec<OwnedCert>,
    key: TestKey,
    refusal: Option<BackendFailure>,
    signed: Mutex<Vec<Recorded>>,
}

impl ScriptedBackend {
    pub(crate) fn serving(algorithm: KeyAlgorithm) -> Self {
        const SIGNER_SERIAL: u8 = 1;
        Self::with_serial(algorithm, SIGNER_SERIAL)
    }

    pub(crate) fn with_serial(algorithm: KeyAlgorithm, serial: u8) -> Self {
        const FIRST_DAY: u8 = 1;
        const LAST_DAY: u8 = 20;
        let key = match algorithm {
            KeyAlgorithm::Rsa => TestKey::rsa_2048(),
            KeyAlgorithm::Ecdsa => TestKey::derive(TestCurve::P384, b"scs platform reader"),
        };
        let spec = CertificateSpec {
            serial,
            subject: "scs-test",
            issuer: "scs-test",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: Vec::new(),
        };
        let cert = OwnedCert::from_der(&testkit::certificate(&spec, &key, &key)).expect("fixture");
        Self {
            chain: vec![cert],
            key,
            refusal: None,
            signed: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn mismatched_key() -> Self {
        Self {
            key: TestKey::derive(TestCurve::P384, b"unrelated signer"),
            ..Self::serving(KeyAlgorithm::Ecdsa)
        }
    }

    pub(crate) fn empty() -> Self {
        let mut backend = Self::serving(KeyAlgorithm::Rsa);
        backend.chain.clear();
        backend
    }

    pub(crate) fn refusing(refusal: BackendFailure) -> Self {
        Self {
            refusal: Some(refusal),
            ..Self::serving(KeyAlgorithm::Rsa)
        }
    }

    pub(crate) fn signed(&self) -> Vec<Recorded> {
        self.signed.lock().expect("record").clone()
    }
}

impl SigningBackend for ScriptedBackend {
    fn certificate_chain(&self, _purpose: SignPurpose) -> Vec<OwnedCert> {
        self.chain.clone()
    }

    fn sign<'a>(
        &self,
        request: &'a SignRequest<'a>,
    ) -> Result<crate::VerifiedReply<'a>, BackendFailure> {
        if let Some(refusal) = &self.refusal {
            return Err(refusal.clone());
        }
        assert_eq!(self.chain.first(), Some(request.expected_leaf()));
        let hash = match request.hash() {
            HashAlg::Sha256 => HashAlgorithm::Sha256,
            HashAlg::Sha384 => HashAlgorithm::Sha384,
            HashAlg::Sha512 => HashAlgorithm::Sha512,
            HashAlg::Sha1 => {
                return Err(BackendFailure::SigningUnavailable("unexpected hash".into()));
            }
        };
        let signature = self.key.sign_raw_with(hash, request.message().as_bytes());
        let consent_digest = (request.operation() == crate::SignOperation::CmsPades)
            .then(|| request.effective_digest().as_bytes().to_vec());
        self.signed.lock().expect("record").push(Recorded {
            purpose: request.purpose(),
            hash: request.hash(),
            data: request.message().as_bytes().to_vec(),
            operation: request.operation(),
            consent_digest,
            signature: signature.clone(),
        });
        request.verify(refineid_cms::x509::UnvalidatedSignature::new(&signature))
    }
}

/// Fill octet of the deterministic test signing key.
const TEST_KEY_FILL: u8 = 0x01;

/// Length of a P-256 secret, in bytes.
const SECRET_LENGTH: usize = 32;

/// X.509 version 3, zero-based.
const VERSION_THREE: u8 = 2;

/// The test certificate's serial number.
const SERIAL_ONE: u8 = 1;

/// A minted test certificate and its signing key.
pub(crate) struct TestCertificate {
    /// The DER certificate.
    pub(crate) der: Vec<u8>,
    /// The P-256 signing key.
    pub(crate) key: p256::ecdsa::SigningKey,
}

/// Mint a minimal self-signed P-256 certificate valid across a
/// window that includes every test run.
pub(crate) fn mint_certificate() -> TestCertificate {
    mint_certificate_with(SERIAL_ONE, "200101000000Z", "400101000000Z")
}

/// Mint a minimal self-signed P-256 certificate with `serial`.
pub(crate) fn mint_certificate_serial(serial: u8) -> TestCertificate {
    mint_certificate_with(serial, "200101000000Z", "400101000000Z")
}

/// Mint a minimal self-signed P-256 certificate across the given
/// UTCTime strings.
pub(crate) fn mint_certificate_window(not_before: &str, not_after: &str) -> TestCertificate {
    mint_certificate_with(SERIAL_ONE, not_before, not_after)
}

/// Mint a minimal self-signed P-256 certificate with `serial` across
/// the given UTCTime strings.
fn mint_certificate_with(serial: u8, not_before: &str, not_after: &str) -> TestCertificate {
    use p256::ecdsa::signature::Signer as _;
    let key = p256::ecdsa::SigningKey::from_slice(&[TEST_KEY_FILL; SECRET_LENGTH])
        .expect("fixed test key parses");
    let name = crate::der::sequence(&[&crate::der::set(&[&crate::der::sequence(&[
        &crate::der::oid(refineid_cms::oid::known::COMMON_NAME.as_bytes()).expect("oid"),
        &crate::der::utf8_string(b"scs-test").expect("name"),
    ])
    .expect("attribute")])
    .expect("set")])
    .expect("name");
    let algorithm = crate::der::sequence(&[&crate::der::oid(
        refineid_cms::oid::known::ECDSA_WITH_SHA256.as_bytes(),
    )
    .expect("oid")])
    .expect("algorithm");
    let validity = crate::der::sequence(&[
        &crate::der::tagged(crate::time::UTC_TIME_TAG, not_before.as_bytes()).expect("time"),
        &crate::der::tagged(crate::time::UTC_TIME_TAG, not_after.as_bytes()).expect("time"),
    ])
    .expect("validity");
    let spki = {
        let point = key.verifying_key().to_sec1_point(false);
        let algorithm = crate::der::sequence(&[
            &crate::der::oid(refineid_cms::oid::known::EC_PUBLIC_KEY.as_bytes()).expect("oid"),
            &crate::der::oid(refineid_cms::oid::known::SECP256R1.as_bytes()).expect("oid"),
        ])
        .expect("algorithm");
        let bits = crate::der::bit_string(point.as_bytes()).expect("bits");
        crate::der::sequence(&[&algorithm, &bits]).expect("spki")
    };
    let tbs = crate::der::sequence(&[
        &crate::der::tagged(
            crate::der::TAG_CONTEXT_ZERO,
            &crate::der::integer(VERSION_THREE).expect("version"),
        )
        .expect("explicit version"),
        &crate::der::integer(serial).expect("serial"),
        &algorithm,
        &name,
        &validity,
        &name,
        &spki,
    ])
    .expect("tbs");
    let signature: p256::ecdsa::Signature = key.sign(&tbs);
    let signature_der = signature.to_der();
    let bits = crate::der::bit_string(signature_der.as_bytes()).expect("bits");
    let der = crate::der::sequence(&[&tbs, &algorithm, &bits]).expect("certificate");
    TestCertificate { der, key }
}

/// Mint a compact ES256 JWS over `payload` with `key`.
pub(crate) fn mint_jws(key: &p256::ecdsa::SigningKey, payload: &serde_json::Value) -> String {
    use p256::ecdsa::signature::Signer as _;
    let header = crate::base64::encode_url(br#"{"alg":"ES256"}"#);
    let body = crate::base64::encode_url(&serde_json::to_vec(payload).expect("payload encodes"));
    let signing_input = header + "." + &body;
    let signature: p256::ecdsa::Signature = key.sign(signing_input.as_bytes());
    signing_input + "." + &crate::base64::encode_url(signature.to_bytes().as_slice())
}
