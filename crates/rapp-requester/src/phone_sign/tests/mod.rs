// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

#[cfg(debug_assertions)]
pub(super) use std::path::{Path, PathBuf};

#[cfg(debug_assertions)]
pub(super) use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(debug_assertions)]
pub(super) use refineid_cms::testkit::{
    CertificateSpec, KEY_USAGE_NON_REPUDIATION, KEY_USAGE_NON_REPUDIATION_UNUSED, TestCurve,
    TestKey, certificate, day, key_usage,
};

#[cfg(debug_assertions)]
pub(super) use refineid_doc_sign::cades::SigningTime;

#[cfg(debug_assertions)]
pub(super) use refineid_doc_sign::document::Format;

#[cfg(debug_assertions)]
pub(super) use refineid_doc_sign::pades::SignatureMetadata;

pub(super) use refineid_doc_sign::remote::PhoneRefusal;

#[cfg(debug_assertions)]
pub(super) use refineid_doc_sign::remote::PhoneSignOptions;

pub(super) use refineid_doc_sign::service::SignErrorKind;

#[cfg(debug_assertions)]
pub(super) use refineid_doc_sign::service::{
    DocumentRequest, SignOutput, SigningBuild, SigningDevice,
};

pub(super) use refineid_rapp::{
    CardKeyProfile, CardOperation, CardOperationResult, CertificateKind, DisplayText, EndpointRole,
    GRANTS_HASH_SIZE, GrantsHash, PAIR_ID_SIZE, PairRecord, PairingState, SignatureAlgorithm,
    X25519_KEY_SIZE,
};

#[cfg(debug_assertions)]
pub(super) use super::sign_with_link;

pub(super) use super::{
    PhoneLink, PhoneSignFailure, SigningSource, choose_source, choose_source_from_record,
    refusal_of_admission, refusal_of_outcome, refusal_of_result, refusal_text, signs_documents,
};

pub(super) use crate::engine::{AdmissionError, OperationOutcome};

pub(super) use crate::ids::PairId;

pub(super) use crate::message::ResultError;

pub(super) use crate::profiles::ProfileName;

pub(super) use crate::store::PairingRecord;

mod part_1;

/// Synthetic pairing identifier bytes for unit tests.
const PAIR_ID: [u8; PAIR_ID_SIZE] = *b"synthetic-pair-1";

/// Synthetic key fill byte for pairing records in unit tests.
const TEST_KEY_BYTE: u8 = 7;

/// Synthetic creation timestamp (epoch ms) for pairing records.
const TEST_CREATED_AT_MS: u64 = 1_760_000_000_000;

#[cfg(debug_assertions)]
const NOT_BEFORE: u8 = 1;

#[cfg(debug_assertions)]
const NOT_AFTER: u8 = 28;

#[cfg(debug_assertions)]
const SIGNER_SERIAL: u8 = 7;

#[cfg(debug_assertions)]
const SIGNING_TIME: SigningTime = SigningTime {
    year: 2026,
    month: 6,
    day: 15,
    hour: 12,
    minute: 0,
    second: 0,
};

#[cfg(debug_assertions)]
const TWO_OPERATIONS: usize = 2;

#[cfg(debug_assertions)]
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(debug_assertions)]
struct TempDir(PathBuf);

#[cfg(debug_assertions)]
impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "refineid-rapp-requester-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).expect("write temp test file");
        path
    }
}

#[cfg(debug_assertions)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(debug_assertions)]
#[derive(Debug, Clone)]
enum MockLinkError {
    Outcome(OperationOutcome),
    Admission(AdmissionError),
    CardAbsent,
}

#[cfg(debug_assertions)]
#[derive(Debug, Clone)]
enum Answer {
    Sign,
    Fail(MockLinkError),
}

#[cfg(debug_assertions)]
struct ScriptedPhone {
    key: TestKey,
    certificate: Vec<u8>,
    answer: Answer,
    seen: Vec<CardOperation>,
}

#[cfg(debug_assertions)]
impl ScriptedPhone {
    fn new(answer: Answer) -> Self {
        let key = TestKey::derive(TestCurve::P384, b"phone-signature");
        let issuer = TestKey::derive(TestCurve::P384, b"phone-signature-issuer");
        let spec = CertificateSpec {
            serial: SIGNER_SERIAL,
            subject: "Test Holder",
            issuer: "Test Signature CA",
            not_before: day(NOT_BEFORE),
            not_after: day(NOT_AFTER),
            extensions: vec![key_usage(
                KEY_USAGE_NON_REPUDIATION_UNUSED,
                KEY_USAGE_NON_REPUDIATION,
            )],
        };
        let certificate = certificate(&spec, &key, &issuer);
        Self {
            key,
            certificate,
            answer,
            seen: Vec::new(),
        }
    }
}

#[cfg(debug_assertions)]
impl PhoneLink for &mut ScriptedPhone {
    type Error = MockLinkError;

    fn run(&mut self, operation: &CardOperation) -> Result<CardOperationResult, Self::Error> {
        self.seen.push(operation.clone());
        match (operation, &self.answer) {
            (CardOperation::ReadCertificate { .. }, _) => {
                Ok(CardOperationResult::Certificate(self.certificate.clone()))
            }
            (_, Answer::Fail(error)) => Err(error.clone()),
            (CardOperation::SignDocument { digest, .. }, Answer::Sign) => Ok(
                CardOperationResult::Signature(self.key.sign_digest_raw(digest)),
            ),
            (CardOperation::BatchSignDocuments { digests, .. }, Answer::Sign) => {
                Ok(CardOperationResult::Signatures(
                    digests
                        .iter()
                        .map(|digest| self.key.sign_digest_raw(digest))
                        .collect(),
                ))
            }
            (_, Answer::Sign) => Err(MockLinkError::Outcome(OperationOutcome::Refused)),
        }
    }

    fn classify_refusal(error: &Self::Error) -> PhoneRefusal {
        match error {
            MockLinkError::Outcome(outcome) => refusal_of_outcome(outcome),
            MockLinkError::Admission(admission) => refusal_of_admission(admission),
            MockLinkError::CardAbsent => PhoneRefusal::CardUnavailable,
        }
    }
}

#[cfg(debug_assertions)]
fn dev_request(format: Format) -> DocumentRequest {
    DocumentRequest {
        format,
        additional_inputs: Vec::new(),
        signing_time: SIGNING_TIME,
        metadata: SignatureMetadata::default(),
        archive: false,
        long_term: false,
        signer_anchors: Vec::new(),
        timestamp_anchors: Vec::new(),
        timestamp_authorities: Vec::new(),
        timestamp_credentials: None,
        build: SigningBuild::Development,
    }
}

#[cfg(debug_assertions)]
fn minimal_pdf() -> Vec<u8> {
    let bodies = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ];
    let mut pdf = Vec::from("%PDF-1.7\n");
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(
            format!("{} 0 obj\n{body}\nendobj\n", index.saturating_add(1)).as_bytes(),
        );
    }
    let xref_at = pdf.len();
    let size = bodies.len().saturating_add(1);
    pdf.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n")
            .as_bytes(),
    );
    pdf
}

#[cfg(debug_assertions)]
fn pdf_option(dir: &TempDir, name: &str) -> PhoneSignOptions {
    PhoneSignOptions {
        input: dir.write(name, &minimal_pdf()),
        output: SignOutput::At(dir.path().join(format!("signed-{name}"))),
        document: dev_request(Format::Pades),
    }
}

#[cfg(debug_assertions)]
fn package_option(dir: &TempDir, names: &[&str]) -> PhoneSignOptions {
    let mut inputs = names
        .iter()
        .map(|name| dir.write(name, name.as_bytes()))
        .collect::<Vec<_>>();
    let input = inputs.remove(0);
    PhoneSignOptions {
        input,
        output: SignOutput::At(dir.path().join(format!("signed-{}.asice", names.len()))),
        document: DocumentRequest {
            additional_inputs: inputs,
            ..dev_request(Format::AsicEXades)
        },
    }
}

#[cfg(debug_assertions)]
fn output_paths(documents: &[PhoneSignOptions]) -> Vec<PathBuf> {
    documents
        .iter()
        .map(|document| document.output.path(None))
        .collect()
}

fn pairing_record(profiles: Vec<ProfileName>) -> PairingRecord {
    let pair_id = PairId::from_array(PAIR_ID);
    let peer_name =
        refineid_rapp::DisplayName::parse("custodian-1".to_owned()).expect("valid display name");
    let core = PairRecord::new(
        pair_id,
        EndpointRole::Requester,
        [TEST_KEY_BYTE; X25519_KEY_SIZE],
        [TEST_KEY_BYTE; X25519_KEY_SIZE],
        [TEST_KEY_BYTE; X25519_KEY_SIZE],
        GrantsHash::from_array([TEST_KEY_BYTE; GRANTS_HASH_SIZE]),
        profiles,
        peer_name,
        TEST_CREATED_AT_MS,
    )
    .expect("valid pair record");
    PairingRecord::new(core, "Synthetic".to_owned()).expect("requester record")
}
