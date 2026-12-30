// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    ContainedFiles, DocumentName, DocumentRequest, MAX_DOCUMENT_NAME_BYTES, PhoneCertificateError,
    PhoneRefusal, PhoneSignOptions, PhoneSignatureCertificate, PhoneSigningBatch, RemoteKeyProfile,
    RemoteSignatureAlgorithm, RemoteSigner, SignErrorKind, SignOutput, UnvalidatedPhoneCertificate,
    UnvalidatedPhoneSignature, prepare_document, sign_on_phone,
};

pub(super) use crate::cades::SigningTime;

pub(super) use crate::document::{self, Format};

pub(super) use crate::material::MaterialError;

pub(super) use crate::pades::SignatureMetadata;

#[cfg(debug_assertions)]
pub(super) use crate::service::BaselineLevel;

pub(super) use crate::service::{MaterialPath, SigningBuild, SigningDevice};

pub(super) use crate::signed_name::PendingSignedName;

pub(super) use std::path::PathBuf;

pub(super) use crate::test_util::{TempDir, TestResult, check, check_true};

pub(super) use crate::testkit::{
    CertificateSpec, KEY_USAGE_DIGITAL_SIGNATURE, KEY_USAGE_DIGITAL_SIGNATURE_UNUSED,
    KEY_USAGE_NON_REPUDIATION, KEY_USAGE_NON_REPUDIATION_UNUSED, TestCurve, TestKey, certificate,
    day, key_usage, minimal_pdf,
};

pub(super) use crate::verification::{DocumentFile, SignatureOutcome, TrustAnchors, verify};

pub(super) use refineid_digest::{SHA256_LEN, SHA384_LEN};

mod part_1;

mod part_2;

/// First day of the fixture certificates' validity.
const NOT_BEFORE: u8 = 1;

/// Last day of the fixture certificates' validity.
const NOT_AFTER: u8 = 28;

/// The day the finished documents are verified.
const VERIFIED_ON: u8 = 15;

/// Serial of the phone's signature certificate.
const SIGNER_SERIAL: u8 = 7;

/// The claimed signing time's year, inside the validity month.
const SIGNING_YEAR: u16 = 2026;

/// Its month.
const SIGNING_MONTH: u8 = 6;

/// Its hour.
const SIGNING_HOUR: u8 = 12;

/// Documents in the PDF batch.
const BATCH_SIZE: usize = 3;

/// The claimed signing time of the `index`th document: one second
/// apart, so no two documents of a batch sign the same octets.
fn signing_time(index: usize) -> SigningTime {
    SigningTime {
        year: SIGNING_YEAR,
        month: SIGNING_MONTH,
        day: VERIFIED_ON,
        hour: SIGNING_HOUR,
        minute: 0,
        second: u8::try_from(index).unwrap_or(u8::MAX),
    }
}

/// A level-B request for `format`, which only a development build
/// signs.
fn request(format: Format, index: usize) -> DocumentRequest {
    DocumentRequest {
        format,
        additional_inputs: Vec::new(),
        signing_time: signing_time(index),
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

/// What the scripted phone answers to `sign`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Signs every digest, in order.
    Sign,
    /// Signs every digest and returns them in reverse order.
    Reverse,
    /// Signs every digest and drops the last signature.
    DropLast,
    /// Signs a digest of other octets for every document.
    OtherDigest,
    /// Refuses with this.
    Refuse(PhoneRefusal),
}

/// One batch the phone was asked to sign, as the phone saw it.
struct SeenBatch {
    key_profile: RemoteKeyProfile,
    algorithm: RemoteSignatureAlgorithm,
    names: Vec<String>,
    contained_files: Vec<Option<Vec<String>>>,
    digests: Vec<Vec<u8>>,
}

/// A paired phone whose card holds `key`, certified by
/// `certificate`, answering as `answer` says.
struct ScriptedPhone {
    key: TestKey,
    certificate: Vec<u8>,
    answer: Answer,
    batches: Vec<SeenBatch>,
}

impl ScriptedPhone {
    /// A phone whose certificate carries `usage` with `unused` bits.
    fn with_usage(key: TestKey, unused: u8, usage: u8, answer: Answer) -> Self {
        let issuer = TestKey::derive(TestCurve::P384, b"phone-signature-issuer");
        let spec = CertificateSpec {
            serial: SIGNER_SERIAL,
            subject: "Test Holder",
            issuer: "Test Signature CA",
            not_before: day(NOT_BEFORE),
            not_after: day(NOT_AFTER),
            extensions: vec![key_usage(unused, usage)],
        };
        let certificate = certificate(&spec, &key, &issuer);
        Self {
            key,
            certificate,
            answer,
            batches: Vec::new(),
        }
    }

    /// A phone with a qualified-signature certificate.
    fn qualified(key: TestKey, answer: Answer) -> Self {
        Self::with_usage(
            key,
            KEY_USAGE_NON_REPUDIATION_UNUSED,
            KEY_USAGE_NON_REPUDIATION,
            answer,
        )
    }

    /// An ECDSA P-384 phone, the newer card's qualified key.
    fn p384(answer: Answer) -> Self {
        Self::qualified(TestKey::derive(TestCurve::P384, b"phone-signature"), answer)
    }
}

impl RemoteSigner for ScriptedPhone {
    fn signature_certificate(&mut self) -> Result<UnvalidatedPhoneCertificate, PhoneRefusal> {
        Ok(UnvalidatedPhoneCertificate::from_der(
            self.certificate.clone(),
        ))
    }

    fn sign(
        &mut self,
        batch: &PhoneSigningBatch,
    ) -> Result<Vec<UnvalidatedPhoneSignature>, PhoneRefusal> {
        self.batches.push(SeenBatch {
            key_profile: batch.key_profile(),
            algorithm: batch.algorithm(),
            names: batch
                .documents()
                .iter()
                .map(|document| document.name().as_str().to_owned())
                .collect(),
            contained_files: batch
                .documents()
                .iter()
                .map(|document| {
                    document
                        .contained_files()
                        .map(|files| files.names().to_vec())
                })
                .collect(),
            digests: batch
                .documents()
                .iter()
                .map(|document| document.digest().to_vec())
                .collect(),
        });
        let other = self.key.hash().digest(b"a document the holder never named");
        let mut signatures: Vec<UnvalidatedPhoneSignature> = batch
            .documents()
            .iter()
            .map(|document| {
                let digest = match self.answer {
                    Answer::OtherDigest => other.as_slice(),
                    Answer::Sign | Answer::Reverse | Answer::DropLast | Answer::Refuse(_) => {
                        document.digest()
                    }
                };
                UnvalidatedPhoneSignature::from_bytes(self.key.sign_digest_raw(digest))
            })
            .collect();
        match self.answer {
            Answer::Refuse(refusal) => return Err(refusal),
            Answer::Reverse => signatures.reverse(),
            Answer::DropLast => {
                signatures.pop();
            }
            Answer::Sign | Answer::OtherDigest => {}
        }
        Ok(signatures)
    }
}

/// Verify `path` with the crate's verifier and require one judged
/// signature, intact and valid.
fn require_verified(path: &std::path::Path) -> TestResult {
    let bytes = std::fs::read(path)?;
    let report = verify(
        &DocumentFile::from_file(std::io::Cursor::new(bytes))?,
        &TrustAnchors::new(Vec::new()),
        day(VERIFIED_ON),
    )?;
    check(&report.rows().len(), &1, "one signature")?;
    let Some(row) = report.rows().first() else {
        return Err("no row".into());
    };
    let SignatureOutcome::Judged(judged) = row.outcome() else {
        return Err(format!("{}: signature not judged", path.display()).into());
    };
    check_true(judged.cryptographic_signature_valid(), "signature verifies")?;
    check_true(judged.document_intact(), "document intact")
}

/// One document of `format` from `name` holding `content`.
fn one(
    dir: &TempDir,
    format: Format,
    name: &str,
    content: &[u8],
    index: usize,
) -> Result<PhoneSignOptions, Box<dyn core::error::Error>> {
    let input = dir.write(name, content)?;
    Ok(PhoneSignOptions {
        output: SignOutput::At(dir.path().join(format!("signed-{name}"))),
        input,
        document: request(format, index),
    })
}

/// The outputs `documents` name.
fn outputs(documents: &[PhoneSignOptions]) -> Vec<PathBuf> {
    documents
        .iter()
        .map(|document| document.output.path(None))
        .collect()
}

/// `BATCH_SIZE` PDFs, each distinct.
fn pdf_batch(dir: &TempDir) -> Result<Vec<PhoneSignOptions>, Box<dyn core::error::Error>> {
    (0..BATCH_SIZE)
        .map(|index| {
            one(
                dir,
                Format::Pades,
                &format!("invoice-{index}.pdf"),
                &minimal_pdf(),
                index,
            )
        })
        .collect()
}

/// An LTA request for a PDF whose only signer anchor is unrelated
/// to the phone's issuer, which names no CA Issuers address: the
/// long-term material cannot be collected. Two authorities, so a
/// refused timestamp is not retried.
fn unreachable_lta(build: SigningBuild) -> DocumentRequest {
    const DVV_ROOT_CA_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/dvv-gov-root-ca-g3-rsa.der"
    );
    let anchor = std::fs::read(DVV_ROOT_CA_PATH).expect("read DVV root CA fixture");
    DocumentRequest {
        archive: true,
        long_term: true,
        signer_anchors: vec![anchor.clone()],
        timestamp_anchors: vec![anchor],
        timestamp_authorities: vec![
            "https://tsa.invalid/first".to_owned(),
            "https://tsa.invalid/second".to_owned(),
        ],
        build,
        ..request(Format::Pades, 0)
    }
}

/// How many files in `dir` are signed outputs, under any name.
fn signed_files(dir: &TempDir) -> Result<usize, Box<dyn core::error::Error>> {
    let mut count = 0_usize;
    for entry in std::fs::read_dir(dir.path())? {
        if entry?.file_name().to_string_lossy().starts_with("signed-") {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

/// Require that none of `paths` exists.
fn require_nothing_written(paths: &[PathBuf]) -> TestResult {
    check_true(
        paths.iter().all(|path| !path.exists()),
        "nothing is written",
    )
}
