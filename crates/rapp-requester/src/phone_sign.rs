// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Document signing with the paired phone's card over RAPP.
//!
//! The phone shows the document names and takes PIN 2 on its own screen; this
//! computer sends digests and receives signatures, and never asks for, holds,
//! or sends a PIN. `refineid_doc_sign::remote` builds, checks, and finishes the
//! documents; this module carries its two calls over a paired phone link:
//! `read_certificate` with kind `signature`, then `sign_document` for one
//! document (with the files of a package as `contained_files`), or
//! `batch_sign_documents` for several single documents (RAPP v26.11.8 section
//! 9.3).
//!
//! A card in a reader attached to this computer outranks the phone:
//! [`choose_source`] picks the phone only when no reader holds a card.

use refineid_doc_sign::remote::{
    PhoneDocumentOutcome, PhoneRefusal, PhoneSignOptions, PhoneSigningBatch, RemoteSigner,
    UnvalidatedPhoneCertificate, UnvalidatedPhoneSignature, sign_on_phone,
};
use refineid_doc_sign::service::SignErrorKind;
use refineid_rapp::DisplayText;

use crate::bridge::{card_key_profile, signature_algorithm};
use crate::engine::{AdmissionError, OperationOutcome};
use crate::ids::PairId;
use crate::message::ResultError;
use crate::operations::{CardOperation, CardOperationResult, CertificateKind, ContainedFiles};
use crate::profiles::ProfileName;
use crate::store::PairingRecord;

/// Where a document signing runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningSource {
    /// A card in a reader attached to this computer, or no source at all:
    /// the reader path reports what is missing.
    Reader,
    /// The card on the paired phone.
    Phone(PairId),
}

/// Whether `record` is a pairing that can sign documents: it serves and has
/// been granted the document-signing profile.
#[must_use]
pub fn signs_documents(record: &PairingRecord) -> bool {
    record.serves()
        && record
            .granted_profiles()
            .contains(&ProfileName::DocumentSigning)
}

/// Chooses the source for a signing: a local reader while any reader holds a
/// card, else `signing_phone` (which the caller has already verified grants
/// document signing), else the reader path.
#[must_use]
pub const fn choose_source(card_in_reader: bool, signing_phone: Option<PairId>) -> SigningSource {
    match (card_in_reader, signing_phone) {
        (false, Some(pair_id)) => SigningSource::Phone(pair_id),
        (true, _) | (false, None) => SigningSource::Reader,
    }
}

/// Chooses the source for a signing from a local-card presence flag and an
/// optional [`PairingRecord`].
#[must_use]
pub fn choose_source_from_record(
    card_in_reader: bool,
    phone: Option<&PairingRecord>,
) -> SigningSource {
    let signing_phone = phone
        .filter(|record| signs_documents(record))
        .map(PairingRecord::pair_id);
    choose_source(card_in_reader, signing_phone)
}

/// One RAPP operation transport against the paired phone.
///
/// Platform crates (`unix`, `windows`) implement this over their own session
/// lifecycle (Unix daemon/file-store `RemoteReader` or Windows DPAPI
/// `ProtectedPairingStore` + stream dialer), keeping all RAPP signing batch
/// translation, certificate/signature unpacking, and refusal classification
/// shared here.
pub trait PhoneLink {
    /// Platform-specific error returned when no RAPP result arrives.
    type Error;

    /// Runs `operation` against the paired phone and returns the phone's
    /// completed result.
    ///
    /// # Errors
    /// Returns [`Self::Error`] when no completed result arrives.
    fn run(&mut self, operation: &CardOperation) -> Result<CardOperationResult, Self::Error>;

    /// Maps a platform link error onto the closed [`PhoneRefusal`] set.
    fn classify_refusal(error: &Self::Error) -> PhoneRefusal;
}

/// [`RemoteSigner`] adapter over any [`PhoneLink`], retaining the underlying
/// link error from the last refusal so callers can surface platform-specific
/// guidance alongside [`SignErrorKind`].
#[derive(Debug)]
pub struct PhoneSigner<Link: PhoneLink> {
    /// The paired-phone operation link.
    link: Link,
    /// Underlying error from the most recent failed operation, if any.
    cause: Option<Link::Error>,
}

impl<Link: PhoneLink> PhoneSigner<Link> {
    /// Wraps `link` as a [`RemoteSigner`].
    #[must_use]
    pub const fn new(link: Link) -> Self {
        Self { link, cause: None }
    }

    /// Takes the underlying link error recorded by the last failed operation.
    pub fn take_cause(&mut self) -> Option<Link::Error> {
        self.cause.take()
    }

    /// Unwraps the inner link.
    #[must_use]
    pub fn into_link(self) -> Link {
        self.link
    }

    /// Runs `operation`, recording any link error as the cause and mapping it
    /// to [`PhoneRefusal`].
    fn run(&mut self, operation: &CardOperation) -> Result<CardOperationResult, PhoneRefusal> {
        self.link.run(operation).map_err(|error| {
            let refusal = Link::classify_refusal(&error);
            self.cause = Some(error);
            refusal
        })
    }
}

impl<Link: PhoneLink> RemoteSigner for PhoneSigner<Link> {
    fn signature_certificate(&mut self) -> Result<UnvalidatedPhoneCertificate, PhoneRefusal> {
        match self.run(&CardOperation::ReadCertificate {
            kind: CertificateKind::Signature,
        })? {
            CardOperationResult::Certificate(der) => Ok(UnvalidatedPhoneCertificate::from_der(der)),
            CardOperationResult::Inspection(_)
            | CardOperationResult::Identity(_)
            | CardOperationResult::Signature(_)
            | CardOperationResult::Signatures(_) => Err(PhoneRefusal::PhoneFailed),
        }
    }

    fn sign(
        &mut self,
        batch: &PhoneSigningBatch,
    ) -> Result<Vec<UnvalidatedPhoneSignature>, PhoneRefusal> {
        let several = batch.documents().len() > 1;
        let operation = operation_for(batch).ok_or(PhoneRefusal::PhoneFailed)?;
        match (several, self.run(&operation)?) {
            (false, CardOperationResult::Signature(signature)) => {
                Ok(vec![UnvalidatedPhoneSignature::from_bytes(signature)])
            }
            (true, CardOperationResult::Signatures(signatures)) => Ok(signatures
                .into_iter()
                .map(UnvalidatedPhoneSignature::from_bytes)
                .collect()),
            (
                _,
                CardOperationResult::Inspection(_)
                | CardOperationResult::Identity(_)
                | CardOperationResult::Certificate(_)
                | CardOperationResult::Signature(_)
                | CardOperationResult::Signatures(_),
            ) => Err(PhoneRefusal::PhoneFailed),
        }
    }
}

/// A signing on the phone that wrote nothing, carrying the signing flow's
/// refusal and, when the phone link failed, the link's underlying error.
#[derive(Debug)]
pub struct PhoneSignFailure<E> {
    /// What the signing flow refused.
    pub kind: SignErrorKind,
    /// Underlying link error behind a phone refusal, when present.
    pub cause: Option<Box<E>>,
}

impl<E> PhoneSignFailure<E> {
    /// Whether the failure is a Signature PIN 2 retry-floor refusal.
    #[must_use]
    pub const fn is_retry_floor(&self) -> bool {
        matches!(self.kind, SignErrorKind::Phone(PhoneRefusal::RetryFloor))
    }

    /// Formats a user-facing refusal message.
    ///
    /// When [`Self::kind`] is [`SignErrorKind::Phone`] and [`Self::cause`] is
    /// present, `cause_override` can supply platform-specific wording (such as
    /// pairing-store or card-absent guidance); returning `None` falls back to
    /// [`refusal_text`].
    #[must_use]
    pub fn format_message(&self, cause_override: impl FnOnce(&E) -> Option<String>) -> String {
        match &self.kind {
            SignErrorKind::Phone(refusal) => self
                .cause
                .as_deref()
                .and_then(cause_override)
                .unwrap_or_else(|| refusal_text(*refusal).to_owned()),
            SignErrorKind::PhoneCertificate(_) => {
                "the certificate on the phone's card cannot be used for signing".to_owned()
            }
            SignErrorKind::PhoneSignatureCount { .. } => {
                refusal_text(PhoneRefusal::PhoneFailed).to_owned()
            }
            SignErrorKind::PhoneSignatureInvalid { .. } => {
                "the signature from the phone did not match the card's certificate; \
                 nothing was written"
                    .to_owned()
            }
            kind => format!("{kind}"),
        }
    }
}

/// Signs `documents` over `link`: one certificate read, then every document in
/// one RAPP request so the holder enters PIN 2 once on the phone.
///
/// # Errors
/// Returns [`PhoneSignFailure`] when nothing was written; once the phone's
/// signatures verify, each document's own outcome sits at its position.
pub fn sign_with_link<Link: PhoneLink>(
    link: Link,
    documents: Vec<PhoneSignOptions>,
) -> Result<Vec<PhoneDocumentOutcome>, PhoneSignFailure<Link::Error>> {
    let mut signer = PhoneSigner::new(link);
    sign_on_phone(&mut signer, documents).map_err(|kind| PhoneSignFailure {
        kind,
        cause: signer.take_cause().map(Box::new),
    })
}

/// Builds the RAPP operation that signs `batch`:
/// - `sign_document` for one document, carrying a package's files as
///   `contained_files` in container order;
/// - `batch_sign_documents` for several single documents, carrying the batch's
///   key profile, algorithm, names, and digests unchanged and in order.
///
/// Returns `None` for an empty batch, for a package among several documents
/// (which RAPP v26.11.8 section 9.3 does not carry), or when a document name
/// or contained-file list fails RAPP display-text validation.
#[must_use]
pub fn operation_for(batch: &PhoneSigningBatch) -> Option<CardOperation> {
    let key_profile = card_key_profile(batch.key_profile());
    let algorithm = signature_algorithm(batch.algorithm());
    match batch.documents() {
        [] => None,
        [document] => {
            let document_name =
                DisplayText::reconstruct(document.name().as_str().to_owned()).ok()?;
            let contained_files = document
                .contained_files()
                .map(|files| ContainedFiles::reconstruct(files.names().to_vec()))
                .transpose()
                .ok()?;
            Some(CardOperation::SignDocument {
                document_name,
                contained_files,
                key_profile,
                algorithm,
                digest: document.digest().to_vec(),
            })
        }
        documents
            if documents
                .iter()
                .any(|document| document.contained_files().is_some()) =>
        {
            None
        }
        documents => {
            let document_names = documents
                .iter()
                .map(|document| DisplayText::reconstruct(document.name().as_str().to_owned()))
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            Some(CardOperation::BatchSignDocuments {
                document_names,
                key_profile,
                algorithm,
                digests: documents
                    .iter()
                    .map(|document| document.digest().to_vec())
                    .collect(),
            })
        }
    }
}

/// Maps a RAPP section 10.3 [`ResultError`] onto [`PhoneRefusal`].
#[must_use]
pub const fn refusal_of_result(error: ResultError) -> PhoneRefusal {
    match error {
        ResultError::UserCancelled => PhoneRefusal::Declined,
        ResultError::OperationExpired => PhoneRefusal::Expired,
        ResultError::CardError => PhoneRefusal::CardUnavailable,
        ResultError::RetryFloor => PhoneRefusal::RetryFloor,
        ResultError::Unauthorized => PhoneRefusal::NotGranted,
        ResultError::UnsupportedParameter => PhoneRefusal::Unsupported,
        ResultError::OperationFailed
        | ResultError::Busy
        | ResultError::DuplicateOperation
        | ResultError::InvalidLifetime => PhoneRefusal::PhoneFailed,
    }
}

/// Maps a requester-engine [`OperationOutcome`] onto [`PhoneRefusal`].
#[must_use]
pub const fn refusal_of_outcome(outcome: &OperationOutcome) -> PhoneRefusal {
    match outcome {
        OperationOutcome::Rejected(result) | OperationOutcome::Cancelled(result) => {
            refusal_of_result(*result)
        }
        OperationOutcome::Lost => PhoneRefusal::Unreachable,
        OperationOutcome::Refused | OperationOutcome::Completed(_) => PhoneRefusal::PhoneFailed,
    }
}

/// Maps a requester-engine [`AdmissionError`] onto [`PhoneRefusal`].
#[must_use]
pub const fn refusal_of_admission(error: &AdmissionError) -> PhoneRefusal {
    match error {
        AdmissionError::ProfileNotGranted => PhoneRefusal::NotGranted,
        AdmissionError::SessionNotHealthy
        | AdmissionError::RandomUnavailable
        | AdmissionError::Operation(_)
        | AdmissionError::Engine(_) => PhoneRefusal::PhoneFailed,
    }
}

/// Canonical user-facing wording for a [`PhoneRefusal`].
#[must_use]
pub const fn refusal_text(refusal: PhoneRefusal) -> &'static str {
    match refusal {
        PhoneRefusal::Declined => "the signature request was declined on the paired phone",
        PhoneRefusal::Expired => "the request was not approved on the phone in time",
        PhoneRefusal::CardUnavailable => "the card's answer was lost; nothing was written",
        PhoneRefusal::RetryFloor => "RefineID does not use the last Signature PIN 2 attempt",
        PhoneRefusal::NotGranted | PhoneRefusal::Unsupported => {
            "the phone cannot make this kind of signature"
        }
        PhoneRefusal::PhoneFailed => "the phone did not return a signature; nothing was written",
        PhoneRefusal::Unreachable => "the paired phone did not respond",
    }
}

#[cfg(test)]
mod tests {
    #[cfg(debug_assertions)]
    use std::path::{Path, PathBuf};
    #[cfg(debug_assertions)]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(debug_assertions)]
    use refineid_cms::testkit::{
        CertificateSpec, KEY_USAGE_NON_REPUDIATION, KEY_USAGE_NON_REPUDIATION_UNUSED, TestCurve,
        TestKey, certificate, day, key_usage,
    };
    #[cfg(debug_assertions)]
    use refineid_doc_sign::cades::SigningTime;
    #[cfg(debug_assertions)]
    use refineid_doc_sign::document::Format;
    #[cfg(debug_assertions)]
    use refineid_doc_sign::pades::SignatureMetadata;
    use refineid_doc_sign::remote::PhoneRefusal;
    #[cfg(debug_assertions)]
    use refineid_doc_sign::remote::PhoneSignOptions;
    use refineid_doc_sign::service::SignErrorKind;
    #[cfg(debug_assertions)]
    use refineid_doc_sign::service::{DocumentRequest, SignOutput, SigningBuild, SigningDevice};
    use refineid_rapp::{
        CardKeyProfile, CardOperation, CardOperationResult, CertificateKind, DisplayText,
        EndpointRole, GRANTS_HASH_SIZE, GrantsHash, PAIR_ID_SIZE, PairRecord, PairingState,
        SignatureAlgorithm, X25519_KEY_SIZE,
    };

    #[cfg(debug_assertions)]
    use super::sign_with_link;
    use super::{
        PhoneLink, PhoneSignFailure, SigningSource, choose_source, choose_source_from_record,
        refusal_of_admission, refusal_of_outcome, refusal_of_result, refusal_text, signs_documents,
    };
    use crate::engine::{AdmissionError, OperationOutcome};
    use crate::ids::PairId;
    use crate::message::ResultError;
    use crate::profiles::ProfileName;
    use crate::store::PairingRecord;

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

    fn pairing_record(forgotten: bool, profiles: Vec<ProfileName>) -> PairingRecord {
        let pair_id = PairId::from_array(PAIR_ID);
        let peer_name = refineid_rapp::DisplayName::parse("custodian-1".to_owned())
            .expect("valid display name");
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
        let record = PairingRecord::new(core, "Synthetic".to_owned()).expect("requester record");
        if forgotten {
            record.forgotten(TEST_CREATED_AT_MS)
        } else {
            record
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn single_document_reads_certificate_then_sends_sign_document() {
        let dir = TempDir::new("one");
        let documents = vec![pdf_option(&dir, "report.pdf")];
        let written = output_paths(&documents);
        let mut phone = ScriptedPhone::new(Answer::Sign);

        let outcomes = sign_with_link(&mut phone, documents).expect("single document signed");
        assert_eq!(outcomes.len(), 1);
        let report = outcomes[0].as_ref().expect("document outcome ok");
        assert_eq!(report.device, SigningDevice::PairedPhone);
        assert!(written.iter().all(|path| path.exists()));
        assert_eq!(phone.seen.len(), TWO_OPERATIONS);
        assert!(matches!(
            phone.seen.first(),
            Some(CardOperation::ReadCertificate {
                kind: CertificateKind::Signature
            })
        ));
        let expected_name = DisplayText::reconstruct("report.pdf".to_owned()).expect("name");
        assert!(matches!(
            phone.seen.get(1),
            Some(CardOperation::SignDocument {
                document_name,
                contained_files: None,
                key_profile: CardKeyProfile::EcdsaP384,
                algorithm: SignatureAlgorithm::EcdsaSha384,
                ..
            }) if document_name == &expected_name
        ));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn multiple_documents_send_one_batch_sign_documents() {
        let dir = TempDir::new("batch");
        let names = ["first.pdf", "second.pdf", "third.pdf"];
        let documents = names
            .iter()
            .map(|name| pdf_option(&dir, name))
            .collect::<Vec<_>>();
        let written = output_paths(&documents);
        let mut phone = ScriptedPhone::new(Answer::Sign);

        let outcomes = sign_with_link(&mut phone, documents).expect("batch signed");
        assert!(outcomes.iter().all(Result::is_ok));
        assert!(written.iter().all(|path| path.exists()));
        assert_eq!(phone.seen.len(), TWO_OPERATIONS);
        let expected_names = names
            .iter()
            .map(|name| DisplayText::reconstruct((*name).to_owned()).expect("name"))
            .collect::<Vec<_>>();
        let Some(CardOperation::BatchSignDocuments {
            document_names,
            digests,
            ..
        }) = phone.seen.get(1)
        else {
            std::panic::panic_any("expected batch_sign_documents".to_owned());
        };
        assert_eq!(document_names, &expected_names);
        assert_eq!(digests.len(), names.len());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn package_sends_sign_document_with_contained_files_in_order() {
        let dir = TempDir::new("package");
        let names = ["minutes.txt", "budget.csv", "appendix.pdf"];
        let documents = vec![package_option(&dir, &names)];
        let written = output_paths(&documents);
        let mut phone = ScriptedPhone::new(Answer::Sign);

        let outcomes = sign_with_link(&mut phone, documents).expect("package signed");
        assert!(outcomes.iter().all(Result::is_ok));
        assert!(written.iter().all(|path| path.exists()));
        assert_eq!(phone.seen.len(), TWO_OPERATIONS);
        let Some(CardOperation::SignDocument {
            contained_files: Some(files),
            ..
        }) = phone.seen.get(1)
        else {
            std::panic::panic_any("expected sign_document with contained_files".to_owned());
        };
        let expected = names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        assert_eq!(files.names(), expected.as_slice());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn package_in_multi_document_batch_never_reaches_phone() {
        let dir = TempDir::new("package-batch");
        let documents = vec![
            pdf_option(&dir, "report.pdf"),
            package_option(&dir, &["minutes.txt", "budget.csv"]),
        ];
        let written = output_paths(&documents);
        let mut phone = ScriptedPhone::new(Answer::Sign);

        let failure = sign_with_link(&mut phone, documents).expect_err("package in batch refused");
        assert!(matches!(failure.kind, SignErrorKind::PackageInBatch));
        assert!(phone.seen.is_empty());
        assert!(!written.iter().any(|path| path.exists()));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn declined_signing_writes_nothing_and_keeps_cause() {
        let dir = TempDir::new("declined");
        let documents = vec![pdf_option(&dir, "report.pdf")];
        let written = output_paths(&documents);
        let mut phone = ScriptedPhone::new(Answer::Fail(MockLinkError::Outcome(
            OperationOutcome::Rejected(ResultError::UserCancelled),
        )));

        let failure = sign_with_link(&mut phone, documents).expect_err("declined must fail");
        assert!(matches!(
            failure.kind,
            SignErrorKind::Phone(PhoneRefusal::Declined)
        ));
        assert!(!failure.is_retry_floor());
        assert!(failure.cause.is_some());
        assert_eq!(
            failure.format_message(|_| None),
            refusal_text(PhoneRefusal::Declined)
        );
        assert!(!written.iter().any(|path| path.exists()));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn admission_and_card_absent_failures_map_and_preserve_cause() {
        let dir = TempDir::new("card-absent");
        let documents = vec![pdf_option(&dir, "report.pdf")];
        let mut absent = ScriptedPhone::new(Answer::Fail(MockLinkError::CardAbsent));
        let failure = sign_with_link(&mut absent, documents).expect_err("absent card must fail");
        assert!(matches!(
            failure.kind,
            SignErrorKind::Phone(PhoneRefusal::CardUnavailable)
        ));
        assert!(matches!(
            failure.cause.as_deref(),
            Some(MockLinkError::CardAbsent)
        ));

        let documents = vec![pdf_option(&dir, "report2.pdf")];
        let mut denied = ScriptedPhone::new(Answer::Fail(MockLinkError::Admission(
            AdmissionError::ProfileNotGranted,
        )));
        let failure = sign_with_link(&mut denied, documents).expect_err("ungranted must fail");
        assert!(matches!(
            failure.kind,
            SignErrorKind::Phone(PhoneRefusal::NotGranted)
        ));
        assert!(matches!(
            failure.cause.as_deref(),
            Some(MockLinkError::Admission(AdmissionError::ProfileNotGranted))
        ));
    }

    #[test]
    fn rapp_errors_classify_onto_phone_refusals() {
        for (result_error, expected) in [
            (ResultError::UserCancelled, PhoneRefusal::Declined),
            (ResultError::OperationExpired, PhoneRefusal::Expired),
            (ResultError::CardError, PhoneRefusal::CardUnavailable),
            (ResultError::RetryFloor, PhoneRefusal::RetryFloor),
            (ResultError::Unauthorized, PhoneRefusal::NotGranted),
            (ResultError::UnsupportedParameter, PhoneRefusal::Unsupported),
            (ResultError::OperationFailed, PhoneRefusal::PhoneFailed),
            (ResultError::Busy, PhoneRefusal::PhoneFailed),
            (ResultError::DuplicateOperation, PhoneRefusal::PhoneFailed),
            (ResultError::InvalidLifetime, PhoneRefusal::PhoneFailed),
        ] {
            assert_eq!(refusal_of_result(result_error), expected);
            assert_eq!(
                refusal_of_outcome(&OperationOutcome::Rejected(result_error)),
                expected
            );
            assert_eq!(
                refusal_of_outcome(&OperationOutcome::Cancelled(result_error)),
                expected
            );
        }
        assert_eq!(
            refusal_of_outcome(&OperationOutcome::Lost),
            PhoneRefusal::Unreachable
        );
        assert_eq!(
            refusal_of_outcome(&OperationOutcome::Refused),
            PhoneRefusal::PhoneFailed
        );
        assert_eq!(
            refusal_of_admission(&AdmissionError::ProfileNotGranted),
            PhoneRefusal::NotGranted
        );
        assert_eq!(
            refusal_of_admission(&AdmissionError::SessionNotHealthy),
            PhoneRefusal::PhoneFailed
        );
    }

    #[test]
    fn retry_floor_failure_reports_is_retry_floor_and_canonical_wording() {
        let floor = PhoneSignFailure::<&'static str> {
            kind: SignErrorKind::Phone(PhoneRefusal::RetryFloor),
            cause: None,
        };
        assert!(floor.is_retry_floor());
        assert_eq!(
            floor.format_message(|_| None),
            refusal_text(PhoneRefusal::RetryFloor)
        );

        let overridden = PhoneSignFailure::<&'static str> {
            kind: SignErrorKind::Phone(PhoneRefusal::CardUnavailable),
            cause: Some(Box::new("custom reader guidance")),
        };
        assert_eq!(
            overridden.format_message(|cause| Some((*cause).to_owned())),
            "custom reader guidance"
        );
    }

    #[test]
    fn local_reader_outranks_paired_phone_and_requires_signing_grant() {
        let pair_id = PairId::from_array(PAIR_ID);
        assert_eq!(choose_source(true, Some(pair_id)), SigningSource::Reader);
        assert_eq!(
            choose_source(false, Some(pair_id)),
            SigningSource::Phone(pair_id)
        );
        assert_eq!(choose_source(false, None), SigningSource::Reader);

        let granted = pairing_record(
            false,
            vec![ProfileName::Authentication, ProfileName::DocumentSigning],
        );
        assert_eq!(granted.state(), PairingState::PairedDisconnected);
        assert!(signs_documents(&granted));
        assert_eq!(
            choose_source_from_record(false, Some(&granted)),
            SigningSource::Phone(pair_id)
        );
        assert_eq!(
            choose_source_from_record(true, Some(&granted)),
            SigningSource::Reader
        );

        let login_only = pairing_record(false, vec![ProfileName::Authentication]);
        assert!(!signs_documents(&login_only));
        assert_eq!(
            choose_source_from_record(false, Some(&login_only)),
            SigningSource::Reader
        );

        let revoking = pairing_record(true, vec![ProfileName::DocumentSigning]);
        assert_eq!(revoking.state(), PairingState::Revoking);
        assert!(!signs_documents(&revoking));
        assert_eq!(
            choose_source_from_record(false, Some(&revoking)),
            SigningSource::Reader
        );
    }
}
