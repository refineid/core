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
//! `batch_sign_documents` for several single documents (RAPP v26.12.29 section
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
    /// completed result. Dispatch a signature certificate request from
    /// this document flow to Requester::read_document_certificate on the
    /// same session as the signature. Generic discovery cannot start an
    /// on-demand card presentation.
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
            | CardOperationResult::TravelDocument(_)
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
                | CardOperationResult::TravelDocument(_)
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
/// (which RAPP v26.12.29 section 9.3 does not carry), or when a document name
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
mod tests;
