// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Types and trait boundary for document signing through the paired phone.

use core::fmt;
use core::ops::RangeInclusive;
use std::path::PathBuf;

use refineid_remote::{RemoteKeyProfile, RemoteSignatureAlgorithm, SignatureRequest};

use crate::document;
use crate::service::{DocumentRequest, SignErrorKind, SignOutput, SignReport};

/// The UTF-8 byte length of one name the phone shows: RAPP v26.11.8
/// section 9.3, `document_name` and each entry of `document_names` and
/// of `contained_files`, `tstr .size (1..256)`.
const DOCUMENT_NAME_BYTES: RangeInclusive<usize> = 1..=MAX_DOCUMENT_NAME_BYTES;
/// The upper bound of [`DOCUMENT_NAME_BYTES`].
pub(super) const MAX_DOCUMENT_NAME_BYTES: usize = 256;

/// The certificate DER the paired phone returned for its card's
/// qualified-signature key, not yet checked.
///
/// Transit: it is consumed by [`sign_on_phone`](super::sign_on_phone),
/// which parses it and refuses anything but a qualified-signature
/// certificate.
pub struct UnvalidatedPhoneCertificate(pub(super) Vec<u8>);

impl UnvalidatedPhoneCertificate {
    /// The `certificate` of the phone's `read_certificate` result.
    #[must_use]
    pub const fn from_der(der: Vec<u8>) -> Self {
        Self(der)
    }
}

impl fmt::Debug for UnvalidatedPhoneCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnvalidatedPhoneCertificate")
            .field("len", &self.0.len())
            .finish()
    }
}

/// One signature the paired phone returned, not yet checked.
///
/// Transit: [`sign_on_phone`](super::sign_on_phone) verifies it against
/// the phone's certificate over the signed octets of the document at
/// its position before anything is finished.
pub struct UnvalidatedPhoneSignature(pub(super) Vec<u8>);

impl UnvalidatedPhoneSignature {
    /// One entry of the phone's `signature` or `signatures` result, in
    /// the RAPP section 9.2 wire format.
    #[must_use]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for UnvalidatedPhoneSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnvalidatedPhoneSignature")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Why the paired phone produced no certificate or no signatures.
///
/// The requester maps its own protocol's outcomes onto this closed
/// set: RAPP v26.11.8 section 10.3 names the `operation.result` errors,
/// and a session or link that ends before the result arrives is
/// [`Self::Unreachable`] (section 9.3: an interrupted batch delivers no
/// signature).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneRefusal {
    /// The holder declined on the phone (`user_cancelled`).
    Declined,
    /// The operation's deadline passed (`operation_expired`), or no
    /// answer arrived within the requester's own deadline.
    Expired,
    /// The phone's card did not answer: no card within the wait, the
    /// field lost, a transmission fault (`card_error`).
    CardUnavailable,
    /// The phone ended the request at the retry floor (`retry_floor`):
    /// two or one PIN 2 tries left or an unreadable counter, with no
    /// verification sent, or no tries left or a blocked PIN 2.
    RetryFloor,
    /// The pairing is not granted document signing (`unauthorized`).
    NotGranted,
    /// The phone refused the key profile, algorithm or a parameter
    /// value (`unsupported_parameter`).
    Unsupported,
    /// The phone could not carry the operation out for a reason of its
    /// own (`operation_failed`).
    PhoneFailed,
    /// No session to the phone could be opened or kept until the
    /// result arrived.
    Unreachable,
}

impl fmt::Display for PhoneRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Declined => "the signing was declined on the phone",
            Self::Expired => "the phone did not answer in time",
            Self::CardUnavailable => "the phone's card did not answer",
            Self::RetryFloor => {
                "the card's remaining Signature PIN 2 tries are reserved for the card issuer's software"
            }
            Self::NotGranted => "the pairing is not granted document signing",
            Self::Unsupported => "the phone refused the request's parameters",
            Self::PhoneFailed => "the phone could not carry out the signing",
            Self::Unreachable => "the phone could not be reached",
        })
    }
}

/// Why the certificate the paired phone returned was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneCertificateError {
    /// The bytes are not a certificate.
    Unparseable(String),
    /// The certificate's key usage does not assert nonRepudiation, so
    /// it does not certify the card's qualified-signature key (FINEID
    /// S2: the signature certificate's key usage is nonRepudiation;
    /// RFC 5280 section 4.2.1.3).
    NotQualifiedSignature,
    /// The certificate's key has no RAPP key profile a document
    /// signature can be made with: RSA of 2048 or 3072 bits, or ECDSA
    /// on P-384.
    UnsupportedKey,
}

impl fmt::Display for PhoneCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unparseable(detail) => write!(f, "not a certificate: {detail}"),
            Self::NotQualifiedSignature => {
                f.write_str("not the card's qualified-signature certificate")
            }
            Self::UnsupportedKey => f.write_str("its key cannot make a document signature"),
        }
    }
}

impl core::error::Error for PhoneCertificateError {}

/// The name the phone shows the holder for one document, RAPP's
/// `document_name`: a single document's file name, or a package's own
/// name, the file name of the container the signing writes. Its UTF-8
/// length is within RAPP v26.11.8 section 9.3's bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentName(String);

impl DocumentName {
    /// The name from a file name, refused outside the bound.
    pub(super) fn of_file(name: &str) -> Result<Self, SignErrorKind> {
        if DOCUMENT_NAME_BYTES.contains(&name.len()) {
            Ok(Self(name.to_owned()))
        } else {
            Err(SignErrorKind::DocumentNameLength)
        }
    }

    /// The name, as the phone shows it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The files a package holds, as the phone shows them under the
/// package's name and as RAPP's `contained_files` carries them (section
/// 9.3): the names of the container's data objects, as the container
/// holds them, in container order. Each is within the section 9.3 name
/// bound, and a package holds at least one. That they are usable entry
/// names -- unique, none under `META-INF/` in any letter case -- is the
/// container plan's predicate (`document::plan`), checked before this
/// is built from the plan's objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainedFiles(Vec<String>);

impl ContainedFiles {
    /// The entry names of a planned container, refused when there are
    /// none or one is outside the bound.
    pub(super) fn of_plan_objects(names: Vec<String>) -> Result<Self, SignErrorKind> {
        if names.is_empty() {
            Err(SignErrorKind::Document(document::DocumentError::NoInput))
        } else if names
            .iter()
            .all(|name| DOCUMENT_NAME_BYTES.contains(&name.len()))
        {
            Ok(Self(names))
        } else {
            Err(SignErrorKind::DocumentNameLength)
        }
    }

    /// The entries, in container order.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.0
    }
}

/// One document the phone is asked to sign: the name it shows, the files
/// it lists under that name for a package, and the digest its card
/// signs.
#[derive(Debug, Clone)]
pub struct PhoneDocument {
    /// The name shown to the holder.
    pub(super) name: DocumentName,
    /// The files a package holds; `None` for a single document.
    pub(super) contained_files: Option<ContainedFiles>,
    /// The digest and scheme; the batch carries the certificate's key profile.
    pub(super) request: SignatureRequest,
}

impl PhoneDocument {
    /// The name the phone shows the holder for this document.
    #[must_use]
    pub const fn name(&self) -> &DocumentName {
        &self.name
    }

    /// The files the phone lists under the name when this document is a
    /// package, sent as RAPP's `contained_files`; `None` for a single
    /// document, which sends none.
    #[must_use]
    pub const fn contained_files(&self) -> Option<&ContainedFiles> {
        self.contained_files.as_ref()
    }

    /// The digest the card signs: exactly what the document's format
    /// signs, hashed as [`PhoneSigningBatch::algorithm`] names, sent as
    /// RAPP's `digest` (or one entry of `digests`) unchanged. The card
    /// applies the scheme: the DigestInfo and PKCS#1 padding for RSA, the
    /// ECDSA computation for an elliptic-curve key.
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        self.request.digest()
    }
}

/// Every document of one signing, in signing order, under one key
/// profile and one algorithm read off the phone's certificate. The
/// phone answers with one signature per document, in the same order.
/// Never empty; a package is the only document of its batch.
#[derive(Debug, Clone)]
pub struct PhoneSigningBatch {
    /// The certificate key's RAPP profile.
    pub(super) key_profile: RemoteKeyProfile,
    /// The RAPP algorithm the documents' formats name.
    pub(super) algorithm: RemoteSignatureAlgorithm,
    /// The documents, in signing order.
    pub(super) documents: Vec<PhoneDocument>,
}

impl PhoneSigningBatch {
    /// RAPP's `key_profile`: the profile of the phone certificate's key.
    #[must_use]
    pub const fn key_profile(&self) -> RemoteKeyProfile {
        self.key_profile
    }

    /// RAPP's `algorithm`: the signature algorithm every document's
    /// format names for that key.
    #[must_use]
    pub const fn algorithm(&self) -> RemoteSignatureAlgorithm {
        self.algorithm
    }

    /// The documents, in signing order; one or more.
    #[must_use]
    pub fn documents(&self) -> &[PhoneDocument] {
        &self.documents
    }
}

/// The paired phone, as the document signing flow drives it.
///
/// Implemented by the requester over its own RAPP transport; this crate
/// holds no transport. Each method is one RAPP operation and is called
/// at most once per [`sign_on_phone`](super::sign_on_phone).
pub trait RemoteSigner {
    /// The certificate of the phone's card's qualified-signature key:
    /// `read_certificate` with kind `signature` (RAPP v26.11.8
    /// section 9.3).
    ///
    /// # Errors
    /// The phone's refusal.
    fn signature_certificate(&mut self) -> Result<UnvalidatedPhoneCertificate, PhoneRefusal>;

    /// Ask the phone to sign every document of `batch` under one
    /// consent and one PIN 2 entry on the phone: `sign_document` for a
    /// batch of one, with the package's `contained_files` when that
    /// document has them, `batch_sign_documents` for several single
    /// documents, carrying the batch's names, key profile, algorithm and
    /// digests in order. Returns the phone's signatures in the order it
    /// gave them.
    ///
    /// # Errors
    /// The phone's refusal; no signature of a refused batch is used.
    fn sign(
        &mut self,
        batch: &PhoneSigningBatch,
    ) -> Result<Vec<UnvalidatedPhoneSignature>, PhoneRefusal>;
}

/// One document to sign through the phone: the file, where the signed
/// document goes, and how it is signed.
#[derive(Debug)]
pub struct PhoneSignOptions {
    /// The file to sign; the first file of a container.
    pub input: PathBuf,
    /// Where the signed document is written.
    pub output: SignOutput,
    /// The format and level. The phone's card is bound by the
    /// certificate the phone returns, which the batch is built on.
    pub document: DocumentRequest,
}

/// The outcome of one document once the phone's signatures verified.
pub type PhoneDocumentOutcome = Result<SignReport, SignErrorKind>;
