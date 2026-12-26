// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Failure types for the shared document-signing service.

use core::fmt;
use std::path::PathBuf;

use crate::document::{DocumentError, Format};
use crate::material::MaterialError;
use crate::remote::{DocumentName, PhoneCertificateError, PhoneRefusal};

use super::level::{BaselineLevel, format_family};
use super::request::SignSlot;

/// Why a document was not signed, whichever device holds the key.
///
/// The failures of the service's shared part: the request, the
/// document's format and its pairing with the signing certificate, the
/// timestamps and the long-term material, the input and output files,
/// and the paired phone's answers. A device's own failures -- the
/// reader, the card, the PIN -- belong to the device's module;
/// `reader::ReaderSignError` carries this type in its `Document`
/// variant.
#[derive(Debug)]
pub enum SignErrorKind {
    /// The requested document format could not be built. Raised
    /// before the card signs anything, except for the PDF
    /// "signature did not fit" case, which is only knowable after.
    Document(DocumentError),
    /// A visible signature was asked of a format other than `PAdES`;
    /// refused before PIN verification.
    VisibleSignatureFormat,
    /// The slot's certificate uses a key this crate can build a
    /// document signature with, but whose digest pairing is not one
    /// the formats name.
    UnsupportedDocumentKey(SignSlot),
    /// The chain or revocation answers for one certificate path could
    /// not be collected, or a verified answer says a certificate on it
    /// is revoked ([`MaterialError::Revoked`]).
    ///
    /// Raised rather than falling back to a shorter-lived signature: a
    /// caller who asked for LT and silently got T would not be able to
    /// tell from the output.
    Material {
        /// Whose certificate path the material was collected for.
        path: MaterialPath,
        /// What went wrong while collecting.
        error: MaterialError,
    },
    /// The Time Stamp Authority could not be reached or refused.
    ///
    /// Raised rather than silently dropping the token: a caller who
    /// asked for an attested time and got a claimed one would not be
    /// able to tell from the output.
    Timestamp(String),
    /// Input file I/O failure (`NotFound`, `PermissionDenied`, ...).
    InputRead {
        /// Filesystem path the read was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// Signature output I/O failure.
    SignatureWrite {
        /// Filesystem path the write was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// The paired phone answered the signing or the certificate read
    /// with a refusal; nothing was written.
    Phone(PhoneRefusal),
    /// The certificate the paired phone returned is not a
    /// qualified-signature certificate this flow can sign with;
    /// refused before any digest went to the phone.
    PhoneCertificate(PhoneCertificateError),
    /// The paired phone returned a different number of signatures than
    /// the batch had documents; nothing was written.
    PhoneSignatureCount {
        /// Documents in the batch.
        expected: usize,
        /// Signatures the phone returned.
        got: usize,
    },
    /// A signature the paired phone returned does not verify against
    /// the phone's certificate over that document's signed octets;
    /// nothing was written.
    PhoneSignatureInvalid {
        /// The document whose signature failed.
        document: DocumentName,
        /// The verifier's diagnostic.
        detail: String,
    },
    /// A document's name, or the name of a file a package holds, as
    /// the phone would show it to the holder, is empty or longer than
    /// RAPP v26.12.25 section 9.3 allows; refused before any digest went
    /// to the phone.
    DocumentNameLength,
    /// A package was offered to the phone together with other documents.
    /// A package is signed with its own `sign_document`; a batch holds
    /// single documents only (RAPP v26.12.25 section 9.3). Refused before
    /// any digest went to the phone.
    PackageInBatch,
    /// The phone path was given no document to sign.
    NoDocuments,
    /// The signing input was rejected as a degenerate digest sentinel
    /// before any device was asked to sign.
    InvalidSigningInput,
    /// A release build was asked for a level below `B-LTA`; refused
    /// before the card or the phone is asked to sign.
    BelowArchivalLevel {
        /// The format asked for.
        format: Format,
        /// The level asked for.
        requested: BaselineLevel,
    },
}

impl fmt::Display for SignErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document(e) => write!(f, "{e}"),
            Self::VisibleSignatureFormat => {
                f.write_str("visible signature: supported only for PAdES")
            }
            Self::UnsupportedDocumentKey(slot) => write!(
                f,
                "the {} certificate's key type cannot produce a document signature",
                slot.key_label()
            ),
            Self::Material { path, error } => match path {
                MaterialPath::Signer => write!(f, "validation material: signer path: {error}"),
                MaterialPath::SignatureTimestamp { authority } => write!(
                    f,
                    "timestamp: {NO_SIGNATURE_TIMESTAMP} -- {authority}: {SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE}: {error}"
                ),
                MaterialPath::ArchiveTimestamp { authority } => write!(
                    f,
                    "timestamp: {NO_ARCHIVE_TIMESTAMP} -- {authority} {ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE} ({error}), trying the next"
                ),
            },
            Self::Timestamp(detail) => write!(f, "timestamp: {detail}"),
            Self::InputRead { path, source } => {
                write!(f, "read input {}: {source}", path.display())
            }
            Self::SignatureWrite { path, source } => {
                write!(f, "write signature {}: {source}", path.display())
            }
            Self::Phone(refusal) => write!(f, "phone: {refusal}"),
            Self::PhoneCertificate(error) => write!(f, "phone certificate: {error}"),
            Self::PhoneSignatureCount { expected, got } => write!(
                f,
                "the phone returned {got} signatures for {expected} documents"
            ),
            Self::PhoneSignatureInvalid { document, detail } => write!(
                f,
                "the phone's signature of {} does not verify: {detail}",
                document.as_str()
            ),
            Self::DocumentNameLength => write!(
                f,
                "the document name does not fit the phone's consent display"
            ),
            Self::PackageInBatch => f.write_str("a package is signed on its own, not in a batch"),
            Self::NoDocuments => f.write_str("no document to sign"),
            Self::InvalidSigningInput => {
                f.write_str("signing input was rejected as a degenerate digest")
            }
            Self::BelowArchivalLevel { format, requested } => write!(
                f,
                "a release build signs only at {}, not {} {requested}",
                BaselineLevel::Lta,
                format_family(*format)
            ),
        }
    }
}

impl core::error::Error for SignErrorKind {}

/// Whose certificate path a [`SignErrorKind::Material`] failure was
/// collected for.
///
/// A timestamp authority's path fails the signing only when it was the
/// sole authority configured: of several, one whose evidence fails is
/// skipped, and losing all of them is a [`SignErrorKind::Timestamp`]
/// that lists each refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaterialPath {
    /// The signer certificate's path, up to one of the request's
    /// signer anchors.
    Signer,
    /// The path of the authority that answered for a signature
    /// timestamp, anchored on the certificates its token carries.
    SignatureTimestamp {
        /// The authority's address, as the request named it.
        authority: String,
    },
    /// The path of the authority that answered for the archive
    /// timestamp, anchored on the certificates its token carries.
    ArchiveTimestamp {
        /// The authority's address, as the request named it.
        authority: String,
    },
}

/// Why every signature timestamp authority's answer was lost.
pub(super) const NO_SIGNATURE_TIMESTAMP: &str = "no timestamp authority produced an acceptable token, so the signature would carry no attested time";
/// Why one signature timestamp token was refused for its evidence.
pub(super) const SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE: &str = "returned a cryptographically valid token, but complete current validation evidence for its chain could not be collected";
/// Why every archive timestamp authority's answer was lost.
pub(super) const NO_ARCHIVE_TIMESTAMP: &str =
    "no authority produced an acceptable archive timestamp";
/// Why one archive timestamp token was refused for its evidence.
pub(super) const ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE: &str =
    "returned an archive timestamp without complete current validation evidence";

/// Why a timestamp token's own certificate path or its evidence was
/// refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TimestampEvidenceError {
    /// The token embeds no certificate to anchor its path on.
    NoEmbeddedCertificate,
    /// No path verifies within the token's embedded chain.
    EmbeddedPath(MaterialError),
    /// The path's chain or current revocation evidence could not be
    /// collected, or says a certificate on it is revoked.
    Material(MaterialError),
}

impl fmt::Display for TimestampEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEmbeddedCertificate => {
                f.write_str("the token embeds no certificate usable as its chain anchor")
            }
            Self::EmbeddedPath(error) => {
                write!(
                    f,
                    "no valid path within the token's embedded chain: {error}"
                )
            }
            Self::Material(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for TimestampEvidenceError {}

/// Why an archive timestamp token was not selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ArchiveTimestampRefusal {
    /// The token's path or its current evidence was refused.
    Evidence(TimestampEvidenceError),
    /// The token's verified path is empty.
    EmptyPath,
    /// A certificate on the token's path is not in the validation
    /// store the token covers.
    PathNotCovered,
}

impl fmt::Display for ArchiveTimestampRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Evidence(error) => write!(f, "{error}"),
            Self::EmptyPath => {
                f.write_str("outer timestamp has an empty authenticated certificate path")
            }
            Self::PathNotCovered => f.write_str(
                "outer timestamp certificate path is not byte-for-byte covered by embedded LT material",
            ),
        }
    }
}

impl core::error::Error for ArchiveTimestampRefusal {}
