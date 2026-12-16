// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Accepted document shapes, failure reasons, and the top-level [`verify`]
//! entry point.

use crate::ber::{BerTag, Sequence};
use refineid_cms::x509::DateTime;

use super::asic::{self, AsicReadError};
use super::cades::CadesReadError;
use super::evidence::Context;
use super::pdf::{self, PdfReadError};
use super::report::DocumentReport;
use super::trust::TrustAnchors;

/// A file by what its first bytes announce, each the complete file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FileContent {
    /// A PDF.
    Pdf(Vec<u8>),
    /// A ZIP archive, read as an `ASiC` container.
    Zip(Vec<u8>),
    /// A DER SEQUENCE, read as a CMS `ContentInfo`.
    Der(Vec<u8>),
    /// A detached CMS signature and the content it signs.
    DetachedDer {
        /// The `ContentInfo`.
        signature: Vec<u8>,
        /// The signed file.
        content: Vec<u8>,
    },
}

/// One file of a known shape: a PDF, a ZIP archive, or a DER SEQUENCE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentFile {
    /// The file, by its shape.
    content: FileContent,
}

impl DocumentFile {
    /// Accept the complete contents of one file when it starts as a PDF
    /// (ISO 32000-1 sec.7.5.2), a ZIP archive (`ETSI EN 319 162-1`
    /// clause A.1), or a DER SEQUENCE (RFC 5652 sec.3).
    ///
    /// # Errors
    /// [`DocumentFailure::NotASignedDocument`] for anything else.
    pub fn from_file(bytes: Vec<u8>) -> Result<Self, DocumentFailure> {
        let content = if pdf::starts_as_pdf(&bytes) {
            FileContent::Pdf(bytes)
        } else if asic::starts_as_zip(&bytes) {
            FileContent::Zip(bytes)
        } else if bytes.first().copied().map(u16::from) == Some(<Sequence as BerTag>::TAG) {
            FileContent::Der(bytes)
        } else {
            return Err(DocumentFailure::NotASignedDocument);
        };
        Ok(Self { content })
    }

    /// Accept a detached CMS signature, the complete `.p7s` file, with
    /// the complete file it signs (`ETSI EN 319 122-1` V1.3.1 clause
    /// 4.4: the content is outside the `SignedData`).
    ///
    /// # Errors
    /// [`DocumentFailure::NotASignedDocument`] when `signature` does not
    /// start as a DER SEQUENCE.
    pub fn detached_cms(signature: Vec<u8>, content: Vec<u8>) -> Result<Self, DocumentFailure> {
        if signature.first().copied().map(u16::from) != Some(<Sequence as BerTag>::TAG) {
            return Err(DocumentFailure::NotASignedDocument);
        }
        Ok(Self {
            content: FileContent::DetachedDer { signature, content },
        })
    }
}

/// Why the file was unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// The PDF structure does not parse.
    Pdf(PdfReadError),
    /// The container structure does not parse.
    Container(AsicReadError),
}

/// Which profile the file uses that this verifier does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedProfile {
    /// A PDF feature outside the verifier: encryption, a stream filter,
    /// a bound.
    Pdf(PdfReadError),
    /// A ZIP feature outside the `ASiC` profile, or an archive that is
    /// not an `ASiC-E` or `BDOC` container.
    Container(AsicReadError),
    /// A DER file that is not a CMS signature this verifier reads.
    Cms(CadesReadError),
    /// A CMS signature whose content is not attached, given without the
    /// content ([`DocumentFile::detached_cms`] takes both).
    DetachedCms,
    /// A CMS signature carrying its content, given with a content of
    /// its own to judge it against.
    AttachedCmsGivenContent,
}

/// Why a file yielded no report. A negative verdict is a report, not
/// one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentFailure {
    /// Neither a PDF, a ZIP archive nor a DER structure.
    NotASignedDocument,
    /// A file of a known kind whose structure does not parse.
    Unreadable(Unreadable),
    /// The file parses and carries no signature.
    NoSignatures,
    /// The file uses a profile this verifier does not implement.
    UnsupportedProfile(UnsupportedProfile),
}

impl core::fmt::Display for DocumentFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotASignedDocument => f.write_str("not a signed document"),
            Self::Unreadable(Unreadable::Pdf(error)) => write!(f, "unreadable: {error}"),
            Self::Unreadable(Unreadable::Container(error)) => write!(f, "unreadable: {error}"),
            Self::NoSignatures => f.write_str("the document carries no signatures"),
            Self::UnsupportedProfile(UnsupportedProfile::Pdf(error)) => {
                write!(f, "unsupported: {error}")
            }
            Self::UnsupportedProfile(UnsupportedProfile::Container(error)) => {
                write!(f, "unsupported: {error}")
            }
            Self::UnsupportedProfile(UnsupportedProfile::Cms(error)) => {
                write!(f, "unsupported: {error}")
            }
            Self::UnsupportedProfile(UnsupportedProfile::DetachedCms) => {
                f.write_str("unsupported: the CMS signature does not carry its content")
            }
            Self::UnsupportedProfile(UnsupportedProfile::AttachedCmsGivenContent) => {
                f.write_str("unsupported: the CMS signature carries its own content")
            }
        }
    }
}

impl core::error::Error for DocumentFailure {}

/// Verify every signature of `file` under `anchors`, with `now` as the
/// validation time of a signature that proves no earlier existence.
///
/// # Errors
/// [`DocumentFailure`] when there is nothing to judge: the PDF or
/// container does not parse or uses an unsupported profile, carries no
/// signature, or the DER file is not a CMS signature with attached
/// content. A negative verdict is a report.
pub fn verify(
    file: &DocumentFile,
    anchors: &TrustAnchors,
    now: DateTime,
) -> Result<DocumentReport, DocumentFailure> {
    let anchors_stale = anchors.lists_valid_until().is_some_and(|until| until < now);
    let empty_anchors = TrustAnchors::default();
    let effective_anchors = if anchors_stale {
        &empty_anchors
    } else {
        anchors
    };
    let context = Context {
        anchors: effective_anchors,
        now,
    };
    let (rows, document_timestamps) = match &file.content {
        FileContent::Pdf(bytes) => context.verify_pdf(bytes)?,
        FileContent::Zip(bytes) => (context.verify_asic(bytes)?, Vec::new()),
        FileContent::Der(bytes) => (vec![context.verify_attached_cms(bytes)?], Vec::new()),
        FileContent::DetachedDer { signature, content } => (
            vec![context.verify_detached_cms(signature, content)?],
            Vec::new(),
        ),
    };
    if rows.is_empty() {
        return Err(DocumentFailure::NoSignatures);
    }
    Ok(DocumentReport {
        rows,
        document_timestamps,
        anchors_fetched_at: anchors.fetched_at(),
        anchors_stale,
    })
}
