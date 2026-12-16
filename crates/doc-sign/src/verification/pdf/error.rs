// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Error type for reading PDF signatures and validation material.

use crate::pades::PdfError;

/// Why a PDF yielded no signature list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfReadError {
    /// The file does not start with the `%PDF-` header.
    NotAPdf,
    /// The structure named does not parse, or contradicts the file.
    Malformed(&'static str),
    /// The document uses a feature this reader does not implement, or
    /// exceeds one of its bounds, named so the refusal says what it
    /// was.
    Unsupported(&'static str),
}

impl core::fmt::Display for PdfReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAPdf => f.write_str("not a PDF: no %PDF- header"),
            Self::Malformed(what) => write!(f, "malformed PDF: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported PDF: {what}"),
        }
    }
}

impl core::error::Error for PdfReadError {}

impl PdfReadError {
    /// The reader's view of an index failure, `what` naming the
    /// structure that was being read.
    pub(super) const fn from_index(error: PdfError, what: &'static str) -> Self {
        match error {
            PdfError::NotAPdf => Self::NotAPdf,
            PdfError::UnsupportedCrossReferenceStream => {
                Self::Unsupported("stream filter or predictor")
            }
            PdfError::UnsupportedEncryption => Self::Unsupported("encrypted document"),
            PdfError::NestingTooDeep => Self::Unsupported("value nesting depth"),
            PdfError::TooManyRevisions => Self::Unsupported("cross-reference chain length"),
            PdfError::MissingStartXref
            | PdfError::MissingTrailer
            | PdfError::MissingCatalogReference
            | PdfError::MissingObject(_)
            | PdfError::MissingPageTree
            | PdfError::UnreadableForm
            | PdfError::UnreadableValidationStore
            | PdfError::MalformedValue
            | PdfError::Corrupt
            | PdfError::SignatureTooLarge { .. } => Self::Malformed(what),
        }
    }
}
