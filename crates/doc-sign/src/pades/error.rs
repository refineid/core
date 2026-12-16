// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Errors returned when preparing or extending a PDF for `PAdES`.

/// Why a PDF could not be prepared for signing.
///
/// `SignatureTooLarge` is wider than the other variants because it
/// carries both numbers a caller needs to act on -- what was needed and
/// what was reserved. Boxing two `usize` to even the variants out would
/// trade a pointer chase for nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfError {
    /// No `%PDF-` header: not a PDF at all.
    NotAPdf,
    /// No `startxref`, or it does not parse.
    MissingStartXref,
    /// The cross-reference chain could not be read.
    MissingTrailer,
    /// The trailer has no `/Root`.
    MissingCatalogReference,
    /// The object the trailer points at is not in the file.
    MissingObject(u32),
    /// A cross-reference or object stream uses a filter or predictor
    /// this reader does not decode.
    UnsupportedCrossReferenceStream,
    /// The document is encrypted; this writer cannot extend it.
    UnsupportedEncryption,
    /// The catalog has no `/Pages`, or the page tree has no leaf.
    MissingPageTree,
    /// Existing `AcroForm` fields cannot be read safely enough to choose
    /// a distinct signature-field name.
    UnreadableForm,
    /// An existing document security store cannot be retained safely.
    UnreadableValidationStore,
    /// The signature did not fit the reserved space.
    ///
    /// Both numbers are `u32` rather than `usize`: a reserved signature
    /// past four gigabytes is not a case worth widening the error for,
    /// and the narrower pair keeps this variant close in size to the
    /// rest.
    SignatureTooLarge {
        /// Bytes the signature needed.
        needed: u32,
        /// Bytes reserved.
        capacity: u32,
    },
    /// The document structure is corrupt or truncated.
    Corrupt,
    /// A PDF value does not follow the value grammar, or a dictionary
    /// repeats a key (ISO 32000-1 sec.7.3).
    MalformedValue,
    /// PDF values nest deeper than this reader accepts.
    NestingTooDeep,
    /// The `/Prev` chain holds more cross-reference sections than this
    /// reader follows.
    TooManyRevisions,
}

impl core::fmt::Display for PdfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::NotAPdf => f.write_str("not a PDF: no %PDF- header"),
            Self::MissingStartXref => f.write_str("no usable startxref"),
            Self::MissingTrailer => f.write_str("the cross-reference chain could not be read"),
            Self::MissingCatalogReference => f.write_str("the trailer has no /Root"),
            Self::MissingObject(number) => write!(f, "object {number} is not in the file"),
            Self::UnsupportedCrossReferenceStream => {
                f.write_str("the cross-reference stream uses an unsupported encoding")
            }
            Self::UnsupportedEncryption => {
                f.write_str("the document is encrypted, which this writer cannot extend")
            }
            Self::MissingPageTree => f.write_str("the catalog has no reachable first page"),
            Self::UnreadableForm => f.write_str("the existing PDF form is not safely readable"),
            Self::UnreadableValidationStore => {
                f.write_str("the existing PDF validation store is not safely readable")
            }
            Self::SignatureTooLarge { needed, capacity } => write!(
                f,
                "the signature needs {needed} bytes but {capacity} were reserved"
            ),
            Self::Corrupt => f.write_str("the document structure is corrupt or truncated"),
            Self::MalformedValue => f.write_str("a PDF value does not parse"),
            Self::NestingTooDeep => f.write_str("PDF values nest too deeply"),
            Self::TooManyRevisions => {
                f.write_str("the cross-reference chain has too many sections")
            }
        }
    }
}

impl core::error::Error for PdfError {}
