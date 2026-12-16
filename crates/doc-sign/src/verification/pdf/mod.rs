// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! The signatures, document timestamps and validation store of a PDF.
//!
//! [`PdfDocument::parse`] follows the cross-reference chain from the
//! last `startxref` through every `/Prev` section, classic tables,
//! cross-reference streams and hybrid files alike, with the same index
//! the `PAdES` writer in [`crate::pades`] extends documents with. Every
//! live object carrying both `/ByteRange` and `/Contents` is a
//! signature dictionary; its declared byte range is checked against
//! the file before the `CMS` in the hole is handed out. Nothing here
//! verifies a signature: the caller digests the spans with
//! [`PdfDocument::digest`] and judges the `CMS` itself.
//!
//! # Conformance
//!
//! - ISO 32000-1 sec.12.8.1: the signature dictionary, `/ByteRange`
//!   (two spans of the file around the `/Contents` hex string) and
//!   `/Contents` (a DER-encoded `CMS` object, zero padded to the
//!   reserved size).
//! - ISO 32000-1 sec.7.9.4: the `/M` date string.
//! - ISO 32000-1 sec.7.6.1: an encrypted document names `/Encrypt` in
//!   its trailer; it is refused, since its strings and streams would
//!   need the document key to read.
//! - `ETSI EN 319 142-1` V1.2.1 clause 5.4.2: the `/DSS` dictionary in
//!   the catalog, with `/Certs`, `/OCSPs` and `/CRLs` arrays of
//!   indirect references to streams holding DER. `/VRI` is not read:
//!   clause 6.3 requirement v puts everything a `VRI` entry names in
//!   those arrays too.
//! - `ETSI EN 319 142-1` V1.2.1 clause 5.4.3: the document timestamp
//!   dictionary, `/Type /DocTimeStamp` with `/SubFilter /ETSI.RFC3161`.
//! - `ETSI EN 319 142-2` V1.2.1 clause 4.2.3 and 5.3: the signature
//!   subfilters `adbe.pkcs7.detached` and `ETSI.CAdES.detached`.
//!
//! - ISO 32000-1 sec.12.8.2.2 and sec.12.8.2.4: what the revisions
//!   after a signed one change is judged by [`super::revision`].
//!
//! Only the newest revision's catalog is read for the `/DSS`: an
//! incremental update that extends the store rewrites it with the
//! earlier entries carried forward.

mod date;
mod document;
mod dss;
mod error;
mod signature;

#[cfg(test)]
mod tests;

pub use document::PdfDocument;
pub use error::PdfReadError;
pub use signature::{ByteRange, PdfSignature, SignatureKind, SubFilter};

pub(crate) use document::starts_as_pdf;

#[cfg(test)]
use date::{PdfDate, pdf_date};
#[cfg(test)]
use signature::{
    END_OF_FILE_MARKER, END_OF_LINE_CR, END_OF_LINE_CRLF, END_OF_LINE_LF, ends_revision,
};
