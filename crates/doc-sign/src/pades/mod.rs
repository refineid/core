// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! `PAdES`: a `CAdES` signature carried inside a PDF.
//!
//! The signature is appended as an *incremental update* -- the original
//! bytes are never touched, and everything new goes after them with a
//! fresh cross-reference section pointing back at the old one. That is
//! not a stylistic choice: `/ByteRange` covers the whole file either
//! side of the signature, so any edit to the original would invalidate
//! the signature it is meant to carry.
//!
//! # The circularity, and how it is broken
//!
//! A PDF signature signs the file it lives in. The signature's own
//! octets cannot be part of what is signed, so `/ByteRange` names two
//! spans -- everything before the signature and everything after it --
//! and the hole between them is exactly the `/Contents` hex string.
//!
//! Writing that requires knowing offsets that depend on what is written.
//! [`prepare`] resolves it by emitting the update with fixed-width
//! placeholders, so patching the real numbers in afterwards cannot move
//! a single byte. [`Placeholder::finish`] then splices the DER into the
//! hole without shifting anything.
//!
//! # Scope
//!
//! Both cross-reference shapes: classic tables and the streams that
//! replaced them in PDF 1.5, with the objects those index inside
//! object streams (`xref_stream`). A revision is closed in the shape
//! the document already uses. A stream behind a filter or predictor
//! this reader does not decode is refused with
//! [`PdfError::UnsupportedCrossReferenceStream`] rather than
//! mis-signed: an update whose xref the reader cannot follow produces a
//! file that opens and shows a broken signature, which is worse than a
//! refusal.
//!
//! # Conformance
//!
//! - ISO 32000-1 sec.12.8: signature dictionary, `/ByteRange`.
//! - ETSI EN 319 142-1: the `PAdES` baseline. `/SubFilter` is
//!   `ETSI.CAdES.detached`, which is what makes it `PAdES` rather than a
//!   legacy PKCS#7 signature.

mod appearance;
mod error;
mod field_names;
mod form;
pub(crate) mod index;

/// ISO 32000-1 sec.12.8.1. The two signed spans surround the Contents hole.
pub(crate) const BYTE_RANGE_SPANS: usize = 2;
/// Each span contributes an offset and a length.
pub(crate) const BYTE_RANGE_ENTRIES: usize = BYTE_RANGE_SPANS + BYTE_RANGE_SPANS;
mod page;
mod placeholder;
mod prepare;
mod spot;
mod stamp;
mod trailer;
mod validation_store;
mod xref_stream;

pub use appearance::VisibleSignature;
pub use error::PdfError;
pub use placeholder::{DEFAULT_SIGNATURE_CAPACITY, Placeholder, SignatureMetadata};
pub use prepare::{prepare, prepare_document_timestamp};
pub use stamp::StampLanguage;
pub use validation_store::append_validation_store;

#[cfg(test)]
use field_names::{MAX_FIELD_NAME_BYTES, existing_field_names};
#[cfg(test)]
use form::{
    AnnotsTarget, FieldListTarget, append_to_array_object, plan_annotation, plan_field_list,
};
#[cfg(test)]
use index::{
    PdfDictionary, PdfIndex, complete_object_reference, dictionary_reference, find_first,
    validation_references,
};
#[cfg(test)]
use page::{first_page_number, last_page_number};
#[cfg(test)]
use trailer::trailer_carry_forward;

/// Test helper for small PDF fragments. Production reads through
/// [`PdfIndex::object_body`].
#[cfg(test)]
fn object_body(pdf: &[u8], number: u32) -> Option<Vec<u8>> {
    PdfIndex::parse(pdf)
        .ok()
        .and_then(|index| index.object_body(number))
        .or_else(|| raw_object_body(pdf, number))
}

#[cfg(test)]
fn raw_object_body(pdf: &[u8], number: u32) -> Option<Vec<u8>> {
    let header = format!("{number} 0 obj");
    let at = last_object_header(pdf, header.as_bytes())?;
    let after = at.saturating_add(header.len());
    let end = find_first(&pdf[after..], b"endobj")?;
    Some(pdf[after..after.saturating_add(end)].to_vec())
}

/// Offset of the last `N 0 obj` header, matching whole numbers only.
///
/// A plain search for `1 0 obj` also matches the tail of `481 0 obj`,
/// which silently returns a different object -- and in a large file
/// with a low-numbered target, almost always does. The preceding byte
/// must therefore not be a digit. It was this, not the page-tree walk,
/// that first put a signature widget into a content stream.
#[cfg(test)]
fn last_object_header(pdf: &[u8], header: &[u8]) -> Option<usize> {
    let mut found = None;
    let mut from = 0_usize;
    while let Some(offset) = find_first(pdf.get(from..)?, header) {
        let at = from.saturating_add(offset);
        let preceded_by_digit = at
            .checked_sub(1)
            .and_then(|before| pdf.get(before))
            .is_some_and(u8::is_ascii_digit);
        if !preceded_by_digit {
            found = Some(at);
        }
        from = at.saturating_add(1);
    }
    found
}

#[cfg(test)]
mod tests;

/// End-to-end against poppler's `pdfsig` and OpenSSL.
///
/// The structural tests prove the file is shaped the way this module
/// intends. Only an independent verifier can say whether the signature
/// is one: `pdfsig` walks `/ByteRange`, digests the spans itself, and
/// checks the CMS. If it agrees, the two halves of the circularity were
/// resolved consistently.
///
/// Ignored by default -- needs `openssl` and `pdfsig` (poppler). Run:
///
/// ```text
/// cargo test -p refineid-lib-core --lib sign::pades::pdfsig -- --ignored --nocapture
/// ```
#[cfg(test)]
mod pdfsig_interop;
