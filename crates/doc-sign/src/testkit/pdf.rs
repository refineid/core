// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic minimal PDF and incremental-update fixtures.

use crate::pades::index::{PdfIndex, dictionary_integer, dictionary_reference};

/// Append an incremental update to `pdf` (ISO 32000-1 sec.7.5.6) that
/// writes each `(number, body)` as object `number` at generation zero,
/// with a classic cross-reference section chained to the previous one
/// and the trailer's `/Root` carried forward.
///
/// # Panics
/// When `pdf` does not index or has no `/Root`.
#[must_use]
pub fn incremental_update(pdf: &[u8], objects: &[(u32, &[u8])]) -> Vec<u8> {
    update(pdf, &at_generation_zero(objects), &Trailer::default())
}

/// As [`incremental_update`], the new trailer naming object `info` as
/// the document information dictionary (ISO 32000-1 sec.14.3.3).
///
/// # Panics
/// As [`incremental_update`].
#[must_use]
pub fn incremental_update_with_info(pdf: &[u8], objects: &[(u32, &[u8])], info: u32) -> Vec<u8> {
    let trailer = Trailer {
        info: Some(info),
        root: None,
    };
    update(pdf, &at_generation_zero(objects), &trailer)
}

/// As [`incremental_update`], the new trailer naming object `root` at
/// generation zero as the catalog.
///
/// # Panics
/// As [`incremental_update`].
#[must_use]
pub fn incremental_update_with_root(pdf: &[u8], objects: &[(u32, &[u8])], root: u32) -> Vec<u8> {
    let trailer = Trailer {
        info: None,
        root: Some(root),
    };
    update(pdf, &at_generation_zero(objects), &trailer)
}

/// As [`incremental_update`], each `(number, generation, body)`
/// written at its own generation (ISO 32000-1 sec.7.5.6: an object
/// whose number is reused after it is freed takes a higher one).
///
/// # Panics
/// As [`incremental_update`].
#[must_use]
pub fn incremental_update_at_generation(pdf: &[u8], objects: &[(u32, u16, &[u8])]) -> Vec<u8> {
    update(pdf, objects, &Trailer::default())
}

/// What an update's trailer names beyond `/Size` and `/Prev`.
#[derive(Default)]
struct Trailer {
    /// The document information dictionary.
    info: Option<u32>,
    /// A catalog other than the previous trailer's.
    root: Option<u32>,
}

/// `objects` at generation zero.
fn at_generation_zero<'a>(objects: &[(u32, &'a [u8])]) -> Vec<(u32, u16, &'a [u8])> {
    objects
        .iter()
        .map(|(number, body)| (*number, u16::MIN, *body))
        .collect()
}

/// [`incremental_update`] with each object at its generation and the
/// trailer naming what `trailer` says.
fn update(pdf: &[u8], objects: &[(u32, u16, &[u8])], trailer: &Trailer) -> Vec<u8> {
    let index = PdfIndex::parse(pdf).expect("the PDF indexes");
    let root = trailer.root.map_or_else(
        || {
            dictionary_reference(index.trailer(), b"/Root")
                .expect("a /Root")
                .rendered()
        },
        |root| format!("{root} 0 R"),
    );
    let size = objects
        .iter()
        .map(|(number, _generation, _body)| number.saturating_add(1))
        .chain(dictionary_integer(index.trailer(), b"/Size"))
        .max()
        .unwrap_or_default();
    let previous = index.start_xref();
    let mut out = pdf.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut offsets = Vec::new();
    for (number, generation, body) in objects {
        offsets.push((*number, *generation, out.len()));
        out.extend_from_slice(format!("{number} {generation} obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = out.len();
    out.extend_from_slice(b"xref\n");
    for (number, generation, offset) in offsets {
        out.extend_from_slice(format!("{number} 1\n{offset:010} {generation:05} n \n").as_bytes());
    }
    let info = trailer
        .info
        .map(|info| format!(" /Info {info} 0 R"))
        .unwrap_or_default();
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root {root}{info} /Prev {previous} >>\nstartxref\n{xref_at}\n%%EOF\n"
        )
        .as_bytes(),
    );
    out
}

/// A minimal PDF: catalog, page tree, one page, a classic
/// cross-reference table and a trailer, with offsets computed from
/// the bytes (ISO 32000-1 sec.7.5).
#[must_use]
pub fn minimal_pdf() -> Vec<u8> {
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
