// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Cross-reference sections and trailer closing for incremental PDF updates.

use super::error::PdfError;
use super::index::{
    ARRAY_OPEN, PdfIndex, PdfObjectReference, PdfValueParser, complete_object_reference,
    dictionary_reference, dictionary_value,
};
use super::xref_stream;

/// Close an incremental update: its cross-reference section, then the
/// trailer that points at it.
///
/// Shared by the two writers so the `/Prev` chain and the carried
/// `/ID` are built the same way in both. `offsets` is sorted here
/// rather than by the caller, because a cross-reference section that
/// is not in object order is one a reader may not follow. A document
/// whose newest section is a stream is closed with a stream, in which
/// case the stream object itself takes the number `size` and the
/// written `/Size` moves past it.
pub(super) fn push_xref_and_trailer(
    update: &mut Vec<u8>,
    update_start: usize,
    offsets: &mut [(PdfObjectReference, usize)],
    size: u32,
    catalog: PdfObjectReference,
    index: &PdfIndex<'_>,
) -> Result<(), PdfError> {
    let previous_xref = index.start_xref();
    let xref_at = update_start.saturating_add(update.len());
    offsets.sort_unstable_by_key(|(reference, _)| reference.number);
    let carried = trailer_carry_forward(index, index.trailer());
    if index.newest_is_stream() {
        return xref_stream::push_stream_close(
            update,
            xref_at,
            offsets,
            size,
            catalog,
            previous_xref,
            &carried,
        );
    }
    update.extend_from_slice(&cross_reference_section(offsets));
    update.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root {} /Prev {previous_xref}",
            catalog.rendered()
        )
        .as_bytes(),
    );
    update.extend_from_slice(&carried);
    update.extend_from_slice(format!(">>\nstartxref\n{xref_at}\n%%EOF\n").as_bytes());
    Ok(())
}

/// What the source trailer must hand to the update's trailer.
///
/// An incremental update writes a fresh trailer, and anything the old
/// one carried that is not repeated is lost. `/ID` identifies the file
/// and some validators treat its absence on a signed document as a
/// defect; `/Info` points at the title, author and dates. Neither is
/// required for the file to parse, which is exactly why losing them is
/// quiet.
///
/// An incremental update carries the file identifier forward. Dropping
/// it changes what a reader believes the file is, and some validators
/// treat a missing `/ID` on a signed document as a defect.
pub(super) fn trailer_carry_forward(index: &PdfIndex<'_>, trailer: &[u8]) -> Vec<u8> {
    let mut carried = Vec::new();

    // `/ID` is an array of two byte strings (ISO 32000-1 sec.14.4),
    // inline or held in an object; its bytes, which may be binary, are
    // written inline exactly as the source spells the array.
    let indirect;
    let id = match dictionary_value(trailer, b"ID") {
        Some(value) if value.starts_with(ARRAY_OPEN) => Some(value),
        Some(value) => {
            indirect = complete_object_reference(value)
                .ok()
                .flatten()
                .and_then(|reference| index.object_body_reference(reference));
            indirect.as_deref().and_then(sole_array)
        }
        None => None,
    };
    if let Some(id) = id {
        carried.extend_from_slice(b" /ID ");
        carried.extend_from_slice(id);
    }

    // `/Info` is a reference to the document information dictionary,
    // which holds the title, author and dates. Dropping it does not
    // break the file, so nothing complains -- the signed document just
    // arrives with no title, and a reader shows the filename instead.
    if let Some(info) = dictionary_reference(trailer, b"Info") {
        carried.extend_from_slice(format!(" /Info {}", info.rendered()).as_bytes());
    }
    carried
}

/// The array that is the whole of `body`, an object's body, as
/// written; `None` for anything else.
fn sole_array(body: &[u8]) -> Option<&[u8]> {
    let mut parser = PdfValueParser::new(body);
    parser.skip_trivia();
    let span = parser.value(1).ok()?;
    parser.require_end().ok()?;
    body.get(span).filter(|value| value.starts_with(ARRAY_OPEN))
}

/// A classic cross-reference section covering exactly `offsets`.
///
/// Written as one subsection per object so the numbers need not be
/// contiguous -- the catalog keeps its original number while the new
/// objects take fresh ones at the end.
fn cross_reference_section(offsets: &[(PdfObjectReference, usize)]) -> Vec<u8> {
    let mut out = Vec::from("xref\n");
    for (reference, offset) in offsets {
        out.extend_from_slice(
            format!(
                "{} 1\n{offset:010} {:05} n \n",
                reference.number, reference.generation
            )
            .as_bytes(),
        );
    }
    out
}
