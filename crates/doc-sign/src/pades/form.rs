// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Planning edits to `/AcroForm`, `/Fields`, and page `/Annots` arrays.

use super::error::PdfError;
use super::index::{
    ARRAY_CLOSE, ARRAY_OPEN, DICTIONARY_OPEN, PdfDictionary, PdfIndex, PdfValueParser,
    complete_object_reference, dictionary_reference,
};

/// Where the new signature field has to be recorded.
///
/// The field list can be in three places, and a document that already
/// has form fields -- which is most documents worth signing -- puts it
/// in the last one.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum FieldListTarget {
    /// Reissue the catalog with this body.
    Catalog(Vec<u8>),
    /// Reissue this object with this body: the `/AcroForm` dictionary,
    /// or the `/Fields` array, whichever holds the list.
    Object(u32, Vec<u8>),
}

/// Work out how to add the field to the document's `/AcroForm`.
///
/// A second revision -- an archive timestamp over an already-signed
/// document -- meets an `/AcroForm` that exists, and its `/Fields` has
/// to be joined rather than skipped, or the earlier signature's widget
/// is orphaned. But `/AcroForm` is usually an indirect reference, and
/// then the catalog contains no `/Fields` to find: looking only there
/// finds nothing, declines to add an `/AcroForm` because one is already
/// named, and leaves the new field referenced by nobody. The signature
/// is then present in the file and invisible to any reader that walks
/// the form rather than scanning for objects -- which is the difference
/// between poppler reporting a valid signature and `PDFBox` reporting
/// no signature at all.
pub(super) fn plan_field_list(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    field_number: u32,
) -> Result<Vec<FieldListTarget>, PdfError> {
    let entry = format!("{field_number} 0 R");

    // `/AcroForm` held indirectly: the list is in that object, or in an
    // array the object points at.
    if let Some(acroform_reference) = dictionary_reference(catalog, b"AcroForm")
        && let Some(acroform) = index.object_body(acroform_reference.number)
    {
        let edit = field_list_edit(index, &acroform, &entry)?;
        let mut targets: Vec<FieldListTarget> = edit
            .array
            .into_iter()
            .map(|(number, body)| FieldListTarget::Object(number, body))
            .collect();
        targets.extend(
            edit.form
                .map(|body| FieldListTarget::Object(acroform_reference.number, body)),
        );
        return Ok(targets);
    }

    // Held inline: edit the dictionary in place inside the catalog.
    if let Some(span) = entry_span(catalog, b"AcroForm")?
        && catalog
            .get(span.clone())
            .is_some_and(|value| value.starts_with(DICTIONARY_OPEN))
    {
        let inline = catalog.get(span.clone()).ok_or(PdfError::MalformedValue)?;
        let edit = field_list_edit(index, inline, &entry)?;
        let mut targets: Vec<FieldListTarget> = edit
            .array
            .into_iter()
            .map(|(number, body)| FieldListTarget::Object(number, body))
            .collect();
        targets.extend(
            edit.form
                .map(|body| FieldListTarget::Catalog(splice(catalog, span, &body))),
        );
        return Ok(targets);
    }

    // Absent: give the catalog a form.
    let acroform = format!("/AcroForm << /Fields [{entry}] {SIG_FLAGS_SIGNED} >>");
    Ok(vec![FieldListTarget::Catalog(insert_into_dictionary(
        catalog,
        &acroform,
        b"AcroForm",
    )?)])
}

/// The `/SigFlags` value of a form carrying signatures: `SignaturesExist`
/// and `AppendOnly` (ISO 32000-1 sec.12.7.2, Table 219).
const SIG_FLAGS_SIGNED: &str = "/SigFlags 3";

/// How one `/AcroForm` dictionary takes a new field.
struct FieldListEdit {
    /// The array object an indirect `/Fields` names, with the field
    /// appended.
    array: Option<(u32, Vec<u8>)>,
    /// The `/AcroForm` dictionary rewritten, when it changes: the field
    /// added to an inline or new `/Fields`, and `/SigFlags` added when
    /// it has none.
    form: Option<Vec<u8>>,
}

/// Add `entry` to the `/Fields` of the `/AcroForm` dictionary `form`:
/// into the array object an indirect `/Fields` names, into an inline
/// array, or as a new `/Fields` when there is none; and give the form
/// `/SigFlags 3` when it has no `/SigFlags`, since it now holds a
/// signature field (ISO 32000-1 sec.12.7.2).
///
/// # Errors
/// [`PdfError::MalformedValue`] when the form or its field array does
/// not parse.
fn field_list_edit(
    index: &PdfIndex<'_>,
    form: &[u8],
    entry: &str,
) -> Result<FieldListEdit, PdfError> {
    let mut array = None;
    let mut rewritten = None;
    if let Some(fields_reference) = dictionary_reference(form, b"Fields")
        && let Some(fields) = index.object_body(fields_reference.number)
    {
        array = Some((
            fields_reference.number,
            append_to_array_object(&fields, entry)?,
        ));
    } else {
        rewritten = Some(match entry_span(form, b"Fields")? {
            Some(span) => append_to_array_value(form, span, entry)?,
            None => insert_into_dictionary(form, &format!("/Fields [{entry}]"), b"Fields")?,
        });
    }
    if entry_span(form, b"SigFlags")?.is_none() {
        let base = rewritten.as_deref().unwrap_or(form);
        rewritten = Some(insert_into_dictionary(base, SIG_FLAGS_SIGNED, b"SigFlags")?);
    }
    Ok(FieldListEdit {
        array,
        form: rewritten,
    })
}

/// The byte span of the value stored under `key` in the dictionary
/// opening `dictionary`, found through the dictionary grammar; `None`
/// when the key is absent.
///
/// # Errors
/// [`PdfError::MalformedValue`] when the bytes do not open with a
/// dictionary or the key is repeated.
fn entry_span(dictionary: &[u8], key: &[u8]) -> Result<Option<core::ops::Range<usize>>, PdfError> {
    let parsed = PdfDictionary::parse_leading(dictionary)?;
    Ok(parsed.entry(key)?.map(|entry| entry.value.clone()))
}

/// `body` with the bytes at `span` replaced by `replacement`.
fn splice(body: &[u8], span: core::ops::Range<usize>, replacement: &[u8]) -> Vec<u8> {
    let mut out = body.get(..span.start).unwrap_or_default().to_vec();
    out.extend_from_slice(replacement);
    out.extend_from_slice(body.get(span.end..).unwrap_or_default());
    out
}

/// Where the widget reference has to be written.
///
/// Three shapes, because real page trees use all of them: no `/Annots`
/// at all, a direct array, or an indirect reference to an array object.
/// The third cannot be fixed by rewriting the page, because the array
/// is not in it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AnnotsTarget {
    /// Reissue the page with this body.
    Page(Vec<u8>),
    /// Reissue this object; it holds the array.
    Array(u32),
}

/// Work out how to get `reference` into the page's `/Annots`.
pub(super) fn plan_annotation(page: &[u8], reference: u32) -> Result<AnnotsTarget, PdfError> {
    let entry = format!("{reference} 0 R");
    let Some(span) = entry_span(page, b"Annots")? else {
        return Ok(AnnotsTarget::Page(insert_into_dictionary(
            page,
            &format!("/Annots [{entry}]"),
            b"Annots",
        )?));
    };
    let value = page.get(span.clone()).ok_or(PdfError::MalformedValue)?;
    if value.starts_with(ARRAY_OPEN) {
        return Ok(AnnotsTarget::Page(append_to_array_value(
            page, span, &entry,
        )?));
    }
    // `/Annots 12 0 R`: the array is its own object.
    let array = complete_object_reference(value)?.ok_or(PdfError::MalformedValue)?;
    Ok(AnnotsTarget::Array(array.number))
}

/// `body` with ` entry` written before the closing `]` of the array
/// value at `span`, the span the value grammar measured, so the closing
/// delimiter is the array's own whatever white space or comments come
/// before it.
///
/// # Errors
/// [`PdfError::MalformedValue`] when the value at `span` is not one
/// complete array.
fn append_to_array_value(
    body: &[u8],
    span: core::ops::Range<usize>,
    entry: &str,
) -> Result<Vec<u8>, PdfError> {
    let value = body.get(span.clone()).ok_or(PdfError::MalformedValue)?;
    let mut parser = PdfValueParser::new(value);
    if !parser.consume(ARRAY_OPEN) {
        return Err(PdfError::MalformedValue);
    }
    parser.array_remainder(1)?;
    parser.require_end()?;
    let close = span.end.saturating_sub(ARRAY_CLOSE.len());
    let mut out = body.get(..close).unwrap_or_default().to_vec();
    out.extend_from_slice(b" ");
    out.extend_from_slice(entry.as_bytes());
    out.extend_from_slice(body.get(close..).unwrap_or_default());
    Ok(out)
}

/// `body`, the body of an array object, with ` entry` appended to the
/// array.
///
/// # Errors
/// [`PdfError::MalformedValue`] when the body is not one array.
pub(super) fn append_to_array_object(body: &[u8], entry: &str) -> Result<Vec<u8>, PdfError> {
    let mut parser = PdfValueParser::new(body);
    parser.skip_trivia();
    let span = parser.value(1)?;
    parser.require_end()?;
    append_to_array_value(body, span, entry)
}

/// Insert `entry` into the outermost dictionary of `object`, before its
/// closing `>>` as the dictionary grammar finds it.
///
/// # Errors
/// [`PdfError::MalformedValue`] when `object` does not open with a
/// dictionary or `key` is already one of its keys.
fn insert_into_dictionary(object: &[u8], entry: &str, key: &[u8]) -> Result<Vec<u8>, PdfError> {
    let dictionary = PdfDictionary::parse_leading(object)?;
    if dictionary.entry(key)?.is_some() {
        return Err(PdfError::MalformedValue);
    }
    let close = dictionary.closing;
    let mut out = object.get(..close).unwrap_or_default().to_vec();
    out.extend_from_slice(b"\n");
    out.extend_from_slice(entry.as_bytes());
    out.extend_from_slice(b"\n");
    out.extend_from_slice(object.get(close..).unwrap_or_default());
    Ok(out)
}
