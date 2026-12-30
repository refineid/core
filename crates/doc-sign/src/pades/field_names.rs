// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `AcroForm` field-name discovery and PDF text-string decoding.

use std::collections::HashSet;

use super::error::PdfError;
use super::index::{
    FORM_FEED, HEX_DIGIT_BITS, HEX_DIGITS_PER_BYTE, PdfDictionary, PdfIndex, PdfObjectReference,
    PdfValueParser, complete_object_reference, validation_references,
};

/// Maximum number of field dictionaries inspected while choosing a
/// signature-field name.
const MAX_FORM_FIELD_OBJECTS: usize = 4_096;

/// Maximum `/Kids` depth in the `AcroForm` field tree.
const MAX_FORM_FIELD_DEPTH: usize = 64;

/// Maximum decoded byte length accepted for one partial field name.
pub(super) const MAX_FIELD_NAME_BYTES: usize = 4_096;

/// UTF-16 big-endian byte-order mark used by PDF text strings.
const UTF16_BE_BOM: &[u8] = &[0xFE, 0xFF];

/// UTF-8 byte-order mark admitted by PDF 2.0 text strings.
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Choose a top-level field name that is absent from the existing form.
///
/// Object numbers are unique, but field names are user-controlled text.
/// A document can therefore already contain `Signature5` even when the
/// next object happens to be object 5. Keep the old compact spelling
/// when it is available and add the first free numeric suffix when it
/// is not.
pub(super) fn unique_field_name(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    base: String,
) -> Result<String, PdfError> {
    let used = existing_field_names(index, catalog)?;
    if !used.contains(&base) {
        return Ok(base);
    }
    // The base is the first occurrence, so at most used.len() - 1
    // suffixes can already be occupied.
    const FIRST_DUPLICATE: usize = 2;
    for suffix in (FIRST_DUPLICATE..).take(used.len()) {
        let candidate = format!("{base}-{suffix}");
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Err(PdfError::UnreadableForm)
}

/// Fully-qualified `AcroForm` field names that can collide with an ASCII
/// top-level name emitted by this writer.
pub(super) fn existing_field_names(
    index: &PdfIndex<'_>,
    catalog: &[u8],
) -> Result<HashSet<String>, PdfError> {
    let catalog_dictionary =
        PdfDictionary::parse(catalog).map_err(|_ignored| PdfError::UnreadableForm)?;
    let Some(acroform_entry) = catalog_dictionary
        .entry(b"AcroForm")
        .map_err(|_ignored| PdfError::UnreadableForm)?
    else {
        return Ok(HashSet::new());
    };
    let acroform_value = catalog
        .get(acroform_entry.value.clone())
        .ok_or(PdfError::UnreadableForm)?;
    let acroform = if let Some(reference) =
        complete_object_reference(acroform_value).map_err(|_ignored| PdfError::UnreadableForm)?
    {
        index
            .object_body_reference(reference)
            .ok_or(PdfError::UnreadableForm)?
    } else {
        acroform_value.to_vec()
    };
    let acroform_dictionary =
        PdfDictionary::parse(&acroform).map_err(|_ignored| PdfError::UnreadableForm)?;
    let Some(fields_entry) = acroform_dictionary
        .entry(b"Fields")
        .map_err(|_ignored| PdfError::UnreadableForm)?
    else {
        return Ok(HashSet::new());
    };
    let roots = validation_references(index, &acroform[fields_entry.value.clone()])
        .map_err(|_ignored| PdfError::UnreadableForm)?;
    if roots.len() > MAX_FORM_FIELD_OBJECTS {
        return Err(PdfError::UnreadableForm);
    }

    let mut pending: Vec<(PdfObjectReference, Option<String>, usize)> = roots
        .into_iter()
        .rev()
        .map(|reference| (reference, Some(String::new()), 1))
        .collect();
    let mut visited = HashSet::new();
    let mut names = HashSet::new();
    while let Some((reference, parent_name, depth)) = pending.pop() {
        if depth > MAX_FORM_FIELD_DEPTH
            || visited.len() >= MAX_FORM_FIELD_OBJECTS
            || !visited.insert(reference)
        {
            return Err(PdfError::UnreadableForm);
        }
        let field = index
            .object_body_reference(reference)
            .ok_or(PdfError::UnreadableForm)?;
        let dictionary =
            PdfDictionary::parse(&field).map_err(|_ignored| PdfError::UnreadableForm)?;

        let name_entry = dictionary
            .entry(b"T")
            .map_err(|_ignored| PdfError::UnreadableForm)?;
        let field_name = if let Some(entry) = name_entry {
            let component = ascii_field_name(&field[entry.value.clone()])?;
            let qualified = qualified_field_name(parent_name.as_deref(), component.as_deref())?;
            if let Some(name) = qualified.as_ref()
                && !name.is_empty()
            {
                names.insert(name.clone());
            }
            qualified
        } else {
            parent_name
        };

        if let Some(kids_entry) = dictionary
            .entry(b"Kids")
            .map_err(|_ignored| PdfError::UnreadableForm)?
        {
            let children = validation_references(index, &field[kids_entry.value.clone()])
                .map_err(|_ignored| PdfError::UnreadableForm)?;
            if pending.len().saturating_add(children.len()) > MAX_FORM_FIELD_OBJECTS {
                return Err(PdfError::UnreadableForm);
            }
            pending.extend(
                children
                    .into_iter()
                    .rev()
                    .map(|child| (child, field_name.clone(), depth.saturating_add(1))),
            );
        }
    }
    Ok(names)
}

/// Join one partial field name to its parent without allowing the fully
/// qualified name to exceed the same bound as an individual component.
fn qualified_field_name(
    parent: Option<&str>,
    component: Option<&str>,
) -> Result<Option<String>, PdfError> {
    let (Some(parent), Some(component)) = (parent, component) else {
        return Ok(None);
    };
    let separator = usize::from(!parent.is_empty());
    let length = parent
        .len()
        .checked_add(separator)
        .and_then(|length| length.checked_add(component.len()))
        .ok_or(PdfError::UnreadableForm)?;
    if length > MAX_FIELD_NAME_BYTES {
        return Err(PdfError::UnreadableForm);
    }

    let mut qualified = String::with_capacity(length);
    qualified.push_str(parent);
    if separator == 1 {
        qualified.push('.');
    }
    qualified.push_str(component);
    Ok(Some(qualified))
}

/// Decode one PDF text string when its value can equal an ASCII name.
///
/// `None` means a well-formed non-ASCII name, which cannot collide with
/// the ASCII names generated here. Malformed strings are refused.
fn ascii_field_name(value: &[u8]) -> Result<Option<String>, PdfError> {
    let decoded = if value.starts_with(b"(") && value.ends_with(b")") {
        decode_literal_string(&value[1..value.len().saturating_sub(1)])?
    } else if value.starts_with(b"<") && value.ends_with(b">") && !value.starts_with(b"<<") {
        decode_hex_string(&value[1..value.len().saturating_sub(1)])?
    } else {
        return Err(PdfError::UnreadableForm);
    };
    if decoded.len() > MAX_FIELD_NAME_BYTES {
        return Err(PdfError::UnreadableForm);
    }

    if let Some(encoded) = decoded.strip_prefix(UTF16_BE_BOM) {
        let (pairs, remainder) = encoded.as_chunks::<{ size_of::<u16>() }>();
        if !remainder.is_empty() {
            return Err(PdfError::UnreadableForm);
        }
        let units: Vec<u16> = pairs.iter().copied().map(u16::from_be_bytes).collect();
        let text = String::from_utf16(&units).map_err(|_ignored| PdfError::UnreadableForm)?;
        return Ok(text.is_ascii().then_some(text));
    }
    if let Some(encoded) = decoded.strip_prefix(UTF8_BOM) {
        let text = core::str::from_utf8(encoded)
            .map_err(|_ignored| PdfError::UnreadableForm)?
            .to_owned();
        return Ok(text.is_ascii().then_some(text));
    }
    if decoded.is_ascii() {
        return String::from_utf8(decoded)
            .map(Some)
            .map_err(|_ignored| PdfError::UnreadableForm);
    }
    Ok(None)
}

/// ISO 32000-1 sec.7.3.4.2, Table 3. Literal strings admit backspace
/// and octal escapes of up to three digits.
const BACKSPACE: u8 = 8;
const OCTAL_RADIX: u8 = 8;
const MAX_OCTAL_DIGITS: usize = 3;

/// Decode the contents of a PDF literal string.
fn decode_literal_string(encoded: &[u8]) -> Result<Vec<u8>, PdfError> {
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut at = 0_usize;
    while let Some(byte) = encoded.get(at).copied() {
        at = at.saturating_add(1);
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        let escaped = encoded.get(at).copied().ok_or(PdfError::UnreadableForm)?;
        at = at.saturating_add(1);
        match escaped {
            b'n' => decoded.push(b'\n'),
            b'r' => decoded.push(b'\r'),
            b't' => decoded.push(b'\t'),
            b'b' => decoded.push(BACKSPACE),
            b'f' => decoded.push(FORM_FEED),
            b'\r' => {
                if encoded.get(at) == Some(&b'\n') {
                    at = at.saturating_add(1);
                }
            }
            b'\n' => {}
            b'0'..=b'7' => {
                let mut octal = escaped.saturating_sub(b'0');
                for _ in 1..MAX_OCTAL_DIGITS {
                    let Some(next @ b'0'..=b'7') = encoded.get(at).copied() else {
                        break;
                    };
                    at = at.saturating_add(1);
                    octal = octal
                        .checked_mul(OCTAL_RADIX)
                        .and_then(|value| value.checked_add(next.saturating_sub(b'0')))
                        .ok_or(PdfError::UnreadableForm)?;
                }
                decoded.push(octal);
            }
            other => decoded.push(other),
        }
        if decoded.len() > MAX_FIELD_NAME_BYTES {
            return Err(PdfError::UnreadableForm);
        }
    }
    Ok(decoded)
}

/// Decode the contents of a PDF hexadecimal string.
fn decode_hex_string(encoded: &[u8]) -> Result<Vec<u8>, PdfError> {
    let mut decoded = Vec::with_capacity(encoded.len().div_ceil(HEX_DIGITS_PER_BYTE));
    let mut high: Option<u8> = None;
    for byte in encoded.iter().copied() {
        if PdfValueParser::is_whitespace(byte) {
            continue;
        }
        let digit = PdfValueParser::hex_digit(byte).ok_or(PdfError::UnreadableForm)?;
        if let Some(first) = high.take() {
            decoded.push((first << HEX_DIGIT_BITS) | digit);
        } else {
            high = Some(digit);
        }
        if decoded.len() > MAX_FIELD_NAME_BYTES {
            return Err(PdfError::UnreadableForm);
        }
    }
    if let Some(first) = high {
        decoded.push(first << HEX_DIGIT_BITS);
    }
    Ok(decoded)
}
