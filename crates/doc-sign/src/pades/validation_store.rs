// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Document Security Store (`/DSS`) incremental updates for `PAdES` LTA.

use std::collections::HashSet;

use super::error::PdfError;
use super::index::{
    PdfDictionary, PdfIndex, PdfObjectReference, complete_object_reference, dictionary_integer,
    dictionary_reference, validation_references,
};
use super::trailer::push_xref_and_trailer;

/// Append a `/DSS` dictionary carrying the validation material.
///
/// `PAdES` keeps its long-term evidence in a Document Security Store at
/// the catalog level, not in the `CMS` (`EN 319 142-1 sec.5.4`). The
/// store is added in a further incremental update, *after* signing --
/// which is the point. The signature covers the revisions before it and
/// says nothing about this one, so evidence can be added to a signed
/// document years later without breaking anything, and by someone other
/// than the signer.
///
/// A validator reads the store, sees the signature covers only an
/// earlier revision, and checks that what came after is a permitted
/// addition rather than a change to the signed content.
///
/// # Errors
/// [`PdfError`] if the finished document cannot be re-read well enough
/// to extend it.
pub fn append_validation_store(
    signed_pdf: &[u8],
    certificates: &[Vec<u8>],
    ocsp_responses: &[Vec<u8>],
    crls: &[Vec<u8>],
) -> Result<Vec<u8>, PdfError> {
    if certificates.is_empty() && ocsp_responses.is_empty() && crls.is_empty() {
        return Ok(signed_pdf.to_vec());
    }
    let index = PdfIndex::parse(signed_pdf)?;
    let trailer = index.trailer();
    let catalog_reference =
        dictionary_reference(trailer, b"/Root").ok_or(PdfError::MissingCatalogReference)?;
    let mut next_object = dictionary_integer(trailer, b"/Size").unwrap_or(0).max(1);

    let mut out = signed_pdf.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let update_start = out.len();
    let mut update = Vec::new();
    let mut offsets: Vec<(PdfObjectReference, usize)> = Vec::new();

    // Streams carry binary DER without PDF-string transcoding.
    let numbers = ValidationObjectNumbers {
        certificates: emit_validation_blobs(
            certificates,
            &mut next_object,
            update_start,
            &mut update,
            &mut offsets,
        ),
        ocsp_responses: emit_validation_blobs(
            ocsp_responses,
            &mut next_object,
            update_start,
            &mut update,
            &mut offsets,
        ),
        crls: emit_validation_blobs(
            crls,
            &mut next_object,
            update_start,
            &mut update,
            &mut offsets,
        ),
    };

    let catalog = index
        .object_body_reference(catalog_reference)
        .ok_or(PdfError::MissingObject(catalog_reference.number))?;
    let plan = validation_store_plan(&index, &catalog, catalog_reference, next_object, &numbers)
        .map_err(|error| match error {
            PdfError::MalformedValue | PdfError::NestingTooDeep => {
                PdfError::UnreadableValidationStore
            }
            other => other,
        })?;
    next_object = plan.next_object;
    for (reference, body) in plan.objects {
        offsets.push((reference, update_start.saturating_add(update.len())));
        update.extend_from_slice(format!("{} obj\n", reference.header()).as_bytes());
        update.extend_from_slice(&body);
        update.extend_from_slice(b"\nendobj\n");
    }

    push_xref_and_trailer(
        &mut update,
        update_start,
        &mut offsets,
        next_object,
        catalog_reference,
        &index,
    )?;
    out.extend_from_slice(&update);
    Ok(out)
}

/// Object numbers assigned to the three validation-material categories.
struct ValidationObjectNumbers {
    certificates: Vec<u32>,
    ocsp_responses: Vec<u32>,
    crls: Vec<u32>,
}

/// Objects that make the newest catalog point at the merged store.
struct ValidationStorePlan {
    next_object: u32,
    objects: Vec<(PdfObjectReference, Vec<u8>)>,
}

/// Emit one stream for each distinct new evidence blob.
fn emit_validation_blobs(
    blobs: &[Vec<u8>],
    next_object: &mut u32,
    update_start: usize,
    update: &mut Vec<u8>,
    offsets: &mut Vec<(PdfObjectReference, usize)>,
) -> Vec<u32> {
    let unique = ordered_unique_blobs(blobs);
    let mut numbers = Vec::with_capacity(unique.len());
    for blob in unique {
        let number = *next_object;
        *next_object = (*next_object).saturating_add(1);
        offsets.push((
            PdfObjectReference::fresh(number),
            update_start.saturating_add(update.len()),
        ));
        update.extend_from_slice(
            format!("{number} 0 obj\n<< /Length {} >>\nstream\n", blob.len()).as_bytes(),
        );
        update.extend_from_slice(blob);
        update.extend_from_slice(b"\nendstream\nendobj\n");
        numbers.push(number);
    }
    numbers
}

/// Plan the store and catalog objects after the evidence streams exist.
fn validation_store_plan(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    catalog_reference: PdfObjectReference,
    next_object: u32,
    numbers: &ValidationObjectNumbers,
) -> Result<ValidationStorePlan, PdfError> {
    let dictionary = PdfDictionary::parse(catalog)?;
    let store_value = dictionary.entry(b"DSS")?.map(|entry| entry.value.clone());
    let Some(value_span) = store_value else {
        let store_number = next_object;
        let entry = format!("/DSS {store_number} 0 R");
        return Ok(ValidationStorePlan {
            next_object: next_object.saturating_add(1),
            objects: vec![
                (
                    PdfObjectReference::fresh(store_number),
                    validation_store_body(
                        &numbers.certificates,
                        &numbers.ocsp_responses,
                        &numbers.crls,
                    ),
                ),
                (
                    catalog_reference,
                    insert_dictionary_entry(catalog, dictionary.closing, entry.as_bytes()),
                ),
            ],
        });
    };

    let value = catalog
        .get(value_span.clone())
        .ok_or(PdfError::UnreadableValidationStore)?;
    if let Some(reference) = complete_object_reference(value)? {
        let store = index
            .object_body_reference(reference)
            .ok_or(PdfError::MissingObject(reference.number))?;
        let merged = merge_validation_store(
            index,
            store,
            &numbers.certificates,
            &numbers.ocsp_responses,
            &numbers.crls,
        )?;
        return Ok(ValidationStorePlan {
            next_object,
            objects: vec![(reference, merged)],
        });
    }

    let store_number = next_object;
    let merged = merge_validation_store(
        index,
        value.to_vec(),
        &numbers.certificates,
        &numbers.ocsp_responses,
        &numbers.crls,
    )?;
    let entry = format!("{store_number} 0 R");
    Ok(ValidationStorePlan {
        next_object: next_object.saturating_add(1),
        objects: vec![
            (PdfObjectReference::fresh(store_number), merged),
            (
                catalog_reference,
                replace_bytes(catalog, value_span, entry.as_bytes()),
            ),
        ],
    })
}

/// Add the new blobs to an existing `/DSS` dictionary.
///
/// A document signed a second time already has a store, and its arrays
/// have to be extended rather than replaced: the earlier signature's
/// evidence is still needed to validate the earlier signature.
fn merge_validation_store(
    index: &PdfIndex<'_>,
    store: Vec<u8>,
    certificates: &[u32],
    ocsp_responses: &[u32],
    crls: &[u32],
) -> Result<Vec<u8>, PdfError> {
    let mut merged = store;
    for (name, spelling, numbers) in [
        (b"Certs".as_slice(), "/Certs", certificates),
        (b"OCSPs".as_slice(), "/OCSPs", ocsp_responses),
        (b"CRLs".as_slice(), "/CRLs", crls),
    ] {
        let dictionary = PdfDictionary::parse(&merged)?;
        let existing = dictionary.entry(name)?;
        if existing.is_none() && numbers.is_empty() {
            continue;
        }
        let mut references = if let Some(entry) = existing {
            validation_references(index, &merged[entry.value.clone()])?
        } else {
            Vec::new()
        };
        references.extend(numbers.iter().map(|number| PdfObjectReference {
            number: *number,
            generation: 0,
        }));
        let references = ordered_unique_references(references);
        let replacement = reference_array_text(&references);
        merged = if let Some(entry) = existing {
            replace_bytes(&merged, entry.value.clone(), replacement.as_bytes())
        } else {
            let entry = format!("{spelling} {replacement}");
            insert_dictionary_entry(&merged, dictionary.closing, entry.as_bytes())
        };
    }
    Ok(merged)
}

/// Keep the first occurrence of each reference.
fn ordered_unique_references(
    references: impl IntoIterator<Item = PdfObjectReference>,
) -> Vec<PdfObjectReference> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for reference in references {
        if seen.insert(reference) {
            unique.push(reference);
        }
    }
    unique
}

/// A direct reference array, in stable first-seen order.
fn reference_array_text(references: &[PdfObjectReference]) -> String {
    let body = references
        .iter()
        .map(|reference| reference.rendered())
        .collect::<Vec<_>>()
        .join(" ");
    format!("[{body}]")
}

/// Replace one byte span without transcoding any retained PDF bytes.
fn replace_bytes(bytes: &[u8], span: core::ops::Range<usize>, replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        bytes
            .len()
            .saturating_sub(span.len())
            .saturating_add(replacement.len()),
    );
    out.extend_from_slice(&bytes[..span.start]);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&bytes[span.end..]);
    out
}

/// Insert one entry before the outer dictionary's closing delimiter.
fn insert_dictionary_entry(bytes: &[u8], closing: usize, entry: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().saturating_add(entry.len()).saturating_add(2));
    out.extend_from_slice(&bytes[..closing]);
    out.extend_from_slice(b"\n");
    out.extend_from_slice(entry);
    out.extend_from_slice(b"\n");
    out.extend_from_slice(&bytes[closing..]);
    out
}

/// Keep the first copy of each new evidence blob.
fn ordered_unique_blobs(blobs: &[Vec<u8>]) -> Vec<&[u8]> {
    let mut unique: Vec<&[u8]> = Vec::new();
    for blob in blobs {
        if !unique.contains(&blob.as_slice()) {
            unique.push(blob);
        }
    }
    unique
}

/// A fresh `/DSS` dictionary body referencing the emitted blob objects.
fn validation_store_body(certificates: &[u32], ocsp_responses: &[u32], crls: &[u32]) -> Vec<u8> {
    let mut store = Vec::from("<< /Type /DSS");
    for (key, numbers) in [
        ("/Certs", certificates),
        ("/OCSPs", ocsp_responses),
        ("/CRLs", crls),
    ] {
        if numbers.is_empty() {
            continue;
        }
        store.extend_from_slice(format!(" {key} [").as_bytes());
        for number in numbers {
            store.extend_from_slice(format!("{number} 0 R ").as_bytes());
        }
        store.extend_from_slice(b"]");
    }
    store.extend_from_slice(b" >>");
    store
}
