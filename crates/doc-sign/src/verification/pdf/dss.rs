// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Reading the newest catalog's Document Security Store (`/DSS`).

use super::error::PdfReadError;
use crate::pades::index::{
    PdfDictionary, PdfIndex, complete_object_reference, dictionary_at, validation_references,
};
use crate::validation::ValidationMaterial;

/// Trailer key referencing the catalog (ISO 32000-1 sec.7.5.5).
const KEY_ROOT: &[u8] = b"Root";

/// Catalog key of the document security store
/// (`ETSI EN 319 142-1` V1.2.1 clause 5.4.2.2).
const KEY_DSS: &[u8] = b"DSS";

/// `/DSS` key listing certificate streams.
const KEY_CERTS: &[u8] = b"Certs";

/// `/DSS` key listing `OCSPResponse` streams.
const KEY_OCSPS: &[u8] = b"OCSPs";

/// `/DSS` key listing `CertificateList` streams.
const KEY_CRLS: &[u8] = b"CRLs";

/// The newest catalog's `/DSS` arrays, each entry's stream content.
pub(super) fn validation_store(
    index: &PdfIndex<'_>,
    trailer_bytes: &[u8],
    trailer: &PdfDictionary,
) -> Result<ValidationMaterial, PdfReadError> {
    const MALFORMED: PdfReadError = PdfReadError::Malformed("DSS");
    let root = trailer
        .entry(KEY_ROOT)
        .map_err(|error| PdfReadError::from_index(error, "trailer"))?
        .and_then(|entry| trailer_bytes.get(entry.value.clone()))
        .ok_or(PdfReadError::Malformed("trailer /Root"))?;
    let catalog_reference = complete_object_reference(root)
        .ok()
        .flatten()
        .ok_or(PdfReadError::Malformed("trailer /Root"))?;
    let catalog = index
        .object_body_reference(catalog_reference)
        .and_then(|body| dictionary_at(&body, 0))
        .map(|(dictionary, _end)| dictionary)
        .ok_or(PdfReadError::Malformed("catalog"))?;
    let parsed = PdfDictionary::parse(&catalog)
        .map_err(|error| PdfReadError::from_index(error, "catalog"))?;
    let Some(store_value) = parsed
        .entry(KEY_DSS)
        .map_err(|error| PdfReadError::from_index(error, "catalog"))?
        .and_then(|entry| catalog.get(entry.value.clone()))
    else {
        return Ok(ValidationMaterial::default());
    };

    let store = match complete_object_reference(store_value).map_err(|_ignored| MALFORMED)? {
        Some(reference) => index
            .object_body_reference(reference)
            .and_then(|body| dictionary_at(&body, 0))
            .map(|(dictionary, _end)| dictionary)
            .ok_or(MALFORMED)?,
        None => store_value.to_vec(),
    };
    let parsed =
        PdfDictionary::parse(&store).map_err(|error| PdfReadError::from_index(error, "DSS"))?;
    let category = |key: &[u8]| -> Result<Vec<Vec<u8>>, PdfReadError> {
        let Some(value) = parsed
            .entry(key)
            .map_err(|error| PdfReadError::from_index(error, "DSS"))?
            .and_then(|entry| store.get(entry.value.clone()))
        else {
            return Ok(Vec::new());
        };
        let references = validation_references(index, value)
            .map_err(|error| PdfReadError::from_index(error, "DSS"))?;
        references
            .into_iter()
            .map(|reference| {
                index
                    .stream_payload(reference)
                    .map_err(|error| PdfReadError::from_index(error, "DSS stream"))?
                    .ok_or(PdfReadError::Malformed("DSS stream"))
            })
            .collect()
    };
    Ok(ValidationMaterial {
        certificates: category(KEY_CERTS)?,
        ocsp_responses: category(KEY_OCSPS)?,
        crls: category(KEY_CRLS)?,
    })
}
