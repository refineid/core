// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use super::plan::{DocumentPlan, State};
use super::types::{DocumentError, Format};
use crate::asic::{self, DataObject};
use crate::cades::{self, Encapsulation, SignerParameters, SigningTime};
use crate::pades::{self, SignatureMetadata};
use crate::verification::asic::percent_decode;
use crate::xades;

/// A [`SigningTime`] as the PDF date string `/M` wants.
///
/// `D:YYYYMMDDHHmmSS+00'00'` (ISO 32000-1 sec.7.9.4). The offset is
/// written out rather than left implicit: a PDF date with no zone is
/// local time by an unstated clock, which is not what was asserted.
fn pdf_date(time: SigningTime) -> String {
    format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}+00'00'",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}

/// Refuse names a container cannot carry.
///
/// `mimetype` and `META-INF/` belong to the container, and a repeated
/// name leaves a reader to choose which entry wins. Any of the three
/// lets an input file take the place of a manifest or a signature once
/// the archive is unpacked, so they are refused rather than mangled
/// into something unique.
fn check_object_names(objects: &[DataObject]) -> Result<(), DocumentError> {
    let mut seen: HashSet<String> = HashSet::with_capacity(objects.len());
    let mut decoded_names: HashSet<String> = HashSet::new();
    for object in objects {
        let name = object.name.as_str();
        let lower = name.to_lowercase();
        if unusable_object_name(name) || !seen.insert(lower.clone()) {
            return Err(DocumentError::UnusableObjectName);
        }
        let decoded_lower = percent_decode(name)
            .map(|decoded| decoded.to_lowercase())
            .filter(|decoded| decoded != &lower);
        if decoded_names.contains(&lower)
            || decoded_lower
                .as_ref()
                .is_some_and(|decoded| seen.contains(decoded) || decoded_names.contains(decoded))
        {
            return Err(DocumentError::UnusableObjectName);
        }
        if let Some(decoded) = decoded_lower {
            decoded_names.insert(decoded);
        }
    }
    Ok(())
}

fn unusable_object_name(name: &str) -> bool {
    name.is_empty()
        || name.eq_ignore_ascii_case("mimetype")
        || name.eq_ignore_ascii_case("META-INF")
        || name.len() >= "META-INF/".len()
            && name
                .get(.."META-INF/".len())
                .is_some_and(|head| head.eq_ignore_ascii_case("META-INF/"))
        || name.starts_with('/')
        || name.contains('\\')
        || name
            .split('/')
            .any(|component| component.is_empty() || component == "." || component == "..")
        || name.chars().any(char::is_control)
}

/// Build a signature of `format` over `objects`.
///
/// `metadata` is used only by [`Format::Pades`]; the other formats have
/// nowhere to record a reason or a location.
///
/// # Errors
/// [`DocumentError::NoInput`] for an empty set,
/// [`DocumentError::SingleFileOnly`] when a one-file format is given
/// several, and the format's own errors otherwise.
pub fn plan(
    format: Format,
    objects: Vec<DataObject>,
    parameters: &SignerParameters<'_>,
    metadata: &SignatureMetadata,
) -> Result<DocumentPlan, DocumentError> {
    if objects.is_empty() {
        return Err(DocumentError::NoInput);
    }
    if format.is_single_file() && objects.len() > 1 {
        return Err(DocumentError::SingleFileOnly {
            format,
            offered: objects.len(),
        });
    }
    if !format.is_single_file() {
        check_object_names(&objects)?;
    }

    let state = match format {
        Format::Cades | Format::CadesDetached => {
            // `is_single_file` was checked above, so there is exactly
            // one; `first` rather than an index keeps that provable.
            let (name, content) = objects
                .into_iter()
                .next()
                .map(|o| (o.name, o.content))
                .unwrap_or_default();
            let digest = parameters.digest_algorithm.digest(&content);
            let attributes = cades::signed_attributes(parameters, &digest);
            let encapsulation = if format == Format::Cades {
                Encapsulation::Attached
            } else {
                Encapsulation::Detached
            };
            State::Cades {
                name,
                attributes,
                encapsulation,
                content,
            }
        }
        Format::Pades => {
            let (name, pdf) = objects
                .into_iter()
                .next()
                .map(|o| (o.name, o.content))
                .unwrap_or_default();
            // `PAdES` keeps the claimed signing time in the signature
            // dictionary's `/M`, and `EN 319 142-1 table 1` forbids the
            // `CAdES` `signing-time` attribute alongside it. Carrying
            // both would be two records of one fact with two chances to
            // disagree, and a validator that finds the attribute grades
            // the result `PAdES-BES` rather than the baseline profile.
            //
            // So the time the caller gave moves from one to the other
            // here. The caller still states it once.
            let mut pdf_metadata = metadata.clone();
            if pdf_metadata.signing_time.is_none() {
                pdf_metadata.signing_time = parameters.signing_time.map(pdf_date);
            }
            let placeholder =
                pades::prepare(&pdf, &pdf_metadata, pades::DEFAULT_SIGNATURE_CAPACITY)?;
            let digest = placeholder.digest(parameters.digest_algorithm);
            let mut cms_parameters = *parameters;
            cms_parameters.signing_time = None;
            let attributes = cades::signed_attributes(&cms_parameters, &digest);
            State::Pades {
                name,
                attributes,
                placeholder: Box::new(placeholder),
            }
        }
        Format::AsicECades => {
            let container = asic::plan(objects, parameters.digest_algorithm);
            let digest = container.digest(parameters.digest_algorithm);
            let attributes = cades::signed_attributes(parameters, &digest);
            State::AsicECades {
                attributes,
                container,
            }
        }
        Format::AsicEXades => {
            let signature = xades::plan(&objects, parameters)?;
            State::AsicEXades { signature, objects }
        }
    };
    Ok(DocumentPlan { state })
}
