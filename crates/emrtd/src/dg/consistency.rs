// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ICAO Doc 9303 transliteration and cross-source identity consistency checks
//! across certificate subject DN, `EF.DG11`, and `EF.DG1` MRZ.

use refineid_cms::identity::{AdditionalName, FirstName, SecondName, Surname};

use super::fields::Dg11FullName;
use super::mrz_names::{MrzGivenName, MrzSurname};
use crate::iso8601::{DateOfBirth, MrzDate};

const fn transliterate_char(c: char) -> Option<&'static str> {
    Some(match c {
        'Ä' | 'ä' | 'Æ' | 'æ' => "AE",
        'Ö' | 'ö' | 'Ø' | 'ø' | 'Œ' | 'œ' => "OE",
        'Ü' | 'ü' => "UE",
        'ß' => "SS",
        'Å' | 'å' => "AA",
        'Þ' | 'þ' => "TH",
        'a' | 'À' | 'Á' | 'Â' | 'Ã' | 'à' | 'á' | 'â' | 'ã' => "A",
        'b' => "B",
        'c' | 'Ç' | 'ç' | 'Č' | 'č' | 'Ć' | 'ć' => "C",
        'd' | 'Ð' | 'ð' | 'Ď' | 'ď' => "D",
        'e' | 'È' | 'É' | 'Ê' | 'Ë' | 'è' | 'é' | 'ê' | 'ë' | 'Ě' | 'ě' => "E",
        'f' => "F",
        'g' => "G",
        'h' => "H",
        'i' | 'Ì' | 'Í' | 'Î' | 'Ï' | 'ì' | 'í' | 'î' | 'ï' => "I",
        'j' => "J",
        'k' => "K",
        'l' | 'Ł' | 'ł' | 'Ľ' | 'ľ' => "L",
        'm' => "M",
        'n' | 'Ñ' | 'ñ' | 'Ň' | 'ň' => "N",
        'o' | 'Ò' | 'Ó' | 'Ô' | 'Õ' | 'ò' | 'ó' | 'ô' | 'õ' => "O",
        'p' => "P",
        'q' => "Q",
        'r' | 'Ř' | 'ř' => "R",
        's' | 'Š' | 'š' | 'Ś' | 'ś' | 'Ş' | 'ş' => "S",
        't' | 'Ť' | 'ť' => "T",
        'u' | 'Ù' | 'Ú' | 'Û' | 'ù' | 'ú' | 'û' => "U",
        'v' => "V",
        'w' => "W",
        'x' => "X",
        'y' | 'Ý' | 'ý' | 'ÿ' => "Y",
        'z' | 'Ž' | 'ž' | 'Ź' | 'ź' | 'Ż' | 'ż' => "Z",
        _ => return None,
    })
}

fn transliterate_to_mrz(native: &str) -> String {
    let mut out = String::with_capacity(native.len());
    for c in native.chars() {
        match c {
            'A'..='Z' => out.push(c),
            ' ' | '-' => out.push('<'),
            '\'' => {}
            other => {
                if let Some(expansion) = transliterate_char(other) {
                    out.push_str(expansion);
                } else {
                    out.push('<');
                }
            }
        }
    }
    out
}

/// Cross-correlation verdict across certificate DN, DG11, and DG1 MRZ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EmrtdConsistency {
    /// Certificate subject surname equals DG11 parsed surname.
    pub cert_matches_dg11_surname: Option<bool>,
    /// Certificate subject given names equal DG11 parsed given names.
    pub cert_matches_dg11_given: Option<bool>,
    /// Certificate surname transliterates to DG1 MRZ primary identifier.
    pub cert_transliterates_to_mrz_surname: Option<bool>,
    /// Certificate given names transliterate to DG1 MRZ secondary identifier.
    pub cert_transliterates_to_mrz_given: Option<bool>,
    /// DG1 MRZ birth date equals DG11 birth date.
    pub mrz_dob_matches_dg11_dob: Option<bool>,
}

/// Borrowed inputs for [`verify_emrtd_consistency`].
#[derive(Debug, Clone, Copy)]
pub struct EmrtdConsistencyInputs<'a> {
    /// Certificate subject surname.
    pub cert_surname: Option<&'a Surname>,
    /// Certificate subject first given name.
    pub cert_first: Option<&'a FirstName>,
    /// Certificate subject second given name.
    pub cert_second: Option<&'a SecondName>,
    /// Certificate subject third and subsequent given names.
    pub cert_additional: &'a [AdditionalName],
    /// DG11 full native name.
    pub dg11_full_name: Option<&'a Dg11FullName>,
    /// DG11 date of birth.
    pub dg11_dob: Option<&'a DateOfBirth>,
    /// DG1 MRZ primary identifier.
    pub mrz_primary: Option<&'a MrzSurname>,
    /// DG1 MRZ secondary identifier.
    pub mrz_secondary: Option<&'a MrzGivenName>,
    /// DG1 MRZ date of birth.
    pub mrz_dob: Option<&'a MrzDate>,
}

/// Cross-correlate certificate subject DN, DG11, and DG1 MRZ fields.
#[must_use]
pub fn verify_emrtd_consistency(inputs: EmrtdConsistencyInputs<'_>) -> EmrtdConsistency {
    let mut report = EmrtdConsistency::default();
    let dg11_parts = inputs
        .dg11_full_name
        .and_then(Dg11FullName::try_split_into_parts);

    if let (Some(cert_sn), Some((dg_sn, _))) = (inputs.cert_surname, dg11_parts.as_ref()) {
        report.cert_matches_dg11_surname = Some(cert_sn == dg_sn);
    }

    if let Some((_, dg)) = dg11_parts.as_ref()
        && (inputs.cert_first.is_some() || dg.first.is_some())
    {
        let first_match = inputs.cert_first.map(FirstName::as_str) == dg.first.as_deref();
        let second_match = inputs.cert_second.map(SecondName::as_str) == dg.second.as_deref();
        let additional_match = inputs.cert_additional.len() == dg.additional.len()
            && inputs
                .cert_additional
                .iter()
                .zip(dg.additional.iter())
                .all(|(a, b)| a.as_str() == b.as_str());
        report.cert_matches_dg11_given = Some(first_match && second_match && additional_match);
    }

    if let (Some(cert_sn), Some(mrz_sn)) = (inputs.cert_surname, inputs.mrz_primary) {
        let expected = transliterate_to_mrz(cert_sn.as_str());
        let actual = mrz_sn.as_str().trim_end_matches('<');
        report.cert_transliterates_to_mrz_surname = Some(expected == actual);
    }

    if let Some(mrz_gn) = inputs.mrz_secondary {
        let mut parts: Vec<String> = Vec::new();
        if let Some(n) = inputs.cert_first {
            parts.push(transliterate_to_mrz(n.as_str()));
        }
        if let Some(n) = inputs.cert_second {
            parts.push(transliterate_to_mrz(n.as_str()));
        }
        for n in inputs.cert_additional {
            parts.push(transliterate_to_mrz(n.as_str()));
        }
        let expected = parts.join("<");
        if !expected.is_empty() {
            let actual = mrz_gn.as_str().trim_end_matches('<');
            report.cert_transliterates_to_mrz_given = Some(expected == actual);
        }
    }

    if let (Some(mrz), Some(dg)) = (inputs.mrz_dob, inputs.dg11_dob) {
        report.mrz_dob_matches_dg11_dob = Some(mrz.date() == dg.date());
    }

    report
}
