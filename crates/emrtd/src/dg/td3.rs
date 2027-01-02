// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed TD3 (passport, 2 lines × 44 characters = 88 bytes) MRZ parser and
//! ICAO Doc 9303 Part 4 check-digit verification.

use super::mrz_names::{MrzGivenName, MrzSurname};
use super::td1::{
    MrzDocumentCode, MrzFormat, MrzSex, ParsedMrz, TypedMrzError, verify_mrz_check_digit,
};
use crate::country::IcaoCountry;
use crate::iso8601::{MRZ_YYMMDD_LEN, MrzDate};

/// Total TD3 MRZ character length (2 lines × 44 characters; ICAO Doc 9303 Part 4).
pub(crate) const TD3_TOTAL_LEN: usize = 88;
const TD3_LINE_LEN: usize = 44;

// Line 1 positions (0..44)
const TD3_DOC_TYPE_END: usize = 2;
const TD3_ISSUING_END: usize = 5;

// Line 2 positions (0..44)
const TD3_DOC_NUM_END: usize = 9;
const TD3_DOC_NUM_CHECK_INDEX: usize = 9;
const TD3_NATIONALITY_START: usize = 10;
const TD3_NATIONALITY_END: usize = 13;
const TD3_DOB_START: usize = 13;
const TD3_DOB_END: usize = 19;
const TD3_DOB_CHECK_INDEX: usize = 19;
const TD3_SEX_INDEX: usize = 20;
const TD3_EXPIRY_START: usize = 21;
const TD3_EXPIRY_END: usize = 27;
const TD3_EXPIRY_CHECK_INDEX: usize = 27;
const TD3_OPTIONAL_START: usize = 28;
const TD3_OPTIONAL_END: usize = 42;
const TD3_OPTIONAL_CHECK_INDEX: usize = 42;
const TD3_COMPOSITE_CHECK_INDEX: usize = 43;

fn verify_td3_check_digits(line2: &[u8]) -> Result<(), TypedMrzError> {
    let doc_num = line2
        .get(0..TD3_DOC_NUM_END)
        .ok_or(TypedMrzError::Shape("td3_document_number"))?;
    let doc_cd = *line2
        .get(TD3_DOC_NUM_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("td3_document_number_check"))?;
    verify_mrz_check_digit(&[doc_num], doc_cd, "document_number")?;

    let dob = line2
        .get(TD3_DOB_START..TD3_DOB_END)
        .ok_or(TypedMrzError::Shape("td3_date_of_birth"))?;
    let dob_cd = *line2
        .get(TD3_DOB_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("td3_date_of_birth_check"))?;
    verify_mrz_check_digit(&[dob], dob_cd, "date_of_birth")?;

    let expiry = line2
        .get(TD3_EXPIRY_START..TD3_EXPIRY_END)
        .ok_or(TypedMrzError::Shape("td3_date_of_expiry"))?;
    let expiry_cd = *line2
        .get(TD3_EXPIRY_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("td3_date_of_expiry_check"))?;
    verify_mrz_check_digit(&[expiry], expiry_cd, "date_of_expiry")?;

    let optional = line2
        .get(TD3_OPTIONAL_START..TD3_OPTIONAL_END)
        .ok_or(TypedMrzError::Shape("td3_optional_data"))?;
    let optional_cd = *line2
        .get(TD3_OPTIONAL_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("td3_optional_data_check"))?;
    // Per ICAO Doc 9303 Part 4 section 4.2.2.2, when optional data is all
    // filler `<`, its check digit may be either `<` or `0`.
    let all_filler = optional.iter().all(|&b| b == b'<');
    if !(all_filler && optional_cd == b'<') {
        verify_mrz_check_digit(&[optional], optional_cd, "optional_data")?;
    }

    let composite_cd = *line2
        .get(TD3_COMPOSITE_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("td3_composite_check"))?;
    verify_mrz_check_digit(
        &[
            line2
                .get(0..=TD3_DOC_NUM_CHECK_INDEX)
                .ok_or(TypedMrzError::Shape("td3_composite_doc"))?,
            line2
                .get(TD3_DOB_START..=TD3_DOB_CHECK_INDEX)
                .ok_or(TypedMrzError::Shape("td3_composite_dob"))?,
            line2
                .get(TD3_EXPIRY_START..=TD3_OPTIONAL_CHECK_INDEX)
                .ok_or(TypedMrzError::Shape("td3_composite_exp_opt"))?,
        ],
        composite_cd,
        "composite",
    )
}

impl ParsedMrz {
    /// Parse a TD3 passport MRZ string (88 ASCII characters, whitespace stripped).
    ///
    /// # Errors
    /// Returns [`TypedMrzError`] if length, check digits, country, dates, or
    /// names are invalid.
    pub fn parse_td3(raw_input: &str) -> Result<Self, TypedMrzError> {
        let raw: String = raw_input
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if !raw.is_ascii() || raw.len() != TD3_TOTAL_LEN {
            return Err(TypedMrzError::Shape(
                "TD3 MRZ must be 88 ASCII characters after stripping whitespace",
            ));
        }
        let line1 = raw
            .get(0..TD3_LINE_LEN)
            .ok_or(TypedMrzError::Shape("td3_line1"))?;
        let line2 = raw
            .get(TD3_LINE_LEN..TD3_TOTAL_LEN)
            .ok_or(TypedMrzError::Shape("td3_line2"))?;
        let line2_bytes = line2.as_bytes();
        verify_td3_check_digits(line2_bytes)?;

        let document_type = MrzDocumentCode::parse(
            line1
                .get(0..TD3_DOC_TYPE_END)
                .ok_or(TypedMrzError::Shape("td3_document_type"))?,
        )?;
        let issuing_raw = line1
            .get(TD3_DOC_TYPE_END..TD3_ISSUING_END)
            .ok_or(TypedMrzError::Shape("td3_issuing_country"))?
            .trim_end_matches('<');
        let issuing_country = IcaoCountry::new(issuing_raw).map_err(TypedMrzError::Country)?;

        let name_field = line1
            .get(TD3_ISSUING_END..TD3_LINE_LEN)
            .ok_or(TypedMrzError::Shape("td3_name_field"))?;
        let (primary_raw, secondary_raw) = name_field
            .split_once("<<")
            .ok_or(TypedMrzError::Shape("TD3 MRZ line 1 missing << separator"))?;
        let primary_identifier = MrzSurname::new(primary_raw.trim_end_matches('<').to_owned())
            .map_err(TypedMrzError::Name)?;
        let secondary_trimmed = secondary_raw.trim_end_matches('<');
        let secondary_identifier = if secondary_trimmed.is_empty() {
            MrzGivenName::new("<".to_owned()).map_err(TypedMrzError::Name)?
        } else {
            MrzGivenName::new(secondary_trimmed.to_owned()).map_err(TypedMrzError::Name)?
        };

        let document_number = line2
            .get(0..TD3_DOC_NUM_END)
            .ok_or(TypedMrzError::Shape("td3_document_number"))?
            .trim_end_matches('<')
            .to_owned();
        if document_number.is_empty() {
            return Err(TypedMrzError::Shape("TD3 MRZ document number is empty"));
        }
        let nat_raw = line2
            .get(TD3_NATIONALITY_START..TD3_NATIONALITY_END)
            .ok_or(TypedMrzError::Shape("td3_nationality"))?
            .trim_end_matches('<');
        let nationality = IcaoCountry::new(nat_raw).map_err(TypedMrzError::Country)?;

        let dob_bytes: [u8; MRZ_YYMMDD_LEN] = line2_bytes
            .get(TD3_DOB_START..TD3_DOB_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(TypedMrzError::Shape("td3_date_of_birth"))?;
        let date_of_birth = MrzDate::from_mrz_yymmdd(dob_bytes).map_err(TypedMrzError::Date)?;

        let sex_byte = *line2_bytes
            .get(TD3_SEX_INDEX)
            .ok_or(TypedMrzError::Shape("td3_sex"))?;
        let sex = MrzSex::from_mrz_byte(sex_byte)
            .ok_or(TypedMrzError::Shape("invalid TD3 MRZ sex byte"))?;

        let exp_bytes: [u8; MRZ_YYMMDD_LEN] = line2_bytes
            .get(TD3_EXPIRY_START..TD3_EXPIRY_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(TypedMrzError::Shape("td3_date_of_expiry"))?;
        let date_of_expiry = MrzDate::from_mrz_yymmdd(exp_bytes).map_err(TypedMrzError::Date)?;

        let opt_trimmed = line2
            .get(TD3_OPTIONAL_START..TD3_OPTIONAL_END)
            .unwrap_or("")
            .trim_end_matches('<');
        let optional_data = (!opt_trimmed.is_empty()).then(|| opt_trimmed.to_owned());

        Ok(Self {
            format: MrzFormat::Td3,
            document_type,
            issuing_country,
            document_number,
            date_of_birth,
            sex,
            date_of_expiry,
            nationality,
            primary_identifier,
            secondary_identifier,
            optional_data,
            optional_data_2: None,
        })
    }
}

#[cfg(test)]
mod tests;
