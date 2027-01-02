// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed TD1 MRZ parser (`ParsedMrz`), sex code (`MrzSex`), and ICAO Doc 9303
//! check-digit verification.

use core::fmt;

use super::mrz_names::{MrzGivenName, MrzNameError, MrzSurname};
use crate::country::{CountryError, IcaoCountry};
use crate::iso8601::{Iso8601Error, MRZ_YYMMDD_LEN, MrzDate};

/// MRZ sex code per ICAO 9303-3 section 4.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MrzSex {
    /// MRZ byte `M`.
    Male,
    /// MRZ byte `F`.
    Female,
    /// MRZ byte `<`.
    Unspecified,
}

impl MrzSex {
    /// Decode one MRZ sex byte (`M`, `F`, or `<`).
    #[must_use]
    pub const fn from_mrz_byte(byte: u8) -> Option<Self> {
        match byte {
            b'M' => Some(Self::Male),
            b'F' => Some(Self::Female),
            b'<' => Some(Self::Unspecified),
            _ => None,
        }
    }

    /// Encode as the single MRZ byte.
    #[must_use]
    pub const fn as_mrz_byte(self) -> u8 {
        match self {
            Self::Male => b'M',
            Self::Female => b'F',
            Self::Unspecified => b'<',
        }
    }

    /// Localization selector token (`"male"`, `"female"`, `"unspecified"`).
    #[must_use]
    pub const fn fluent_token(self) -> &'static str {
        match self {
            Self::Male => "male",
            Self::Female => "female",
            Self::Unspecified => "unspecified",
        }
    }
}

impl fmt::Display for MrzSex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Male => f.write_str("M"),
            Self::Female => f.write_str("F"),
            Self::Unspecified => f.write_str("<"),
        }
    }
}

/// ICAO Doc 9303 Machine Readable Zone layout format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MrzFormat {
    /// TD1: 3 lines × 30 characters (90 bytes), used on ID cards (ICAO Doc 9303 Part 5).
    Td1,
    /// TD3: 2 lines × 44 characters (88 bytes), used on passports (ICAO Doc 9303 Part 4).
    Td3,
}

/// ICAO Doc 9303 Parts 4 and 5, positions 1 and 2. A letter followed by
/// a subtype letter or a filler. This checks syntax, not the issuer's policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MrzDocumentCode(Box<str>);

impl MrzDocumentCode {
    pub(super) fn parse(field: &str) -> Result<Self, TypedMrzError> {
        match field.as_bytes() {
            [b'A'..=b'Z', b'A'..=b'Z' | b'<'] => Ok(Self(field.trim_end_matches('<').into())),
            _ => Err(TypedMrzError::Shape("document_type")),
        }
    }
}

/// Typed TD1 or TD3 MRZ parsed from `EF.DG1` (ICAO 9303 Parts 4 and 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMrz {
    /// Physical MRZ layout (`Td1` ID card or `Td3` passport).
    pub(super) format: MrzFormat,
    /// Document type code (for example `"ID"` or `"P"`).
    pub(super) document_type: MrzDocumentCode,
    /// ICAO issuing-state country code.
    pub issuing_country: IcaoCountry,
    /// Document number.
    pub document_number: String,
    /// Century-resolved MRZ date of birth.
    pub date_of_birth: MrzDate,
    /// Typed MRZ sex code.
    pub sex: MrzSex,
    /// Century-resolved MRZ date of expiry.
    pub date_of_expiry: MrzDate,
    /// ICAO nationality code.
    pub nationality: IcaoCountry,
    /// Transliterated surname.
    pub primary_identifier: MrzSurname,
    /// Transliterated given names.
    pub secondary_identifier: MrzGivenName,
    /// TD3 optional data or TD1 line 1 optional data, without trailing fillers.
    /// For an extended TD1 document number, holds any optional data following
    /// the continuation check digit and its terminating `<` filler.
    pub optional_data: Option<String>,
    /// Independent optional field on TD1 line 2, without trailing fillers.
    pub optional_data_2: Option<String>,
}

/// Failure when parsing a typed TD1 MRZ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedMrzError {
    /// Unexpected MRZ byte length or non-ASCII characters.
    Shape(&'static str),
    /// Check digit did not match the ICAO Doc 9303 weighted mod-10 calculation.
    CheckDigit(&'static str),
    /// Invalid country code in MRZ.
    Country(CountryError),
    /// Invalid date in MRZ.
    Date(Iso8601Error),
    /// Invalid name field in MRZ.
    Name(MrzNameError),
}

impl fmt::Display for TypedMrzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape(msg) => f.write_str(msg),
            Self::CheckDigit(field) => write!(f, "MRZ check digit mismatch: {field}"),
            Self::Country(err) => write!(f, "MRZ country: {err}"),
            Self::Date(err) => write!(f, "MRZ date: {err}"),
            Self::Name(err) => write!(f, "MRZ name: {err}"),
        }
    }
}

impl core::error::Error for TypedMrzError {}

const TD1_TOTAL_LEN: usize = 90;
const TD1_LINE_LEN: usize = 30;
const TD1_LINE2_END: usize = 60;
const DOC_TYPE_END: usize = 2;
const ISSUING_END: usize = 5;
const DOC_NUM_END: usize = 14;
const DOC_NUM_CHECK_INDEX: usize = 14;
const OPT_DATA_1_START: usize = 15;
const DOB_END: usize = 6;
const DOB_CHECK_INDEX: usize = 6;
const SEX_INDEX: usize = 7;
const EXPIRY_START: usize = 8;
const EXPIRY_END: usize = 14;
const EXPIRY_CHECK_INDEX: usize = 14;
const NATIONALITY_START: usize = 15;
const NATIONALITY_END: usize = 18;
const OPT_DATA_2_START: usize = 18;
const COMPOSITE_CHECK_INDEX: usize = 29;
const MRZ_CHECK_WEIGHTS: &[u32] = &[7, 3, 1];
const MRZ_CHECK_MODULUS: u32 = 10;
const MRZ_LETTER_OFFSET: u32 = 10;

fn mrz_char_value(byte: u8) -> Option<u32> {
    match byte {
        b'0'..=b'9' => Some(u32::from(byte - b'0')),
        b'A'..=b'Z' => Some(u32::from(byte - b'A') + MRZ_LETTER_OFFSET),
        b'<' => Some(0),
        _ => None,
    }
}

pub(crate) fn verify_mrz_check_digit(
    chunks: &[&[u8]],
    check_byte: u8,
    field: &'static str,
) -> Result<(), TypedMrzError> {
    if !check_byte.is_ascii_digit() {
        return Err(TypedMrzError::CheckDigit(field));
    }
    let expected = u32::from(check_byte - b'0');
    let mut sum = 0_u32;
    let mut index = 0_usize;
    for chunk in chunks {
        for &byte in *chunk {
            let value = mrz_char_value(byte).ok_or(TypedMrzError::CheckDigit(field))?;
            let weight = MRZ_CHECK_WEIGHTS[index % MRZ_CHECK_WEIGHTS.len()];
            sum += value * weight;
            index += 1;
        }
    }
    if sum % MRZ_CHECK_MODULUS != expected {
        return Err(TypedMrzError::CheckDigit(field));
    }
    Ok(())
}

/// Return the verified document number and any remaining TD1 line 1 optional
/// data (without trailing fillers).
pub(crate) fn verify_td1_check_digits(
    line1: &[u8],
    line2: &[u8],
) -> Result<(String, Option<String>), TypedMrzError> {
    let doc_num_slice = line1
        .get(ISSUING_END..DOC_NUM_END)
        .ok_or(TypedMrzError::Shape("document_number"))?;
    let doc_num_check = *line1
        .get(DOC_NUM_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("document_number_check"))?;
    let opt1 = line1
        .get(OPT_DATA_1_START..TD1_LINE_LEN)
        .ok_or(TypedMrzError::Shape("document_number_extended"))?;
    let mut document_number = core::str::from_utf8(doc_num_slice)
        .map_err(|_| TypedMrzError::Shape("document_number"))?
        .trim_end_matches('<')
        .to_owned();
    let optional_data_slice = if doc_num_check == b'<' {
        // ICAO Doc 9303 Part 5 section 4.2.2.1 Note j and section 4.2.4:
        // filler at position 15 marks an extended document number whose
        // continuation and check digit occupy the start of optional data 1,
        // followed by a `<` filler and any remaining optional data. When no
        // `<` appears in optional data 1, the entire field is treated as
        // continuation + check digit (23-character lenient upper bound).
        let ext_len = opt1.iter().position(|&b| b == b'<').unwrap_or(opt1.len());
        let Some((&ext_check, ext_rest)) = opt1.get(..ext_len).and_then(<[u8]>::split_last) else {
            return Err(TypedMrzError::CheckDigit("document_number"));
        };
        if ext_rest.is_empty() || doc_num_slice.contains(&b'<') {
            return Err(TypedMrzError::Shape("document_number_extended"));
        }
        verify_mrz_check_digit(&[doc_num_slice, ext_rest], ext_check, "document_number")?;
        document_number.push_str(
            core::str::from_utf8(ext_rest)
                .map_err(|_| TypedMrzError::Shape("document_number_extended"))?,
        );
        opt1.get(ext_len + 1..).unwrap_or(&[])
    } else {
        if document_number.is_empty() {
            return Err(TypedMrzError::Shape("document_number"));
        }
        verify_mrz_check_digit(&[doc_num_slice], doc_num_check, "document_number")?;
        opt1
    };
    let optional_data_str = core::str::from_utf8(optional_data_slice)
        .map_err(|_| TypedMrzError::Shape("optional_data"))?
        .trim_end_matches('<');
    let optional_data = (!optional_data_str.is_empty()).then(|| optional_data_str.to_owned());

    let dob_slice = line2
        .get(0..DOB_END)
        .ok_or(TypedMrzError::Shape("date_of_birth"))?;
    let dob_check = *line2
        .get(DOB_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("date_of_birth_check"))?;
    verify_mrz_check_digit(&[dob_slice], dob_check, "date_of_birth")?;

    let exp_slice = line2
        .get(EXPIRY_START..EXPIRY_END)
        .ok_or(TypedMrzError::Shape("date_of_expiry"))?;
    let exp_check = *line2
        .get(EXPIRY_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("date_of_expiry_check"))?;
    verify_mrz_check_digit(&[exp_slice], exp_check, "date_of_expiry")?;

    let composite_check = *line2
        .get(COMPOSITE_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("composite_check"))?;
    verify_mrz_check_digit(
        &[
            line1
                .get(ISSUING_END..TD1_LINE_LEN)
                .ok_or(TypedMrzError::Shape("line1_composite"))?,
            line2
                .get(0..=DOB_CHECK_INDEX)
                .ok_or(TypedMrzError::Shape("dob_composite"))?,
            line2
                .get(EXPIRY_START..=EXPIRY_CHECK_INDEX)
                .ok_or(TypedMrzError::Shape("expiry_composite"))?,
            line2
                .get(OPT_DATA_2_START..COMPOSITE_CHECK_INDEX)
                .ok_or(TypedMrzError::Shape("opt2_composite"))?,
        ],
        composite_check,
        "composite",
    )?;
    Ok((document_number, optional_data))
}

impl ParsedMrz {
    /// Layout admitted by the parser.
    #[must_use]
    pub const fn format(&self) -> MrzFormat {
        self.format
    }

    /// The checked document code without trailing filler.
    #[must_use]
    pub fn document_type(&self) -> &str {
        &self.document_type.0
    }

    /// Parse a TD1 MRZ string (90 ASCII characters, whitespace stripped).
    ///
    /// # Errors
    /// Returns [`TypedMrzError`] if length, country, dates, or names are
    /// invalid.
    pub fn parse_td1(raw_input: &str) -> Result<Self, TypedMrzError> {
        let raw: String = raw_input
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if !raw.is_ascii() || raw.len() != TD1_TOTAL_LEN {
            return Err(TypedMrzError::Shape(
                "TD1 MRZ must be 90 ASCII characters after stripping whitespace",
            ));
        }
        let line1 = raw
            .get(0..TD1_LINE_LEN)
            .ok_or(TypedMrzError::Shape("line1"))?;
        let line2 = raw
            .get(TD1_LINE_LEN..TD1_LINE2_END)
            .ok_or(TypedMrzError::Shape("line2"))?;
        let line3 = raw
            .get(TD1_LINE2_END..TD1_TOTAL_LEN)
            .ok_or(TypedMrzError::Shape("line3"))?;

        let document_type = MrzDocumentCode::parse(
            line1
                .get(0..DOC_TYPE_END)
                .ok_or(TypedMrzError::Shape("document_type"))?,
        )?;
        let issuing_raw = line1
            .get(DOC_TYPE_END..ISSUING_END)
            .ok_or(TypedMrzError::Shape("issuing_country"))?
            .trim_end_matches('<');
        let issuing_country = IcaoCountry::new(issuing_raw).map_err(TypedMrzError::Country)?;
        let line1_bytes = line1.as_bytes();
        let line2_bytes = line2.as_bytes();
        let (document_number, optional_data) = verify_td1_check_digits(line1_bytes, line2_bytes)?;

        let dob_bytes: [u8; MRZ_YYMMDD_LEN] = line2_bytes
            .get(0..DOB_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(TypedMrzError::Shape("date_of_birth"))?;
        let date_of_birth = MrzDate::from_mrz_yymmdd(dob_bytes).map_err(TypedMrzError::Date)?;

        let sex_byte = *line2_bytes
            .get(SEX_INDEX)
            .ok_or(TypedMrzError::Shape("sex"))?;
        let sex = MrzSex::from_mrz_byte(sex_byte)
            .ok_or(TypedMrzError::Shape("invalid TD1 MRZ sex byte"))?;

        let exp_bytes: [u8; MRZ_YYMMDD_LEN] = line2_bytes
            .get(EXPIRY_START..EXPIRY_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(TypedMrzError::Shape("date_of_expiry"))?;
        let date_of_expiry = MrzDate::from_mrz_yymmdd(exp_bytes).map_err(TypedMrzError::Date)?;

        let nat_raw = line2
            .get(NATIONALITY_START..NATIONALITY_END)
            .ok_or(TypedMrzError::Shape("nationality"))?
            .trim_end_matches('<');
        let nationality = IcaoCountry::new(nat_raw).map_err(TypedMrzError::Country)?;

        let (primary_raw, secondary_raw) = line3
            .split_once("<<")
            .ok_or(TypedMrzError::Shape("TD1 MRZ line 3 missing << separator"))?;
        let primary_identifier = MrzSurname::new(primary_raw.trim_end_matches('<').to_owned())
            .map_err(TypedMrzError::Name)?;
        let secondary_trimmed = secondary_raw.trim_end_matches('<');
        let secondary_identifier = if secondary_trimmed.is_empty() {
            MrzGivenName::new("<".to_owned()).map_err(TypedMrzError::Name)?
        } else {
            MrzGivenName::new(secondary_trimmed.to_owned()).map_err(TypedMrzError::Name)?
        };

        let optional_data_2 = line2
            .get(OPT_DATA_2_START..COMPOSITE_CHECK_INDEX)
            .map(|field| field.trim_end_matches('<'))
            .filter(|field| !field.is_empty())
            .map(str::to_owned);

        Ok(Self {
            format: MrzFormat::Td1,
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
            optional_data_2,
        })
    }

    /// Parse either a TD1 (90-char ID card) or TD3 (88-char passport) MRZ string.
    ///
    /// # Errors
    /// Returns [`TypedMrzError`] if length, check digits, country, dates, or
    /// names are invalid.
    pub fn parse_dg1_mrz(raw_input: &str) -> Result<Self, TypedMrzError> {
        let stripped_len = raw_input
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .count();
        match stripped_len {
            TD1_TOTAL_LEN => Self::parse_td1(raw_input),
            super::td3::TD3_TOTAL_LEN => Self::parse_td3(raw_input),
            _ => Err(TypedMrzError::Shape(
                "DG1 MRZ must be 90 ASCII characters (TD1) or 88 ASCII characters (TD3)",
            )),
        }
    }

    /// Localization selector token for sex.
    #[must_use]
    pub const fn gender_token(&self) -> &'static str {
        self.sex.fluent_token()
    }
}
