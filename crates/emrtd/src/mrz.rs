// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ICAO 9303 TD1 Machine Readable Zone (MRZ) parser.

use refineid_ber::BerTlvAny;

const DG1_TAG: u16 = 0x61;
const TD1_LINE_LEN: usize = 30;
const TD1_TOTAL_LEN: usize = 90;

const LINE_TWO_OFFSET: usize = TD1_LINE_LEN;
const LINE_THREE_OFFSET: usize = 2 * TD1_LINE_LEN;

const DOC_TYPE_OFFSET: usize = 0;
const DOC_TYPE_END: usize = 2;
const ISSUING_COUNTRY_OFFSET: usize = 2;
const ISSUING_COUNTRY_END: usize = 5;

const DOB_OFFSET: usize = 0;
const DOB_END: usize = 6;
const SEX_CHAR_INDEX: usize = 7;
const EXPIRY_OFFSET: usize = 8;
const EXPIRY_END: usize = 14;
const NATIONALITY_OFFSET: usize = 15;
const NATIONALITY_END: usize = 18;

/// Parsed Machine Readable Zone data from a TD1 document (e.g. Finnish Identity Card).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMrzTd1 {
    /// Document type (e.g., "I", "ID").
    pub document_type: String,
    /// Issuing state or organization (3-letter code, e.g. "FIN").
    pub issuing_country: String,
    /// Verified full document number, including any TD1 continuation.
    pub document_number: String,
    /// Cardholder date of birth (YYMMDD).
    pub date_of_birth: String,
    /// Cardholder sex ('M', 'F', or '<').
    pub sex: char,
    /// Document expiry date (YYMMDD).
    pub expiry_date: String,
    /// Cardholder nationality (3-letter code, e.g. "FIN").
    pub nationality: String,
    /// Primary identifier / surname.
    pub primary_identifier: String,
    /// Secondary identifier / given names.
    pub secondary_identifier: String,
}

impl ParsedMrzTd1 {
    /// Parses a 90-byte TD1 MRZ from DG1 contents.
    #[must_use]
    pub fn parse(dg1_bytes: &[u8]) -> Option<Self> {
        let tlv = BerTlvAny::parse(dg1_bytes).ok()?;
        if tlv.tag() != DG1_TAG || tlv.size() != dg1_bytes.len() {
            return None;
        }

        let mrz_bytes = if let Ok(inner) = BerTlvAny::parse(tlv.value()) {
            if inner.size() != tlv.value().len() {
                return None;
            }
            inner.value()
        } else {
            tlv.value()
        };

        if mrz_bytes.len() != TD1_TOTAL_LEN {
            return None;
        }

        let line1_bytes = mrz_bytes.get(0..TD1_LINE_LEN)?;
        let line2_bytes = mrz_bytes.get(LINE_TWO_OFFSET..LINE_THREE_OFFSET)?;
        let (doc_number, _) = crate::dg::verify_td1_check_digits(line1_bytes, line2_bytes).ok()?;

        let line1 = core::str::from_utf8(line1_bytes).ok()?;
        let line2 = core::str::from_utf8(line2_bytes).ok()?;
        let line3 = core::str::from_utf8(mrz_bytes.get(LINE_THREE_OFFSET..TD1_TOTAL_LEN)?).ok()?;

        let doc_type = line1
            .get(DOC_TYPE_OFFSET..DOC_TYPE_END)?
            .trim_matches('<')
            .to_string();
        let issuing = line1
            .get(ISSUING_COUNTRY_OFFSET..ISSUING_COUNTRY_END)?
            .trim_matches('<')
            .to_string();
        let dob = line2.get(DOB_OFFSET..DOB_END)?.to_string();
        let sex = line2.chars().nth(SEX_CHAR_INDEX)?;
        let expiry = line2.get(EXPIRY_OFFSET..EXPIRY_END)?.to_string();
        let nationality = line2
            .get(NATIONALITY_OFFSET..NATIONALITY_END)?
            .trim_matches('<')
            .to_string();
        if doc_type.is_empty()
            || issuing.is_empty()
            || nationality.is_empty()
            || !expiry.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }

        let names_part = line3.trim_matches('<');
        let mut name_split = names_part.split("<<");
        let primary = name_split
            .next()
            .unwrap_or("")
            .replace('<', " ")
            .trim()
            .to_string();
        if primary.is_empty() {
            return None;
        }
        let secondary = name_split
            .next()
            .unwrap_or("")
            .replace('<', " ")
            .trim()
            .to_string();

        Some(Self {
            document_type: doc_type,
            issuing_country: issuing,
            document_number: doc_number,
            date_of_birth: dob,
            sex,
            expiry_date: expiry,
            nationality,
            primary_identifier: primary,
            secondary_identifier: secondary,
        })
    }
}

#[cfg(test)]
mod tests;
