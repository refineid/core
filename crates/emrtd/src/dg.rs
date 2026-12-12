// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ICAO Doc 9303 eMRTD Data Group parsers (DG1 typed MRZ, DG7/DG11/DG12
//! images & metadata, DG14 `SecurityInfos`, DG15 Active Authentication SPKI)
//! and cross-source identity consistency verification (certificate DN vs DG11
//! vs DG1 MRZ).

use core::fmt;
use core::marker::PhantomData;
use core::ops::Deref;

use refineid_ber::{BerError, BerTag, BerTlv, BerTlvIter, Integer, Oid, Sequence, Set};
use refineid_cms::identity::{
    AdditionalName, FirstName, FreeTextError, GivenNamesText, NativeName, SecondName,
    SplitGivenNames, Surname, validate_free_text,
};
use refineid_cms::x509::SpkiDer;

use crate::country::{CountryError, IcaoCountry};
use crate::iso8601::{
    DateOfBirth, Iso8601Error, IssueDate, MRZ_YYMMDD_LEN, MrzDate, PersonalisationTime,
    YYYYMMDD_LEN, YYYYMMDDHHMMSS_LEN,
};

// ----- Image extraction (DG2 / DG7 / DG11 / DG12) -----

const JPEG_SOI_LEN: usize = 3;
const JP2_MAGIC_LEN: usize = 8;
const J2K_MAGIC_LEN: usize = 4;

/// JPEG SOI + marker prefix (`FF D8 FF`).
const JPEG_SOI_PREFIX: [u8; JPEG_SOI_LEN] = [0xFF, 0xD8, 0xFF];
/// JPEG 2000 JP2 signature box prefix (`00 00 00 0C 6A 50 20 20`).
const JP2_MAGIC_BOX: [u8; JP2_MAGIC_LEN] = [0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20];
/// Raw JPEG 2000 codestream SOC + SIZ marker (`FF 4F FF 51`).
const J2K_CODESTREAM_MAGIC: [u8; J2K_MAGIC_LEN] = [0xFF, 0x4F, 0xFF, 0x51];

/// Decoded image payload extracted from an eMRTD biometric or document group
/// (DG2 face, DG7 displayed signature, DG11 proof of citizenship, DG12 front
/// or rear image).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentImage {
    /// ISO/IEC 10918-1 JPEG image bytes starting at the SOI marker.
    Jpeg(Vec<u8>),
    /// ISO/IEC 15444-1 JPEG 2000 (JP2 box or raw codestream) bytes.
    Jpeg2000(Vec<u8>),
}

impl DocumentImage {
    /// Scan `envelope` for a JPEG or JPEG 2000 magic header and return the
    /// embedded image bytes starting at that header.
    #[must_use]
    pub fn extract(envelope: &[u8]) -> Option<Self> {
        if let Some(pos) = find_subslice(envelope, &JPEG_SOI_PREFIX) {
            return Some(Self::Jpeg(envelope.get(pos..)?.to_vec()));
        }
        if let Some(pos) = find_subslice(envelope, &JP2_MAGIC_BOX) {
            return Some(Self::Jpeg2000(envelope.get(pos..)?.to_vec()));
        }
        if let Some(pos) = find_subslice(envelope, &J2K_CODESTREAM_MAGIC) {
            return Some(Self::Jpeg2000(envelope.get(pos..)?.to_vec()));
        }
        None
    }

    /// Borrow the raw encoded image bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Jpeg(b) | Self::Jpeg2000(b) => b,
        }
    }

    /// Canonical filename extension (`"jpg"` or `"jp2"`).
    #[must_use]
    pub const fn extension(&self) -> &'static str {
        match self {
            Self::Jpeg(_) => "jpg",
            Self::Jpeg2000(_) => "jp2",
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ----- Distinct DG11 / DG12 free-text newtypes -----

/// Validated free-text field from DG11 or DG12, parameterized by marker type
/// `K` so distinct fields cannot be swapped at compile time.
pub struct DgText<K>(String, PhantomData<K>);

impl<K> fmt::Debug for DgText<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DgText").field(&self.0).finish()
    }
}

impl<K> Clone for DgText<K> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), PhantomData)
    }
}

impl<K> PartialEq for DgText<K> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<K> Eq for DgText<K> {}

impl<K> core::hash::Hash for DgText<K> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl<K> DgText<K> {
    /// Validate and construct a new DG text field.
    ///
    /// # Errors
    /// Returns [`FreeTextError`] when empty, overlength, or carrying forbidden
    /// control/bidi/invisible code points.
    pub fn new(value: String) -> Result<Self, FreeTextError> {
        validate_free_text(&value)?;
        Ok(Self(value, PhantomData))
    }

    /// Borrow the validated text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<K> Deref for DgText<K> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl<K> AsRef<str> for DgText<K> {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<K> fmt::Display for DgText<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Marker types distinguishing DG11 and DG12 free-text fields.
pub mod field_kind {
    /// Marker for [`super::Title`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TitleKind;
    /// Marker for [`super::Profession`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct ProfessionKind;
    /// Marker for [`super::PersonalSummary`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct PersonalSummaryKind;
    /// Marker for [`super::PlaceOfBirth`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct PlaceOfBirthKind;
    /// Marker for [`super::PermanentAddress`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct PermanentAddressKind;
    /// Marker for [`super::Telephone`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TelephoneKind;
    /// Marker for [`super::CustodyInformation`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct CustodyInformationKind;
    /// Marker for [`super::OtherTdNumber`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct OtherTdNumberKind;
    /// Marker for [`super::OtherName`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct OtherNameKind;
    /// Marker for [`super::Dg11FullName`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Dg11FullNameKind;
    /// Marker for [`super::PersonalNumber`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct PersonalNumberKind;
    /// Marker for [`super::IssuingAuthority`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct IssuingAuthorityKind;
    /// Marker for [`super::Endorsements`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct EndorsementsKind;
    /// Marker for [`super::TaxExit`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TaxExitKind;
    /// Marker for [`super::OtherPerson`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct OtherPersonKind;
    /// Marker for [`super::PersonalisationDeviceSerial`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct PersonalisationDeviceSerialKind;
}

/// Honorific title (DG11 tag `5F 14`).
pub type Title = DgText<field_kind::TitleKind>;
/// Profession / occupation (DG11 tag `5F 13`).
pub type Profession = DgText<field_kind::ProfessionKind>;
/// Personal summary (DG11 tag `5F 15`).
pub type PersonalSummary = DgText<field_kind::PersonalSummaryKind>;
/// Place of birth (DG11 tag `5F 11`).
pub type PlaceOfBirth = DgText<field_kind::PlaceOfBirthKind>;
/// Permanent address (DG11 tag `5F 42`).
pub type PermanentAddress = DgText<field_kind::PermanentAddressKind>;
/// Telephone number (DG11 tag `5F 12`).
pub type Telephone = DgText<field_kind::TelephoneKind>;
/// Custody information (DG11 tag `5F 18`).
pub type CustodyInformation = DgText<field_kind::CustodyInformationKind>;
/// Other valid travel-document number (DG11 tag `5F 17`).
pub type OtherTdNumber = DgText<field_kind::OtherTdNumberKind>;
/// Alternative / former name (DG11 tag `5F 0F`).
pub type OtherName = DgText<field_kind::OtherNameKind>;
/// Full native name (DG11 tag `5F 0E`).
pub type Dg11FullName = DgText<field_kind::Dg11FullNameKind>;
/// Issuing-state personal number (DG11 tag `5F 10`).
pub type PersonalNumber = DgText<field_kind::PersonalNumberKind>;
/// Issuing authority (DG12 tag `5F 19`).
pub type IssuingAuthority = DgText<field_kind::IssuingAuthorityKind>;
/// Endorsements / observations (DG12 tag `5F 1B`).
pub type Endorsements = DgText<field_kind::EndorsementsKind>;
/// Tax / exit requirements (DG12 tag `5F 1C`).
pub type TaxExit = DgText<field_kind::TaxExitKind>;
/// Name of other person (DG12 tag `5F 1A`).
pub type OtherPerson = DgText<field_kind::OtherPersonKind>;
/// Personalisation system serial number (DG12 tag `5F 56`).
pub type PersonalisationDeviceSerial = DgText<field_kind::PersonalisationDeviceSerialKind>;

impl Dg11FullName {
    /// Decompose a DG11 `5F 0E` full name into `(Surname, SplitGivenNames)`.
    #[must_use]
    pub fn try_split_into_parts(&self) -> Option<(Surname, SplitGivenNames)> {
        const MIN_FALLBACK_NAME_TOKENS: usize = 2;

        let raw = self.as_str();
        let (surname_raw, given_raw) = if let Some((s, g)) = raw.split_once("<<") {
            (
                s.replace('<', " ").trim().to_owned(),
                g.replace('<', " ").trim().to_owned(),
            )
        } else {
            let tokens: Vec<&str> = raw.split_whitespace().collect();
            if tokens.len() < MIN_FALLBACK_NAME_TOKENS {
                return None;
            }
            let (last, rest) = tokens.split_last()?;
            ((*last).to_owned(), rest.join(" "))
        };
        if surname_raw.is_empty() || given_raw.is_empty() {
            return None;
        }
        let surname = Surname::new(surname_raw).ok()?;
        let given_text = GivenNamesText::new(given_raw).ok()?;
        let given = given_text.split();
        given.first.as_ref()?;
        Some((surname, given))
    }
}

// ----- MRZ names, sex, TD1 parser, transliteration & consistency -----

/// Maximum byte length of a single MRZ identifier (ICAO 9303-3).
pub const MRZ_NAME_MAX_BYTES: usize = 39;

/// Error returned when validating an MRZ identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrzNameError {
    /// Input was empty.
    Empty,
    /// Input exceeded [`MRZ_NAME_MAX_BYTES`].
    TooLong {
        /// Actual byte length.
        got: usize,
        /// Cap breached.
        max: usize,
    },
    /// Byte outside uppercase ASCII `A..=Z` or filler `<`.
    InvalidChar {
        /// Zero-based byte offset.
        at: usize,
        /// Offending byte.
        byte: u8,
    },
}

impl fmt::Display for MrzNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("MRZ name cannot be empty"),
            Self::TooLong { got, max } => {
                write!(f, "MRZ name length {got} bytes exceeds maximum {max}")
            }
            Self::InvalidChar { at, byte } => {
                write!(
                    f,
                    "MRZ name byte {byte:#04x} at index {at} is not in [A-Z<]"
                )
            }
        }
    }
}

impl core::error::Error for MrzNameError {}

fn validate_mrz_name(value: &str) -> Result<(), MrzNameError> {
    if value.is_empty() {
        return Err(MrzNameError::Empty);
    }
    if value.len() > MRZ_NAME_MAX_BYTES {
        return Err(MrzNameError::TooLong {
            got: value.len(),
            max: MRZ_NAME_MAX_BYTES,
        });
    }
    for (at, byte) in value.bytes().enumerate() {
        if !(byte.is_ascii_uppercase() || byte == b'<') {
            return Err(MrzNameError::InvalidChar { at, byte });
        }
    }
    Ok(())
}

/// MRZ primary identifier (surname), transliterated (`A-Z` and `<`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MrzSurname(String);

impl MrzSurname {
    /// Validate and construct an [`MrzSurname`].
    ///
    /// # Errors
    /// Returns [`MrzNameError`] if empty, overlength, or containing invalid
    /// characters.
    pub fn new(value: String) -> Result<Self, MrzNameError> {
        validate_mrz_name(&value)?;
        Ok(Self(value))
    }

    /// Borrow the raw MRZ surname (`A-Z` and `<`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Render inner `<` fillers as spaces and trim trailing fillers.
    #[must_use]
    pub fn spaced(&self) -> String {
        self.0.trim_end_matches('<').replace('<', " ")
    }

    /// Title-cased approximation when DG11 is unavailable.
    ///
    /// # Errors
    /// Returns [`FreeTextError`] if the spaced form is empty.
    pub fn to_native(&self) -> Result<NativeName, FreeTextError> {
        NativeName::from_legacy_uppercase(&self.spaced())
    }
}

impl Deref for MrzSurname {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for MrzSurname {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MrzSurname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// MRZ secondary identifier (given names), transliterated (`A-Z` and `<`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MrzGivenName(String);

impl MrzGivenName {
    /// Validate and construct an [`MrzGivenName`].
    ///
    /// # Errors
    /// Returns [`MrzNameError`] if empty, overlength, or containing invalid
    /// characters.
    pub fn new(value: String) -> Result<Self, MrzNameError> {
        validate_mrz_name(&value)?;
        Ok(Self(value))
    }

    /// Borrow the raw MRZ given names (`A-Z` and `<`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Render inner `<` fillers as spaces and trim trailing fillers.
    #[must_use]
    pub fn spaced(&self) -> String {
        self.0.trim_end_matches('<').replace('<', " ")
    }

    /// Title-cased approximation when DG11 is unavailable.
    ///
    /// # Errors
    /// Returns [`FreeTextError`] if the spaced form is empty.
    pub fn to_native(&self) -> Result<NativeName, FreeTextError> {
        NativeName::from_legacy_uppercase(&self.spaced())
    }
}

impl Deref for MrzGivenName {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for MrzGivenName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MrzGivenName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// MRZ sex code per ICAO 9303-3 section 4.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MrzSex {
    /// MRZ byte `M`.
    Male,
    /// MRZ byte `F`.
    Female,
    /// MRZ byte `<` (or any unknown byte).
    Unspecified,
}

impl MrzSex {
    /// Decode one MRZ sex byte.
    #[must_use]
    pub const fn from_mrz_byte(byte: u8) -> Self {
        match byte {
            b'M' => Self::Male,
            b'F' => Self::Female,
            _ => Self::Unspecified,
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

/// Typed TD1 MRZ parsed from `EF.DG1` (ICAO 9303-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMrz {
    /// Whitespace-stripped 90-character TD1 MRZ string.
    pub raw: String,
    /// Document type code (for example `"ID"`).
    pub document_type: String,
    /// ICAO issuing-state country code.
    pub issuing_country: IcaoCountry,
    /// Document number (positions 5..14 of line 1).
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

fn verify_mrz_check_digit(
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

pub(crate) fn verify_td1_check_digits(line1: &[u8], line2: &[u8]) -> Result<(), TypedMrzError> {
    let doc_num_slice = line1
        .get(ISSUING_END..DOC_NUM_END)
        .ok_or(TypedMrzError::Shape("document_number"))?;
    let doc_num_check = *line1
        .get(DOC_NUM_CHECK_INDEX)
        .ok_or(TypedMrzError::Shape("document_number_check"))?;
    if doc_num_check == b'<' {
        // ICAO Doc 9303 Part 5 section 4.2.2.2 extended document number:
        // filler at position 14, continuation + check digit in optional data 1.
        let opt1 = line1
            .get(OPT_DATA_1_START..TD1_LINE_LEN)
            .ok_or(TypedMrzError::Shape("document_number_extended"))?;
        let ext_len = opt1
            .iter()
            .rposition(|&b| b != b'<')
            .map_or(0, |pos| pos + 1);
        let Some((&ext_check, ext_rest)) = opt1.get(..ext_len).and_then(<[u8]>::split_last) else {
            return Err(TypedMrzError::CheckDigit("document_number"));
        };
        verify_mrz_check_digit(&[doc_num_slice, ext_rest], ext_check, "document_number")?;
    } else {
        verify_mrz_check_digit(&[doc_num_slice], doc_num_check, "document_number")?;
    }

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
    )
}

impl ParsedMrz {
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

        let document_type = line1
            .get(0..DOC_TYPE_END)
            .ok_or(TypedMrzError::Shape("document_type"))?
            .trim_end_matches('<')
            .to_owned();
        let issuing_raw = line1
            .get(DOC_TYPE_END..ISSUING_END)
            .ok_or(TypedMrzError::Shape("issuing_country"))?
            .trim_end_matches('<');
        let issuing_country = IcaoCountry::new(issuing_raw).map_err(TypedMrzError::Country)?;
        let document_number = line1
            .get(ISSUING_END..DOC_NUM_END)
            .ok_or(TypedMrzError::Shape("document_number"))?
            .trim_end_matches('<')
            .to_owned();

        let line1_bytes = line1.as_bytes();
        let line2_bytes = line2.as_bytes();
        verify_td1_check_digits(line1_bytes, line2_bytes)?;

        let dob_bytes: [u8; MRZ_YYMMDD_LEN] = line2_bytes
            .get(0..DOB_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(TypedMrzError::Shape("date_of_birth"))?;
        let date_of_birth = MrzDate::from_mrz_yymmdd(dob_bytes).map_err(TypedMrzError::Date)?;

        let sex_byte = *line2_bytes
            .get(SEX_INDEX)
            .ok_or(TypedMrzError::Shape("sex"))?;
        let sex = MrzSex::from_mrz_byte(sex_byte);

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

        let (primary_raw, secondary_raw) = line3.split_once("<<").unwrap_or((line3, ""));
        let primary_identifier = MrzSurname::new(primary_raw.trim_end_matches('<').to_owned())
            .map_err(TypedMrzError::Name)?;
        let secondary_trimmed = secondary_raw.trim_end_matches('<');
        let secondary_identifier = if secondary_trimmed.is_empty() {
            MrzGivenName::new("<".to_owned()).map_err(TypedMrzError::Name)?
        } else {
            MrzGivenName::new(secondary_trimmed.to_owned()).map_err(TypedMrzError::Name)?
        };

        Ok(Self {
            raw,
            document_type,
            issuing_country,
            document_number,
            date_of_birth,
            sex,
            date_of_expiry,
            nationality,
            primary_identifier,
            secondary_identifier,
        })
    }

    /// Localization selector token for sex.
    #[must_use]
    pub const fn gender_token(&self) -> &'static str {
        self.sex.fluent_token()
    }
}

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

// ----- DG11 / DG12 / DG14 / DG15 parsers -----

#[derive(Debug, Clone, Copy)]
struct Dg1Wrapper;
impl BerTag for Dg1Wrapper {
    const TAG: u16 = 0x61;
}

#[derive(Debug, Clone, Copy)]
struct Dg11Wrapper;
impl BerTag for Dg11Wrapper {
    const TAG: u16 = 0x6B;
}

#[derive(Debug, Clone, Copy)]
struct Dg12Wrapper;
impl BerTag for Dg12Wrapper {
    const TAG: u16 = 0x6C;
}

#[derive(Debug, Clone, Copy)]
struct Dg14Wrapper;
impl BerTag for Dg14Wrapper {
    const TAG: u16 = 0x6E;
}

#[derive(Debug, Clone, Copy)]
struct Dg15Wrapper;
impl BerTag for Dg15Wrapper {
    const TAG: u16 = 0x6F;
}

#[derive(Debug, Clone, Copy)]
struct Dg1xContainerA0;
impl BerTag for Dg1xContainerA0 {
    const TAG: u16 = 0xA0;
}

const TAG_DG1_MRZ: u16 = 0x5F1F;

const TAG_DG11_FULL_NAME: u16 = 0x5F0E;
const TAG_DG11_OTHER_NAMES: u16 = 0x5F0F;
const TAG_DG11_PERSONAL_NUMBER: u16 = 0x5F10;
const TAG_DG11_PLACE_OF_BIRTH: u16 = 0x5F11;
const TAG_DG11_TELEPHONE: u16 = 0x5F12;
const TAG_DG11_PROFESSION: u16 = 0x5F13;
const TAG_DG11_TITLE: u16 = 0x5F14;
const TAG_DG11_PERSONAL_SUMMARY: u16 = 0x5F15;
const TAG_DG11_PROOF_OF_CITIZENSHIP: u16 = 0x5F16;
const TAG_DG11_OTHER_TD_NUMBERS: u16 = 0x5F17;
const TAG_DG11_CUSTODY_INFORMATION: u16 = 0x5F18;
const TAG_DG11_FULL_DATE_OF_BIRTH: u16 = 0x5F2B;
const TAG_DG11_PERMANENT_ADDRESS: u16 = 0x5F42;

const TAG_DG12_ISSUING_AUTHORITY: u16 = 0x5F19;
const TAG_DG12_NAME_OF_OTHER_PERSON: u16 = 0x5F1A;
const TAG_DG12_ENDORSEMENTS: u16 = 0x5F1B;
const TAG_DG12_TAX_EXIT: u16 = 0x5F1C;
const TAG_DG12_IMAGE_FRONT: u16 = 0x5F1D;
const TAG_DG12_IMAGE_REAR: u16 = 0x5F1E;
const TAG_DG12_DATE_OF_ISSUE: u16 = 0x5F26;
const TAG_DG12_PERSONALISATION_TIME: u16 = 0x5F55;
const TAG_DG12_PERSONALISATION_DEVICE_SERIAL: u16 = 0x5F56;

/// Extract the ASCII MRZ string from raw `EF.DG1` wire bytes (`[APPLICATION 1]`
/// containing `5F 1F`).
#[must_use]
pub fn extract_dg1_mrz_string(dg1_der: &[u8]) -> Option<String> {
    let outer = BerTlv::<Dg1Wrapper>::parse(dg1_der).ok()?;
    for item in BerTlvIter::new(outer.value()) {
        let Ok(tlv) = item else { continue };
        if tlv.tag() == TAG_DG1_MRZ {
            return core::str::from_utf8(tlv.value()).ok().map(str::to_owned);
        }
    }
    None
}

/// Decoded `EF.DG11` additional personal data (ICAO 9303-10 Table 71).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdditionalPersonalData {
    /// Native full name (`5F 0E`).
    pub full_name: Option<Dg11FullName>,
    /// Alternative / former names (`5F 0F` under `A0`).
    pub other_names: Vec<OtherName>,
    /// Issuing-state personal number (`5F 10`).
    pub personal_number: Option<PersonalNumber>,
    /// Full date of birth (`5F 2B`, `YYYYMMDD`).
    pub full_date_of_birth: Option<DateOfBirth>,
    /// Place of birth (`5F 11`).
    pub place_of_birth: Option<PlaceOfBirth>,
    /// Permanent address (`5F 42`).
    pub permanent_address: Option<PermanentAddress>,
    /// Telephone number (`5F 12`).
    pub telephone: Option<Telephone>,
    /// Profession (`5F 13`).
    pub profession: Option<Profession>,
    /// Title (`5F 14`).
    pub title: Option<Title>,
    /// Personal summary (`5F 15`).
    pub personal_summary: Option<PersonalSummary>,
    /// Proof of citizenship image (`5F 16`).
    pub proof_of_citizenship: Option<DocumentImage>,
    /// Other valid travel-document numbers (`5F 17`).
    pub other_td_numbers: Vec<OtherTdNumber>,
    /// Custody information (`5F 18`).
    pub custody_information: Option<CustodyInformation>,
}

/// Decoded `EF.DG12` additional document data (ICAO 9303-10 Table 73).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdditionalDocumentData {
    /// Issuing authority (`5F 19`).
    pub issuing_authority: Option<IssuingAuthority>,
    /// Date of issue (`5F 26`, `YYYYMMDD`).
    pub date_of_issue: Option<IssueDate>,
    /// Other persons referenced (`5F 1A` under `A0`).
    pub other_persons: Vec<OtherPerson>,
    /// Endorsements / observations (`5F 1B`).
    pub endorsements: Option<Endorsements>,
    /// Tax / exit requirements (`5F 1C`).
    pub tax_exit: Option<TaxExit>,
    /// Front of document image (`5F 1D`).
    pub image_front: Option<DocumentImage>,
    /// Rear of document image (`5F 1E`).
    pub image_rear: Option<DocumentImage>,
    /// Document personalisation timestamp (`5F 55`, `YYYYMMDDhhmmss`).
    pub personalisation_time: Option<PersonalisationTime>,
    /// Personalisation device serial (`5F 56`).
    pub personalisation_device_serial: Option<PersonalisationDeviceSerial>,
}

fn read_utf8_trimmed(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// Parse raw `EF.DG11` wire bytes into [`AdditionalPersonalData`].
///
/// # Errors
/// Returns [`BerError`] if the outer `[APPLICATION 11]` envelope is invalid.
pub fn parse_dg11(dg11_der: &[u8]) -> Result<AdditionalPersonalData, BerError> {
    let outer = BerTlv::<Dg11Wrapper>::parse(dg11_der)?;
    let mut out = AdditionalPersonalData::default();
    for entry in BerTlvIter::new(outer.value()) {
        let Ok(tlv) = entry else { break };
        match tlv.tag() {
            TAG_DG11_FULL_NAME => {
                out.full_name = Dg11FullName::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG11_PERSONAL_NUMBER => {
                out.personal_number = PersonalNumber::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG11_FULL_DATE_OF_BIRTH => {
                out.full_date_of_birth = <[u8; YYYYMMDD_LEN]>::try_from(tlv.value())
                    .ok()
                    .and_then(|b| DateOfBirth::from_yyyymmdd(b).ok());
            }
            TAG_DG11_PLACE_OF_BIRTH => {
                out.place_of_birth = PlaceOfBirth::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG11_PERMANENT_ADDRESS => {
                out.permanent_address = PermanentAddress::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG11_TELEPHONE => {
                out.telephone = Telephone::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG11_PROFESSION => {
                out.profession = Profession::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG11_TITLE => {
                out.title = Title::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG11_PERSONAL_SUMMARY => {
                out.personal_summary = PersonalSummary::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG11_PROOF_OF_CITIZENSHIP => {
                out.proof_of_citizenship = DocumentImage::extract(tlv.value());
            }
            TAG_DG11_OTHER_TD_NUMBERS => {
                let joined = read_utf8_trimmed(tlv.value());
                out.other_td_numbers = joined
                    .split('<')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| OtherTdNumber::new(s.to_owned()).ok())
                    .collect();
            }
            TAG_DG11_CUSTODY_INFORMATION => {
                out.custody_information =
                    CustodyInformation::new(read_utf8_trimmed(tlv.value())).ok();
            }
            t if t == <Dg1xContainerA0 as BerTag>::TAG => {
                for nested in BerTlvIter::new(tlv.value()) {
                    let Ok(child) = nested else { break };
                    if child.tag() == TAG_DG11_OTHER_NAMES
                        && let Ok(name) = OtherName::new(read_utf8_trimmed(child.value()))
                    {
                        out.other_names.push(name);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Parse raw `EF.DG12` wire bytes into [`AdditionalDocumentData`].
///
/// # Errors
/// Returns [`BerError`] if the outer `[APPLICATION 12]` envelope is invalid.
pub fn parse_dg12(dg12_der: &[u8]) -> Result<AdditionalDocumentData, BerError> {
    let outer = BerTlv::<Dg12Wrapper>::parse(dg12_der)?;
    let mut out = AdditionalDocumentData::default();
    for entry in BerTlvIter::new(outer.value()) {
        let Ok(tlv) = entry else { break };
        match tlv.tag() {
            TAG_DG12_ISSUING_AUTHORITY => {
                out.issuing_authority = IssuingAuthority::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG12_DATE_OF_ISSUE => {
                out.date_of_issue = <[u8; YYYYMMDD_LEN]>::try_from(tlv.value())
                    .ok()
                    .and_then(|b| IssueDate::from_yyyymmdd(b).ok());
            }
            TAG_DG12_ENDORSEMENTS => {
                out.endorsements = Endorsements::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG12_TAX_EXIT => {
                out.tax_exit = TaxExit::new(read_utf8_trimmed(tlv.value())).ok();
            }
            TAG_DG12_IMAGE_FRONT => {
                out.image_front = DocumentImage::extract(tlv.value());
            }
            TAG_DG12_IMAGE_REAR => {
                out.image_rear = DocumentImage::extract(tlv.value());
            }
            TAG_DG12_PERSONALISATION_TIME => {
                out.personalisation_time = <[u8; YYYYMMDDHHMMSS_LEN]>::try_from(tlv.value())
                    .ok()
                    .and_then(|b| PersonalisationTime::from_yyyymmddhhmmss(b).ok());
            }
            TAG_DG12_PERSONALISATION_DEVICE_SERIAL => {
                out.personalisation_device_serial =
                    PersonalisationDeviceSerial::new(read_utf8_trimmed(tlv.value())).ok();
            }
            t if t == <Dg1xContainerA0 as BerTag>::TAG => {
                for nested in BerTlvIter::new(tlv.value()) {
                    let Ok(child) = nested else { break };
                    if child.tag() == TAG_DG12_NAME_OF_OTHER_PERSON
                        && let Ok(person) = OtherPerson::new(read_utf8_trimmed(child.value()))
                    {
                        out.other_persons.push(person);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

// ----- DG14 SecurityInfos & DG15 Active Authentication SPKI -----

const BSI_OID_PREFIX_LEN: usize = 8;
const OID_PREFIX_CA: [u8; BSI_OID_PREFIX_LEN] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03];
const OID_PREFIX_PK: [u8; BSI_OID_PREFIX_LEN] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01];
const OID_PREFIX_TA: [u8; BSI_OID_PREFIX_LEN] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02];
const OID_PREFIX_PACE: [u8; BSI_OID_PREFIX_LEN] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04];

const OID_CA_FAMILY_DH: u8 = 0x01;
const OID_CA_FAMILY_ECDH: u8 = 0x02;
const OID_CA_CIPHER_3DES: u8 = 0x01;
const OID_CA_CIPHER_AES_128: u8 = 0x02;
const OID_CA_CIPHER_AES_192: u8 = 0x03;
const OID_CA_CIPHER_AES_256: u8 = 0x04;
const CA_ECDH_AES256_LABEL: &str = "id-CA-ECDH-AES-CBC-CMAC-256";
const SEQUENCE_TAG_BYTE: u8 = 0x30;
const BITS_PER_BYTE: u32 = 8;

/// One `SecurityInfo` entry recognized from `EF.DG14`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dg14SecurityInfo {
    /// Chip Authentication protocol info (`id-CA-*`).
    ChipAuthenticationInfo {
        /// Human-readable protocol name.
        protocol_label: &'static str,
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
        /// Optional protocol version integer.
        version: Option<u32>,
    },
    /// Chip Authentication public key info (`id-PK-*`).
    ChipAuthenticationPublicKeyInfo {
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
        /// Standalone `SubjectPublicKeyInfo` DER sequence bytes.
        spki_der: Vec<u8>,
    },
    /// Terminal Authentication protocol info (`id-TA-*`).
    TerminalAuthenticationInfo {
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
    },
    /// PACE protocol info (`id-PACE-*`).
    PaceInfo {
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
    },
    /// Unrecognized `SecurityInfo` entry.
    Other {
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
    },
}

/// Validated `EF.DG14` wire bytes (`[APPLICATION 14]` wrapping `SET OF SecurityInfo`).
#[derive(Debug, Clone, Copy)]
pub struct Dg14Bytes<'a> {
    security_infos_set: BerTlv<'a, Set>,
}

impl<'a> TryFrom<&'a [u8]> for Dg14Bytes<'a> {
    type Error = BerError;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let outer = BerTlv::<Dg14Wrapper>::parse(bytes)?;
        let security_infos_set = BerTlv::<Set>::parse(outer.value())?;
        Ok(Self { security_infos_set })
    }
}

/// Parse `EF.DG14` into its [`Dg14SecurityInfo`] entries.
#[must_use]
pub fn parse_dg14(dg14: Dg14Bytes<'_>) -> Vec<Dg14SecurityInfo> {
    let mut out = Vec::new();
    for entry in BerTlvIter::new(dg14.security_infos_set.value()) {
        let Ok(any) = entry else { break };
        let Ok(seq) = any.expect::<Sequence>() else {
            continue;
        };
        let mut inner = BerTlvIter::new(seq.value());
        let Some(Ok(oid_any)) = inner.next() else {
            continue;
        };
        let Ok(oid_tlv) = oid_any.expect::<Oid>() else {
            continue;
        };
        out.push(classify_dg14_entry(oid_tlv.value(), &mut inner));
    }
    out
}

fn classify_dg14_entry(oid: &[u8], rest: &mut BerTlvIter<'_>) -> Dg14SecurityInfo {
    if let Some(tail) = oid.strip_prefix(&OID_PREFIX_CA)
        && let [family, cipher, ..] = *tail
    {
        let protocol_label = match (family, cipher) {
            (OID_CA_FAMILY_ECDH, OID_CA_CIPHER_3DES) => "id-CA-ECDH-3DES-CBC-CBC",
            (OID_CA_FAMILY_ECDH, OID_CA_CIPHER_AES_128) => "id-CA-ECDH-AES-CBC-CMAC-128",
            (OID_CA_FAMILY_ECDH, OID_CA_CIPHER_AES_192) => "id-CA-ECDH-AES-CBC-CMAC-192",
            (OID_CA_FAMILY_ECDH, OID_CA_CIPHER_AES_256) => CA_ECDH_AES256_LABEL,
            (OID_CA_FAMILY_DH, OID_CA_CIPHER_3DES) => "id-CA-DH-3DES-CBC-CBC",
            (OID_CA_FAMILY_DH, OID_CA_CIPHER_AES_128) => "id-CA-DH-AES-CBC-CMAC-128",
            (OID_CA_FAMILY_DH, OID_CA_CIPHER_AES_192) => "id-CA-DH-AES-CBC-CMAC-192",
            (OID_CA_FAMILY_DH, OID_CA_CIPHER_AES_256) => "id-CA-DH-AES-CBC-CMAC-256",
            _ => "id-CA-?",
        };
        let version = read_u32_integer(rest);
        return Dg14SecurityInfo::ChipAuthenticationInfo {
            protocol_label,
            oid: oid.to_vec(),
            version,
        };
    }
    if oid.starts_with(&OID_PREFIX_PK) {
        let spki_der = rest
            .next()
            .and_then(Result::ok)
            .and_then(|item| item.expect::<Sequence>().ok())
            .and_then(|seq| refineid_ber::tlv(SEQUENCE_TAG_BYTE, seq.value()).ok())
            .unwrap_or_default();
        return Dg14SecurityInfo::ChipAuthenticationPublicKeyInfo {
            oid: oid.to_vec(),
            spki_der,
        };
    }
    if oid.starts_with(&OID_PREFIX_TA) {
        return Dg14SecurityInfo::TerminalAuthenticationInfo { oid: oid.to_vec() };
    }
    if oid.starts_with(&OID_PREFIX_PACE) {
        return Dg14SecurityInfo::PaceInfo { oid: oid.to_vec() };
    }
    Dg14SecurityInfo::Other { oid: oid.to_vec() }
}

fn read_u32_integer(it: &mut BerTlvIter<'_>) -> Option<u32> {
    let tlv = it.next()?.ok()?.expect::<Integer>().ok()?;
    let mut value = 0_u32;
    for &b in tlv.value() {
        value = value
            .checked_shl(BITS_PER_BYTE)?
            .checked_add(u32::from(b))?;
    }
    Some(value)
}

/// Select the supported `id-CA-ECDH-AES-CBC-CMAC-256` protocol entry and
/// matching public-key bit-string bytes from parsed DG14 entries.
#[must_use]
pub fn pick_ca_ecdh_aes256_inputs(
    entries: &[Dg14SecurityInfo],
) -> Option<(&[u8], &'static str, Vec<u8>)> {
    let (proto_oid, proto_label) = entries.iter().find_map(|entry| match entry {
        Dg14SecurityInfo::ChipAuthenticationInfo {
            protocol_label,
            oid,
            ..
        } if *protocol_label == CA_ECDH_AES256_LABEL => Some((oid.as_slice(), *protocol_label)),
        _ => None,
    })?;
    let point_bytes = entries.iter().find_map(|entry| match entry {
        Dg14SecurityInfo::ChipAuthenticationPublicKeyInfo { spki_der, .. } => {
            let spki = SpkiDer::try_from(spki_der.as_slice()).ok()?;
            Some(spki.subject_public_key_bits().to_vec())
        }
        _ => None,
    })?;
    Some((proto_oid, proto_label, point_bytes))
}

/// Validated `EF.DG15` wire bytes (`[APPLICATION 15]` wrapping an SPKI `SEQUENCE`).
#[derive(Debug, Clone, Copy)]
pub struct Dg15Bytes<'a> {
    spki_tlv_bytes: &'a [u8],
}

impl<'a> TryFrom<&'a [u8]> for Dg15Bytes<'a> {
    type Error = BerError;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let outer = BerTlv::<Dg15Wrapper>::parse(bytes)?;
        let first = outer.value().first().copied().unwrap_or(0);
        if u16::from(first) != <Sequence as BerTag>::TAG {
            return Err(BerError::UnexpectedTag {
                expected: <Sequence as BerTag>::TAG,
                got: u16::from(first),
            });
        }
        Ok(Self {
            spki_tlv_bytes: outer.value(),
        })
    }
}

/// Extract the owned `SubjectPublicKeyInfo` DER sequence from validated DG15.
#[must_use]
pub fn parse_dg15_spki(dg15: Dg15Bytes<'_>) -> Vec<u8> {
    dg15.spki_tlv_bytes.to_vec()
}

#[cfg(test)]
mod tests {
    use refineid_cms::identity::{FirstName, SecondName, Surname};

    use super::{
        Dg11FullName, EmrtdConsistencyInputs, ParsedMrz, TypedMrzError, verify_emrtd_consistency,
    };
    use crate::iso8601::DateOfBirth;

    const SAMPLE_TD1: &str = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";

    #[test]
    fn td1_mrz_rejects_bad_check_digits() {
        let bad_doc = "\
IDFIN1234567890<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
        assert_eq!(
            ParsedMrz::parse_td1(bad_doc),
            Err(TypedMrzError::CheckDigit("document_number"))
        );

        let bad_dob = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507140<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
        assert_eq!(
            ParsedMrz::parse_td1(bad_dob),
            Err(TypedMrzError::CheckDigit("date_of_birth"))
        );

        let bad_exp = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102287FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
        assert_eq!(
            ParsedMrz::parse_td1(bad_exp),
            Err(TypedMrzError::CheckDigit("date_of_expiry"))
        );

        let bad_composite = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<2\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
        assert_eq!(
            ParsedMrz::parse_td1(bad_composite),
            Err(TypedMrzError::CheckDigit("composite"))
        );
    }

    #[test]
    fn td1_mrz_and_consistency_check_match_finnish_transliteration() {
        let mrz = ParsedMrz::parse_td1(SAMPLE_TD1).expect("TD1 parse");
        assert_eq!(mrz.issuing_country.as_str(), "FIN");
        assert_eq!(mrz.primary_identifier.as_str(), "MAEKI");
        assert_eq!(mrz.secondary_identifier.as_str(), "MATTI<JOHANNES");

        let cert_sn = Surname::new("Mäki".to_owned()).expect("surname");
        let cert_first = FirstName::new("Matti".to_owned()).expect("first");
        let cert_second = SecondName::new("Johannes".to_owned()).expect("second");
        let dg11_name = Dg11FullName::new("Mäki<<Matti<Johannes".to_owned()).expect("dg11 name");
        let dg11_dob = DateOfBirth::from_yyyymmdd(*b"19850714").expect("dob");

        let verdict = verify_emrtd_consistency(EmrtdConsistencyInputs {
            cert_surname: Some(&cert_sn),
            cert_first: Some(&cert_first),
            cert_second: Some(&cert_second),
            cert_additional: &[],
            dg11_full_name: Some(&dg11_name),
            dg11_dob: Some(&dg11_dob),
            mrz_primary: Some(&mrz.primary_identifier),
            mrz_secondary: Some(&mrz.secondary_identifier),
            mrz_dob: Some(&mrz.date_of_birth),
        });
        assert_eq!(verdict.cert_matches_dg11_surname, Some(true));
        assert_eq!(verdict.cert_matches_dg11_given, Some(true));
        assert_eq!(verdict.cert_transliterates_to_mrz_surname, Some(true));
        assert_eq!(verdict.cert_transliterates_to_mrz_given, Some(true));
        assert_eq!(verdict.mrz_dob_matches_dg11_dob, Some(true));
    }
}
