// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! BER-TLV parsers for biographic and document metadata data groups:
//! `EF.DG1` MRZ string extraction, `EF.DG11` (`AdditionalPersonalData`), and
//! `EF.DG12` (`AdditionalDocumentData`).

use refineid_ber::{BerError, BerTag, BerTlv, BerTlvIter};

use super::fields::{
    CustodyInformation, Dg11FullName, DocumentImage, Endorsements, IssuingAuthority, OtherName,
    OtherPerson, OtherTdNumber, PermanentAddress, PersonalNumber, PersonalSummary,
    PersonalisationDeviceSerial, PlaceOfBirth, Profession, TaxExit, Telephone, Title,
};
use crate::iso8601::{
    DateOfBirth, IssueDate, PersonalisationTime, YYYYMMDD_LEN, YYYYMMDDHHMMSS_LEN,
};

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

/// Decode a strict UTF-8 DG11/DG12 text field (ICAO Doc 9303 Part 10
/// section 3.9.1) and trim leading/trailing whitespace. Invalid UTF-8 returns
/// `None` instead of lossy replacement.
fn read_utf8_trimmed(bytes: &[u8]) -> Option<String> {
    core::str::from_utf8(bytes)
        .ok()
        .map(|text| text.trim().to_owned())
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
                out.full_name =
                    read_utf8_trimmed(tlv.value()).and_then(|s| Dg11FullName::new(s).ok());
            }
            TAG_DG11_PERSONAL_NUMBER => {
                out.personal_number =
                    read_utf8_trimmed(tlv.value()).and_then(|s| PersonalNumber::new(s).ok());
            }
            TAG_DG11_FULL_DATE_OF_BIRTH => {
                out.full_date_of_birth = <[u8; YYYYMMDD_LEN]>::try_from(tlv.value())
                    .ok()
                    .and_then(|b| DateOfBirth::from_yyyymmdd(b).ok());
            }
            TAG_DG11_PLACE_OF_BIRTH => {
                out.place_of_birth =
                    read_utf8_trimmed(tlv.value()).and_then(|s| PlaceOfBirth::new(s).ok());
            }
            TAG_DG11_PERMANENT_ADDRESS => {
                out.permanent_address =
                    read_utf8_trimmed(tlv.value()).and_then(|s| PermanentAddress::new(s).ok());
            }
            TAG_DG11_TELEPHONE => {
                out.telephone = read_utf8_trimmed(tlv.value()).and_then(|s| Telephone::new(s).ok());
            }
            TAG_DG11_PROFESSION => {
                out.profession =
                    read_utf8_trimmed(tlv.value()).and_then(|s| Profession::new(s).ok());
            }
            TAG_DG11_TITLE => {
                out.title = read_utf8_trimmed(tlv.value()).and_then(|s| Title::new(s).ok());
            }
            TAG_DG11_PERSONAL_SUMMARY => {
                out.personal_summary =
                    read_utf8_trimmed(tlv.value()).and_then(|s| PersonalSummary::new(s).ok());
            }
            TAG_DG11_PROOF_OF_CITIZENSHIP => {
                out.proof_of_citizenship = DocumentImage::extract(tlv.value());
            }
            TAG_DG11_OTHER_TD_NUMBERS => {
                out.other_td_numbers = read_utf8_trimmed(tlv.value())
                    .map(|joined| {
                        joined
                            .split('<')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .filter_map(|s| OtherTdNumber::new(s.to_owned()).ok())
                            .collect()
                    })
                    .unwrap_or_default();
            }
            TAG_DG11_CUSTODY_INFORMATION => {
                out.custody_information =
                    read_utf8_trimmed(tlv.value()).and_then(|s| CustodyInformation::new(s).ok());
            }
            t if t == <Dg1xContainerA0 as BerTag>::TAG => {
                for nested in BerTlvIter::new(tlv.value()) {
                    let Ok(child) = nested else { break };
                    if child.tag() == TAG_DG11_OTHER_NAMES
                        && let Some(text) = read_utf8_trimmed(child.value())
                        && let Ok(name) = OtherName::new(text)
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
                out.issuing_authority =
                    read_utf8_trimmed(tlv.value()).and_then(|s| IssuingAuthority::new(s).ok());
            }
            TAG_DG12_DATE_OF_ISSUE => {
                out.date_of_issue = <[u8; YYYYMMDD_LEN]>::try_from(tlv.value())
                    .ok()
                    .and_then(|b| IssueDate::from_yyyymmdd(b).ok());
            }
            TAG_DG12_ENDORSEMENTS => {
                out.endorsements =
                    read_utf8_trimmed(tlv.value()).and_then(|s| Endorsements::new(s).ok());
            }
            TAG_DG12_TAX_EXIT => {
                out.tax_exit = read_utf8_trimmed(tlv.value()).and_then(|s| TaxExit::new(s).ok());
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
                out.personalisation_device_serial = read_utf8_trimmed(tlv.value())
                    .and_then(|s| PersonalisationDeviceSerial::new(s).ok());
            }
            t if t == <Dg1xContainerA0 as BerTag>::TAG => {
                for nested in BerTlvIter::new(tlv.value()) {
                    let Ok(child) = nested else { break };
                    if child.tag() == TAG_DG12_NAME_OF_OTHER_PERSON
                        && let Some(text) = read_utf8_trimmed(child.value())
                        && let Ok(person) = OtherPerson::new(text)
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
