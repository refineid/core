// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed DG payload value types: embedded document images (`DocumentImage`) and
//! phantom-typed DG11/DG12 free-text fields (`DgText`).

use core::fmt;
use core::marker::PhantomData;
use core::ops::Deref;

use refineid_cms::identity::{
    FreeTextError, GivenNamesText, SplitGivenNames, Surname, validate_free_text,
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
