// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Selection bits shared by native readers and generated bindings.

use super::TravelRequest;

/// A single RAPP §9.4 disclosure field. The discriminants are wire bits,
/// independent of declaration order and exposed to generated bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "bindings", derive(uniffi::Enum))]
#[repr(u16)]
pub enum RappTravelField {
    /// RAPP §9.4 DG2 portrait.
    Portrait = 1,
    /// RAPP §9.4 optional DG7 image.
    Signature = 2,
    /// Surname from DG1.
    Surname = 4,
    /// Given names, when available from DG1.
    GivenNames = 8,
    /// Date of birth in YYYY-MM-DD form from DG1.
    DateOfBirth = 16,
    /// Sex marker M, F or X from DG1.
    Sex = 32,
    /// Personal number, when available from DG1.
    PersonalNumber = 64,
    /// Three-letter nationality code from DG1.
    Nationality = 128,
    /// Three-letter issuing country code from DG1.
    IssuingCountry = 256,
    /// Document format TD1 or TD3 from DG1.
    DocumentType = 512,
    /// Document number from DG1.
    DocumentNumber = 1024,
    /// Date of expiry in YYYY-MM-DD form from DG1.
    DateOfExpiry = 2048,
}

impl TravelRequest {
    /// RAPP §9.4 DG2 portrait.
    pub const PORTRAIT: u16 = RappTravelField::Portrait as u16;
    /// RAPP §9.4 optional DG7 image.
    pub const SIGNATURE: u16 = RappTravelField::Signature as u16;
    /// Surname from DG1.
    pub const SURNAME: u16 = RappTravelField::Surname as u16;
    /// Given names, when available from DG1.
    pub const GIVEN_NAMES: u16 = RappTravelField::GivenNames as u16;
    /// Date of birth in YYYY-MM-DD form from DG1.
    pub const DATE_OF_BIRTH: u16 = RappTravelField::DateOfBirth as u16;
    /// Sex marker M, F or X from DG1.
    pub const SEX: u16 = RappTravelField::Sex as u16;
    /// Personal number, when available from DG1.
    pub const PERSONAL_NUMBER: u16 = RappTravelField::PersonalNumber as u16;
    /// Three-letter nationality code from DG1.
    pub const NATIONALITY: u16 = RappTravelField::Nationality as u16;
    /// Three-letter issuing country code from DG1.
    pub const ISSUING_COUNTRY: u16 = RappTravelField::IssuingCountry as u16;
    /// Document format TD1 or TD3 from DG1.
    pub const DOCUMENT_TYPE: u16 = RappTravelField::DocumentType as u16;
    /// Document number from DG1.
    pub const DOCUMENT_NUMBER: u16 = RappTravelField::DocumentNumber as u16;
    /// Date of expiry in YYYY-MM-DD form from DG1.
    pub const DATE_OF_EXPIRY: u16 = RappTravelField::DateOfExpiry as u16;
    /// All twelve defined selection bits (§9.4).
    pub const ALL: u16 = Self::DETAILS | Self::PORTRAIT | Self::SIGNATURE;
    /// Full text details, including DG7 availability without either image (§9.4).
    pub const DETAILS: u16 = Self::SURNAME
        | Self::GIVEN_NAMES
        | Self::DATE_OF_BIRTH
        | Self::SEX
        | Self::PERSONAL_NUMBER
        | Self::NATIONALITY
        | Self::ISSUING_COUNTRY
        | Self::DOCUMENT_TYPE
        | Self::DOCUMENT_NUMBER
        | Self::DATE_OF_EXPIRY;

    /// Whether this exact field was selected for disclosure.
    #[must_use]
    pub const fn wants(self, field: RappTravelField) -> bool {
        self.fields & field as u16 != 0
    }
}
