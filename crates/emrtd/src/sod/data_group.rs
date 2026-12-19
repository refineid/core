// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed ICAO Doc 9303-10 `DataGroupNumber ::= INTEGER (1..16)`.

/// LDS data group number for DG1 (MRZ; ICAO Doc 9303-10 section 4.7).
const DG_ID_MRZ: u8 = 1;
/// LDS data group number for DG2 (encoded face biometric; ICAO Doc 9303-10 section 4.7).
const DG_ID_FACE: u8 = 2;
/// LDS data group number for DG3 (encoded fingers biometric; ICAO Doc 9303-10 section 4.7).
const DG_ID_FINGER: u8 = 3;
/// LDS data group number for DG4 (encoded eyes biometric; ICAO Doc 9303-10 section 4.7).
const DG_ID_EYE: u8 = 4;
/// LDS data group number for DG5 (displayed portrait; ICAO Doc 9303-10 section 4.7).
const DG_ID_PORTRAIT: u8 = 5;
/// LDS data group number for DG6 (reserved for future use; ICAO Doc 9303-10 section 4.7).
const DG_ID_RESERVED: u8 = 6;
/// LDS data group number for DG7 (displayed signature or usual mark; ICAO Doc 9303-10 section 4.7).
const DG_ID_SIGNATURE_MARK: u8 = 7;
/// LDS data group number for DG8 (data features; ICAO Doc 9303-10 section 4.7).
const DG_ID_DATA_FEATURES: u8 = 8;
/// LDS data group number for DG9 (structure features; ICAO Doc 9303-10 section 4.7).
const DG_ID_STRUCTURE_FEATURES: u8 = 9;
/// LDS data group number for DG10 (substance features; ICAO Doc 9303-10 section 4.7).
const DG_ID_SUBSTANCE_FEATURES: u8 = 10;
/// LDS data group number for DG11 (additional personal details; ICAO Doc 9303-10 section 4.7).
const DG_ID_ADDITIONAL_PERSONAL: u8 = 11;
/// LDS data group number for DG12 (additional document details; ICAO Doc 9303-10 section 4.7).
const DG_ID_ADDITIONAL_DOCUMENT: u8 = 12;
/// LDS data group number for DG13 (optional details; ICAO Doc 9303-10 section 4.7).
const DG_ID_OPTIONAL_DETAILS: u8 = 13;
/// LDS data group number for DG14 (security options; ICAO Doc 9303-10 section 4.7).
const DG_ID_SECURITY_OPTIONS: u8 = 14;
/// LDS data group number for DG15 (active authentication public key; ICAO Doc 9303-10 section 4.7).
const DG_ID_ACTIVE_AUTH_KEY: u8 = 15;
/// LDS data group number for DG16 (person(s) to notify; ICAO Doc 9303-10 section 4.7).
const DG_ID_PERSONS_TO_NOTIFY: u8 = 16;

/// One valid LDS data group number (`1..=16`, ICAO Doc 9303-10 section 4.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataGroupNumber {
    /// DG1: machine readable zone (MRZ) data.
    Dg1,
    /// DG2: encoded face biometric.
    Dg2,
    /// DG3: encoded finger(s) biometric.
    Dg3,
    /// DG4: encoded eye(s) biometric.
    Dg4,
    /// DG5: displayed portrait.
    Dg5,
    /// DG6: reserved for future use.
    Dg6,
    /// DG7: displayed signature or usual mark.
    Dg7,
    /// DG8: data features.
    Dg8,
    /// DG9: structure features.
    Dg9,
    /// DG10: substance features.
    Dg10,
    /// DG11: additional personal details.
    Dg11,
    /// DG12: additional document details.
    Dg12,
    /// DG13: optional details.
    Dg13,
    /// DG14: security options.
    Dg14,
    /// DG15: active authentication public key info.
    Dg15,
    /// DG16: person(s) to notify.
    Dg16,
}

impl DataGroupNumber {
    /// Parse a single-octet ASN.1 `INTEGER` value (`1..=16`).
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            DG_ID_MRZ => Some(Self::Dg1),
            DG_ID_FACE => Some(Self::Dg2),
            DG_ID_FINGER => Some(Self::Dg3),
            DG_ID_EYE => Some(Self::Dg4),
            DG_ID_PORTRAIT => Some(Self::Dg5),
            DG_ID_RESERVED => Some(Self::Dg6),
            DG_ID_SIGNATURE_MARK => Some(Self::Dg7),
            DG_ID_DATA_FEATURES => Some(Self::Dg8),
            DG_ID_STRUCTURE_FEATURES => Some(Self::Dg9),
            DG_ID_SUBSTANCE_FEATURES => Some(Self::Dg10),
            DG_ID_ADDITIONAL_PERSONAL => Some(Self::Dg11),
            DG_ID_ADDITIONAL_DOCUMENT => Some(Self::Dg12),
            DG_ID_OPTIONAL_DETAILS => Some(Self::Dg13),
            DG_ID_SECURITY_OPTIONS => Some(Self::Dg14),
            DG_ID_ACTIVE_AUTH_KEY => Some(Self::Dg15),
            DG_ID_PERSONS_TO_NOTIFY => Some(Self::Dg16),
            _ => None,
        }
    }

    /// The ICAO Doc 9303-10 numeric identifier (`1..=16`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Dg1 => DG_ID_MRZ,
            Self::Dg2 => DG_ID_FACE,
            Self::Dg3 => DG_ID_FINGER,
            Self::Dg4 => DG_ID_EYE,
            Self::Dg5 => DG_ID_PORTRAIT,
            Self::Dg6 => DG_ID_RESERVED,
            Self::Dg7 => DG_ID_SIGNATURE_MARK,
            Self::Dg8 => DG_ID_DATA_FEATURES,
            Self::Dg9 => DG_ID_STRUCTURE_FEATURES,
            Self::Dg10 => DG_ID_SUBSTANCE_FEATURES,
            Self::Dg11 => DG_ID_ADDITIONAL_PERSONAL,
            Self::Dg12 => DG_ID_ADDITIONAL_DOCUMENT,
            Self::Dg13 => DG_ID_OPTIONAL_DETAILS,
            Self::Dg14 => DG_ID_SECURITY_OPTIONS,
            Self::Dg15 => DG_ID_ACTIVE_AUTH_KEY,
            Self::Dg16 => DG_ID_PERSONS_TO_NOTIFY,
        }
    }
}
