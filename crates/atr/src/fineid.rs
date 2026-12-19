// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! FINEID card identity: types, classification by ATR/ATS, and the
//! canonical strings refineid emits for each card.
//!
//! The models and their ATR/ATS values come from DVV's technology note
//! on ATR bytes.

use core::fmt;

use crate::{Atr, HistoricalDataObject};

/// Byte width of FINEID pre-issuing data (compact-TLV tag 6, FINEID
/// S4-1 §3.3.1).
pub const FINEID_PRE_ISSUING_LEN: usize = 5;

/// Maximum ATS length per ISO 14443-4.
pub const ATS_MAX_LEN: usize = 254;

/// FINEID pre-issuing family-name marker (byte 1) on observed
/// `MultiApp` cards (FINEID S4-1 §3.3.1).
const FINEID_PRE_ISSUING_FAMILY: u8 = 0xB0;
/// FINEID pre-issuing product-name marker (byte 2).
const FINEID_PRE_ISSUING_PRODUCT: u8 = 0x85;
/// Pre-issuing OS-version marker (byte 3) for `MultiApp` v5.0 (Thales).
const FINEID_OS_VERSION_THALES_V5_0: u8 = 0x05;
/// Pre-issuing OS-version marker (byte 3) for `MultiApp` v4.2 (Gemalto).
const FINEID_OS_VERSION_GEMALTO_V4_2: u8 = 0x04;

mod tables;

#[cfg(test)]
use tables::THALES_MULTIAPP_V5_0_REV_1_0_CONTACT_ATR;
use tables::{
    GEMALTO_MULTIAPP_V4_2_CONTACT_ATRS, GEMALTO_MULTIAPP_V4_2_CONTACTLESS_ATSS,
    IDEMIA_COSMO_X_CONTACT_ATR, IDEMIA_COSMO_X_CONTACT_ATRS, THALES_MULTIAPP_V5_0_CONTACT_ATRS,
    THALES_MULTIAPP_V5_0_CONTACTLESS_ATSS,
};

/// FINEID interpretation of the ISO 7816-4 pre-issuing data
/// (compact-TLV tag 6), per FINEID S4-1 §3.3.1.
///
/// ISO 7816-4 leaves the pre-issuing interior to the card
/// manufacturer/personalizer; the generic layer keeps it as opaque
/// bytes ([`HistoricalDataObject::PreIssuingData`]). This is the
/// FINEID layer's reading: a 5-byte block naming the product family
/// and versions. The field names follow FINEID's *contact*-interface
/// gloss (§3.3.1); FINEID's contactless table (§3.3.2) labels the
/// same five bytes more coarsely as "hardmask identification", so
/// treat the finer names as FINEID's intent, not an ISO guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FineidPreIssuingData {
    /// Byte 1 -- family name marker (`B0h` on observed FINEID cards).
    pub family_name: u8,
    /// Byte 2 -- product name marker (`85h`).
    pub product_name: u8,
    /// Byte 3 -- OS version. Distinguishes the generation:
    /// `05h` = `MultiApp` v5.0 (Thales), `04h` = v4.2 (Gemalto).
    pub os_version: u8,
    /// Byte 4 -- program version.
    pub program_version: u8,
    /// Byte 5 -- chip identifier (varies by chip revision).
    pub chip_id: u8,
}

impl FineidPreIssuingData {
    /// Build from the five pre-issuing value bytes.
    #[must_use]
    pub const fn from_array(bytes: [u8; FINEID_PRE_ISSUING_LEN]) -> Self {
        let [
            family_name,
            product_name,
            os_version,
            program_version,
            chip_id,
        ] = bytes;
        Self {
            family_name,
            product_name,
            os_version,
            program_version,
            chip_id,
        }
    }

    /// The FINEID pre-issuing data (compact-TLV tag 6, 5 bytes), if
    /// present and well-formed.
    ///
    /// Reads the generic ISO [`HistoricalDataObject::PreIssuingData`]
    /// and applies the FINEID §3.3.1 interpretation. `None` when the
    /// historical bytes carry no 5-byte pre-issuing object (e.g. a
    /// non-FINEID card).
    #[must_use]
    pub fn from_atr(atr: &Atr) -> Option<Self> {
        atr.historical_bytes()
            .data_objects()
            .into_iter()
            .find_map(|object| {
                let HistoricalDataObject::PreIssuingData(bytes) = object else {
                    return None;
                };
                match bytes.as_slice() {
                    &[b0, b1, b2, b3, b4] => Some(Self::from_array([b0, b1, b2, b3, b4])),
                    _ => None,
                }
            })
    }
}

/// Answer-To-Select bytes from a contactless (ISO 14443-4) session.
///
/// ATS is not bounded by the ATR length window; ISO 14443-4 allows up
/// to [`ATS_MAX_LEN`] bytes. We still enforce a minimum so an empty
/// value cannot masquerade as a successful ATS read.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ats(Vec<u8>);

/// Error returned by [`Ats::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtsError {
    /// Input was zero bytes (ISO 14443-4 requires at least one byte).
    Empty,
    /// Input exceeded the ISO 14443-4 cap ([`ATS_MAX_LEN`] bytes).
    TooLong {
        /// Length of the rejected input in bytes.
        got: usize,
    },
    /// The leading length byte (`TL`, ISO/IEC 14443-4 section 5.2.2) did
    /// not match the total ATS length.
    LengthMismatch {
        /// Value declared by `TL`.
        declared: u8,
        /// Actual byte length received.
        got: usize,
    },
}

impl fmt::Display for AtsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("ATS cannot be empty"),
            Self::TooLong { got } => write!(
                f,
                "ATS too long: got {got} bytes, ISO 14443-4 caps at {ATS_MAX_LEN}"
            ),
            Self::LengthMismatch { declared, got } => {
                write!(f, "ATS TL byte declares {declared} bytes, got {got}")
            }
        }
    }
}

impl core::error::Error for AtsError {}

impl Ats {
    /// Wrap a byte sequence as an ISO/IEC 14443-4 ATS, validating that
    /// `TL` (the first byte) equals the total byte length.
    ///
    /// # Errors
    /// Returns [`AtsError::Empty`] for zero-length input,
    /// [`AtsError::TooLong`] for more than [`ATS_MAX_LEN`] bytes, or
    /// [`AtsError::LengthMismatch`] when `TL` does not match `bytes.len()`.
    pub fn new(bytes: &[u8]) -> Result<Self, AtsError> {
        let Some(&tl) = bytes.first() else {
            return Err(AtsError::Empty);
        };
        if bytes.len() > ATS_MAX_LEN {
            return Err(AtsError::TooLong { got: bytes.len() });
        }
        if usize::from(tl) != bytes.len() {
            return Err(AtsError::LengthMismatch {
                declared: tl,
                got: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Borrow the underlying ATS byte sequence (TL + per-protocol
    /// interface bytes + historical bytes).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Ats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

/// DVV's category label for a certificate card.
///
/// The labels here are the strings DVV uses in the ATR/ATS technology
/// note, minus the trailing "card" / "cards" plural.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardType {
    /// DVV's "Citizen eID" category.
    CitizenEid,
    /// DVV's "Social welfare and organizational" category.
    SocialWelfareAndOrganizational,
    /// DVV's "Health care and organizational" category.
    HealthCareAndOrganizational,
}

impl CardType {
    /// The DVV-published literal string used on the wire.
    #[must_use]
    pub const fn as_dvv_label(self) -> &'static str {
        match self {
            Self::CitizenEid => "Citizen eID",
            Self::SocialWelfareAndOrganizational => "Social welfare and organizational",
            Self::HealthCareAndOrganizational => "Health care and organizational",
        }
    }
}

impl fmt::Display for CardType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_dvv_label())
    }
}

/// Vendor of the smart-card hardware as DVV publishes it.
///
/// "Gemalto" became "Thales" after the 2019 acquisition; both labels
/// appear in DVV's current ATR/ATS table because pre-acquisition
/// Gemalto cards are still in the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardVendor {
    /// Thales (post-2019 Gemalto acquisition).
    Thales,
    /// Gemalto (pre-2019 acquisition); preserved as a distinct
    /// variant so older-card identification stays exact.
    Gemalto,
    /// Idemia.
    Idemia,
}

impl CardVendor {
    /// DVV-published literal string used on the wire.
    #[must_use]
    pub const fn as_dvv_label(self) -> &'static str {
        match self {
            Self::Thales => "Thales",
            Self::Gemalto => "Gemalto",
            Self::Idemia => "Idemia",
        }
    }
}

impl fmt::Display for CardVendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_dvv_label())
    }
}

/// The set of FINEID card models refineid currently recognises.
///
/// Strictly the in-scope subset of DVV's ATR/ATS note: the models whose
/// cards are within their validity window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FineidCardModel {
    /// Thales `MultiApp` v5.0 -- Citizen eID, FINEID S4-1 v4.0.
    /// In production 2023-03-13 -> .
    ThalesMultiAppV5_0,
    /// Gemalto `MultiApp` v4.2 -- Citizen eID, FINEID S4-1 v3.1.
    /// In production 2021-01-11 - 2023-03-12.
    GemaltoMultiAppV4_2,
    /// Idemia Cosmo X -- Social welfare and organizational, FINEID
    /// S1 v5.0.
    IdemiaCosmoX,
}

impl FineidCardModel {
    /// All in-scope models, in no particular order.
    #[must_use]
    pub const fn all_known() -> &'static [Self] {
        &[
            Self::ThalesMultiAppV5_0,
            Self::GemaltoMultiAppV4_2,
            Self::IdemiaCosmoX,
        ]
    }

    /// Classify an ATR to a known FINEID card model.
    ///
    /// Field-driven (FINEID S4-1 §3.3.1): reads the typed pre-issuing
    /// data's family / product / OS-version markers rather than
    /// matching the whole ATR against fixed byte tables, falling back
    /// to exact contact-ATR matching for models without FINEID
    /// pre-issuing data (such as [`Self::IdemiaCosmoX`]).
    ///
    /// # Errors
    /// [`CardClassificationError::UnknownOrUnsupportedAtr`] when the
    /// ATR carries no recognised FINEID pre-issuing data or exact
    /// contact ATR.
    pub fn from_atr(atr: &Atr) -> Result<Self, CardClassificationError> {
        FineidPreIssuingData::from_atr(atr)
            .and_then(Self::from_pre_issuing)
            .or_else(|| Self::from_exact_atr(atr))
            .ok_or_else(|| CardClassificationError::UnknownOrUnsupportedAtr {
                observed: atr.clone(),
            })
    }

    /// Identify a model whose ATR carries no FINEID pre-issuing data
    /// by its full contact ATR, as DVV's note lists it.
    #[must_use]
    pub fn from_exact_atr(atr: &Atr) -> Option<Self> {
        Atr::new(IDEMIA_COSMO_X_CONTACT_ATR)
            .ok()
            .filter(|known| known == atr)
            .map(|_| Self::IdemiaCosmoX)
    }

    /// Identify the model from the FINEID pre-issuing data markers
    /// (FINEID S4-1 §3.3.1): the family/product bytes confirm a
    /// FINEID `MultiApp` card, and the OS-version byte selects the
    /// generation. `None` when the markers match no in-scope model
    /// (e.g. the expired v3.0 generation, OS version `03h`).
    #[must_use]
    pub const fn from_pre_issuing(pre: FineidPreIssuingData) -> Option<Self> {
        if pre.family_name != FINEID_PRE_ISSUING_FAMILY
            || pre.product_name != FINEID_PRE_ISSUING_PRODUCT
        {
            return None;
        }
        match pre.os_version {
            FINEID_OS_VERSION_THALES_V5_0 => Some(Self::ThalesMultiAppV5_0),
            FINEID_OS_VERSION_GEMALTO_V4_2 => Some(Self::GemaltoMultiAppV4_2),
            _ => None,
        }
    }

    /// DVV's category label for this model.
    #[must_use]
    pub const fn card_type(self) -> CardType {
        match self {
            Self::ThalesMultiAppV5_0 | Self::GemaltoMultiAppV4_2 => CardType::CitizenEid,
            Self::IdemiaCosmoX => CardType::SocialWelfareAndOrganizational,
        }
    }

    /// Vendor whose name DVV publishes for this model.
    #[must_use]
    pub const fn vendor(self) -> CardVendor {
        match self {
            Self::ThalesMultiAppV5_0 => CardVendor::Thales,
            Self::GemaltoMultiAppV4_2 => CardVendor::Gemalto,
            Self::IdemiaCosmoX => CardVendor::Idemia,
        }
    }

    /// Vendor's product family name (`"MultiApp"` or `"Cosmo"`).
    #[must_use]
    pub const fn vendor_product(self) -> &'static str {
        match self {
            Self::ThalesMultiAppV5_0 | Self::GemaltoMultiAppV4_2 => "MultiApp",
            Self::IdemiaCosmoX => "Cosmo",
        }
    }

    /// Vendor's product version, bare (`"5.0"`, `"4.2"`, `"X"`).
    #[must_use]
    pub const fn vendor_product_version(self) -> &'static str {
        match self {
            Self::ThalesMultiAppV5_0 => "5.0",
            Self::GemaltoMultiAppV4_2 => "4.2",
            Self::IdemiaCosmoX => "X",
        }
    }

    /// FINEID specification document this model implements
    /// (DVV canonical identifier, e.g. `"S4-1"` or `"S1"`).
    #[must_use]
    pub const fn fineid_specification(self) -> &'static str {
        match self {
            Self::ThalesMultiAppV5_0 | Self::GemaltoMultiAppV4_2 => "S4-1",
            Self::IdemiaCosmoX => "S1",
        }
    }

    /// Version of the FINEID specification document. Bare, no leading `"v"`.
    #[must_use]
    pub const fn fineid_specification_version(self) -> &'static str {
        match self {
            Self::ThalesMultiAppV5_0 => "4.0",
            Self::GemaltoMultiAppV4_2 => "3.1",
            Self::IdemiaCosmoX => "5.0",
        }
    }

    /// Known valid contact-interface ATRs for this model.
    #[must_use]
    pub fn contact_atrs(self) -> Vec<Atr> {
        let raw = match self {
            Self::ThalesMultiAppV5_0 => THALES_MULTIAPP_V5_0_CONTACT_ATRS,
            Self::GemaltoMultiAppV4_2 => GEMALTO_MULTIAPP_V4_2_CONTACT_ATRS,
            Self::IdemiaCosmoX => IDEMIA_COSMO_X_CONTACT_ATRS,
        };
        raw.iter()
            .filter_map(|bytes| Atr::new(*bytes).ok())
            .collect()
    }

    /// Known valid contactless-interface ISO/IEC 14443-4 ATSs for this model.
    #[must_use]
    pub fn contactless_atss(self) -> Vec<Ats> {
        let raw = match self {
            Self::ThalesMultiAppV5_0 => THALES_MULTIAPP_V5_0_CONTACTLESS_ATSS,
            Self::GemaltoMultiAppV4_2 => GEMALTO_MULTIAPP_V4_2_CONTACTLESS_ATSS,
            Self::IdemiaCosmoX => &[],
        };
        raw.iter()
            .filter_map(|bytes| Ats::new(bytes).ok())
            .collect()
    }
}

/// Error returned by [`FineidCardModel::from_atr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardClassificationError {
    /// Observed ATR did not match any FINEID card model in
    /// [`FineidCardModel::all_known`]. Expired DVV card models land
    /// here, as does any non-FINEID smartcard.
    UnknownOrUnsupportedAtr {
        /// The ATR bytes that did not classify.
        observed: Atr,
    },
}

impl fmt::Display for CardClassificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownOrUnsupportedAtr { observed } => write!(
                f,
                "card ATR `{observed}` does not match any in-scope FINEID card model"
            ),
        }
    }
}

impl core::error::Error for CardClassificationError {}

#[cfg(test)]
mod tests;
