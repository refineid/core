// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Identify a document without inferring an issuer or a card generation
//! from a certificate key, reader name or the presence of a travel applet.

use refineid_apdu::FileId;
use refineid_atr::{Atr, HistoricalDataObject, fineid::FineidCardModel};
use refineid_emrtd::{MrzFormat, ParsedMrz};
use refineid_pkcs15::{DF_ESTONIAN_AWP_FID, EF_ESTONIAN_2025_AUTH_CERT_FID, Pkcs15Path};

/// Document profile, independent of the current reader and activation state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DocumentKind {
    /// FINEID S4-1 v3.1.
    FinnishCitizenV31,
    /// FINEID S4-1 v4.0.
    FinnishCitizenV40,
    /// FINEID S1 v5.0, including social welfare cards.
    FinnishOrganizationV50,
    /// EstEID 2018 or 2018 v2, for sources identifying the legacy application.
    EstonianId2018,
    /// EstEID 2025.
    EstonianId2025,
    /// The recognized Finnish contactless profile with CAN access.
    FinnishPassport,
    /// ICAO TD3 passport without evidence of a more specific access profile.
    IcaoPassport,
    /// Insufficient evidence to assign a profile.
    Unrecognized,
}

impl DocumentKind {
    /// Require positive evidence for the profile. A missing directory
    /// alone cannot establish that an NFC card is a CAN-capable passport.
    #[must_use]
    pub fn from_atr(atr: &Atr) -> Self {
        let Ok(model) = FineidCardModel::from_atr(atr) else {
            return Self::Unrecognized;
        };
        match model {
            FineidCardModel::IdemiaCosmoX => Self::FinnishOrganizationV50,
            FineidCardModel::FinnishPassport if model.contactless_atrs().contains(atr) => {
                Self::FinnishPassport
            }
            FineidCardModel::GemaltoMultiAppV4_2 if advertises_directory(atr) => {
                Self::FinnishCitizenV31
            }
            FineidCardModel::ThalesMultiAppV5_0 if advertises_directory(atr) => {
                Self::FinnishCitizenV40
            }
            _ => Self::Unrecognized,
        }
    }

    /// Classify a parsed ICAO Doc 9303 Part 4 passport. A TD1 identity
    /// card may also have an eMRTD application. No holder data is retained.
    /// This does not verify the issuer or negotiate a PACE suite.
    #[must_use]
    pub fn from_mrz(mrz: &ParsedMrz) -> Self {
        if mrz.format() == MrzFormat::Td3 && mrz.document_type().starts_with('P') {
            Self::IcaoPassport
        } else {
            Self::Unrecognized
        }
    }

    /// Only after discovery through the Estonian eID application. GED24035_015
    /// section 8.5 places the authentication leaf under ADF1. Other paths do
    /// not establish which (if any) legacy application was selected.
    #[must_use]
    pub fn from_estonian_directory(path: &Pkcs15Path) -> Self {
        let relative = path
            .steps()
            .strip_prefix(&[FileId::MF])
            .unwrap_or(path.steps());
        if relative == [DF_ESTONIAN_AWP_FID, EF_ESTONIAN_2025_AUTH_CERT_FID] {
            Self::EstonianId2025
        } else {
            Self::Unrecognized
        }
    }
}

fn advertises_directory(atr: &Atr) -> bool {
    let objects = atr.historical_bytes().data_objects();
    let mut services = objects.iter().filter_map(|obj| match obj {
        HistoricalDataObject::CardServiceData(service) => Some(service),
        _ => None,
    });
    services
        .next()
        .is_some_and(|service| service.ber_tlv_in_ef_dir())
        && services.next().is_none()
}
