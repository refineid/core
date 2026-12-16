// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ATS_MAX_LEN, Ats, AtsError, CardClassificationError, CardType, CardVendor,
    FINEID_OS_VERSION_THALES_V5_0, FINEID_PRE_ISSUING_FAMILY, FINEID_PRE_ISSUING_PRODUCT,
    FineidCardModel, FineidPreIssuingData, THALES_MULTIAPP_V5_0_REV_1_0_CONTACT_ATR,
};
use crate::{ATR_MAX_LEN, ATR_MIN_LEN, Atr};

/// Thales v5.0 rev 1.0.0 expected program-version byte.
const REV_1_0_PROGRAM_VERSION: u8 = 0x00;
/// Thales v5.0 rev 1.0.0 expected chip-id byte.
const REV_1_0_CHIP_ID: u8 = 0x11;

/// Synthetic Thales v5.0 ATR with an unenumerated chip revision
/// (program version FEh, chip id A5h) to verify generation-stable
/// classification.
const SYNTHETIC_THALES_V5_0_NEW_REV_ATR: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x05, 0xFE, 0xA5, 0x12, 0x24,
    0x60, 0x82, 0x90, 0x00,
];

/// Expired Gemalto `MultiApp` v3.0 (FINEID S4-1 v3.0, OS version
/// 03h) contact ATR; out of scope and must be rejected.
const EXPIRED_GEMALTO_V3_0_ATR: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x03, 0x00, 0xEF, 0x12, 0x00,
    0xF6, 0x82, 0x90, 0x00,
];

/// FINEID-shaped compact-TLV ATR carrying non-FINEID family/product
/// markers (`AAh BBh` instead of `B0h 85h`).
const NON_FINEID_MARKERS_ATR: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xAA, 0xBB, 0x05, 0x00, 0x11, 0x12, 0x24,
    0x60, 0x82, 0x90, 0x00,
];

#[test]
fn fineid_pre_issuing_extracts_named_fields() {
    let atr =
        Atr::new(THALES_MULTIAPP_V5_0_REV_1_0_CONTACT_ATR).expect("Thales v5.0 ATR fixture parses");
    let pre = FineidPreIssuingData::from_atr(&atr).expect("pre-issuing present");
    assert_eq!(
        pre,
        FineidPreIssuingData {
            family_name: FINEID_PRE_ISSUING_FAMILY,
            product_name: FINEID_PRE_ISSUING_PRODUCT,
            os_version: FINEID_OS_VERSION_THALES_V5_0,
            program_version: REV_1_0_PROGRAM_VERSION,
            chip_id: REV_1_0_CHIP_ID,
        }
    );
}

#[test]
fn classify_is_generation_stable_across_chip_revisions() {
    let atr = Atr::new(SYNTHETIC_THALES_V5_0_NEW_REV_ATR)
        .expect("unknown-chip-revision ATR fixture parses");
    assert_eq!(
        FineidCardModel::from_atr(&atr),
        Ok(FineidCardModel::ThalesMultiAppV5_0)
    );
}

#[test]
fn classify_rejects_expired_v3_0_generation() {
    let atr = Atr::new(EXPIRED_GEMALTO_V3_0_ATR).expect("Gemalto v3.0 ATR fixture parses");
    assert_eq!(
        FineidCardModel::from_atr(&atr),
        Err(CardClassificationError::UnknownOrUnsupportedAtr { observed: atr })
    );
}

#[test]
fn classify_rejects_non_fineid_markers() {
    let atr = Atr::new(NON_FINEID_MARKERS_ATR).expect("non-FINEID-marker ATR fixture parses");
    assert!(FineidPreIssuingData::from_atr(&atr).is_some());
    assert!(matches!(
        FineidCardModel::from_atr(&atr),
        Err(CardClassificationError::UnknownOrUnsupportedAtr { .. })
    ));
}

#[test]
fn ats_rejects_empty() {
    assert_eq!(Ats::new([]), Err(AtsError::Empty));
}

#[test]
fn ats_rejects_too_long() {
    let overlong = ATS_MAX_LEN + 1;
    let v = vec![0_u8; overlong];
    assert_eq!(Ats::new(v), Err(AtsError::TooLong { got: overlong }));
}

#[test]
fn every_known_thales_multiapp_v5_atr_classifies() {
    for bytes in FineidCardModel::ThalesMultiAppV5_0.contact_atr_byte_sets() {
        let atr = Atr::new(*bytes).expect("known Thales v5.0 ATR parses");
        assert_eq!(
            FineidCardModel::from_atr(&atr).expect("known Thales v5.0 ATR classifies"),
            FineidCardModel::ThalesMultiAppV5_0,
            "ATR {atr} should classify as Thales MultiApp v5.0"
        );
    }
}

#[test]
fn dvv_gemalto_multiapp_v4_2_atr_classifies() {
    for bytes in FineidCardModel::GemaltoMultiAppV4_2.contact_atr_byte_sets() {
        let atr = Atr::new(*bytes).expect("known Gemalto v4.2 ATR parses");
        assert_eq!(
            FineidCardModel::from_atr(&atr).expect("known Gemalto v4.2 ATR classifies"),
            FineidCardModel::GemaltoMultiAppV4_2
        );
    }
}

#[test]
fn idemia_cosmo_x_atr_classifies() {
    for bytes in FineidCardModel::IdemiaCosmoX.contact_atr_byte_sets() {
        let atr = Atr::new(*bytes).expect("Idemia Cosmo X ATR parses");
        assert_eq!(
            FineidCardModel::from_atr(&atr).expect("Idemia Cosmo X ATR classifies"),
            FineidCardModel::IdemiaCosmoX
        );
    }
    let m = FineidCardModel::IdemiaCosmoX;
    assert_eq!(m.card_type(), CardType::SocialWelfareAndOrganizational);
    assert_eq!(m.vendor().as_dvv_label(), "Idemia");
    assert_eq!(m.vendor_product(), "Cosmo");
    assert_eq!(m.vendor_product_version(), "X");
    assert_eq!(m.fineid_specification(), "S1");
    assert_eq!(m.fineid_specification_version(), "5.0");
}

#[test]
fn wire_strings_thales_multiapp_v5() {
    let m = FineidCardModel::ThalesMultiAppV5_0;
    assert_eq!(m.card_type().as_dvv_label(), "Citizen eID");
    assert_eq!(m.vendor().as_dvv_label(), "Thales");
    assert_eq!(m.vendor_product(), "MultiApp");
    assert_eq!(m.vendor_product_version(), "5.0");
    assert_eq!(m.fineid_specification(), "S4-1");
    assert_eq!(m.fineid_specification_version(), "4.0");
}

#[test]
fn wire_strings_gemalto_multiapp_v4_2() {
    let m = FineidCardModel::GemaltoMultiAppV4_2;
    assert_eq!(m.card_type().as_dvv_label(), "Citizen eID");
    assert_eq!(m.vendor().as_dvv_label(), "Gemalto");
    assert_eq!(m.vendor_product(), "MultiApp");
    assert_eq!(m.vendor_product_version(), "4.2");
    assert_eq!(m.fineid_specification(), "S4-1");
    assert_eq!(m.fineid_specification_version(), "3.1");
}

#[test]
fn card_type_all_dvv_labels() {
    assert_eq!(CardType::CitizenEid.as_dvv_label(), "Citizen eID");
    assert_eq!(
        CardType::SocialWelfareAndOrganizational.as_dvv_label(),
        "Social welfare and organizational"
    );
    assert_eq!(
        CardType::HealthCareAndOrganizational.as_dvv_label(),
        "Health care and organizational"
    );
}

#[test]
fn card_vendor_all_dvv_labels() {
    assert_eq!(CardVendor::Thales.as_dvv_label(), "Thales");
    assert_eq!(CardVendor::Gemalto.as_dvv_label(), "Gemalto");
    assert_eq!(CardVendor::Idemia.as_dvv_label(), "Idemia");
}

#[test]
fn all_known_lists_every_model() {
    for model in [
        FineidCardModel::ThalesMultiAppV5_0,
        FineidCardModel::GemaltoMultiAppV4_2,
        FineidCardModel::IdemiaCosmoX,
    ] {
        assert!(FineidCardModel::all_known().contains(&model));
    }
}

#[test]
fn dvv_contact_atrs_and_contactless_atss_are_in_spec_bounds() {
    for &m in FineidCardModel::all_known() {
        for bytes in m.contact_atr_byte_sets() {
            let n = bytes.len();
            assert!(
                (ATR_MIN_LEN..=ATR_MAX_LEN).contains(&n),
                "{m:?} ATR length {n} out of ISO 7816-3 window"
            );
        }
        for bytes in m.contactless_ats_byte_sets() {
            let ats = Ats::new(*bytes).expect("recorded ATS is within ISO 14443-4 bounds");
            assert_eq!(ats.as_bytes(), *bytes);
        }
    }
}
