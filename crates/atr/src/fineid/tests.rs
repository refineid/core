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
    assert_eq!(Ats::new(&[]), Err(AtsError::Empty));
}

#[test]
fn ats_rejects_too_long() {
    let overlong = ATS_MAX_LEN + 1;
    let v = vec![0_u8; overlong];
    assert_eq!(Ats::new(&v), Err(AtsError::TooLong { got: overlong }));
}

#[test]
fn ats_rejects_mismatched_tl_and_pcsc_contactless_atr() {
    const DECLARED_LEN: u8 = 4;
    const SHORT_BODY: &[u8] = &[DECLARED_LEN, b'A'];
    assert_eq!(
        Ats::new(SHORT_BODY),
        Err(AtsError::LengthMismatch {
            declared: DECLARED_LEN,
            got: SHORT_BODY.len(),
        })
    );
    assert!(matches!(
        Ats::new(super::tables::IDEMIA_COSMO_X_CONTACTLESS_NOTE_BYTES),
        Err(AtsError::LengthMismatch { .. })
    ));
    assert!(
        Atr::new(super::tables::IDEMIA_COSMO_X_CONTACTLESS_NOTE_BYTES).is_err(),
        "DVV Cosmo X contactless entry has inconsistent T0/TCK and must not pass Atr::new"
    );
}

#[test]
fn every_known_thales_multiapp_v5_atr_classifies() {
    let atrs = FineidCardModel::ThalesMultiAppV5_0.contact_atrs();
    assert_eq!(atrs.len(), super::THALES_MULTIAPP_V5_0_CONTACT_ATRS.len());
    for atr in atrs {
        assert_eq!(
            FineidCardModel::from_atr(&atr).expect("known Thales v5.0 ATR classifies"),
            FineidCardModel::ThalesMultiAppV5_0,
            "ATR {atr} should classify as Thales MultiApp v5.0"
        );
    }
}

#[test]
fn dvv_gemalto_multiapp_v4_2_atr_classifies() {
    let atrs = FineidCardModel::GemaltoMultiAppV4_2.contact_atrs();
    assert_eq!(atrs.len(), super::GEMALTO_MULTIAPP_V4_2_CONTACT_ATRS.len());
    for atr in atrs {
        assert_eq!(
            FineidCardModel::from_atr(&atr).expect("known Gemalto v4.2 ATR classifies"),
            FineidCardModel::GemaltoMultiAppV4_2
        );
    }
}

#[test]
fn idemia_cosmo_x_atr_classifies() {
    let atrs = FineidCardModel::IdemiaCosmoX.contact_atrs();
    assert_eq!(atrs.len(), super::IDEMIA_COSMO_X_CONTACT_ATRS.len());
    for atr in atrs {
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
        FineidCardModel::FinnishPassport,
    ] {
        assert!(FineidCardModel::all_known().contains(&model));
    }
}

#[test]
fn finnish_passport_contactless_atr_classifies_distinctly() {
    let atrs = FineidCardModel::FinnishPassport.contactless_atrs();
    assert_eq!(atrs.len(), 1);
    for atr in atrs {
        assert_eq!(
            FineidCardModel::from_atr(&atr).expect("passport ATR classifies"),
            FineidCardModel::FinnishPassport
        );
    }
    let m = FineidCardModel::FinnishPassport;
    assert_eq!(m.card_type(), CardType::TravelDocument);
    assert_eq!(m.card_type().as_dvv_label(), "Travel document");
    assert_eq!(m.vendor(), CardVendor::Thales);
    assert_eq!(m.fineid_specification(), "ICAO 9303");
}

#[test]
fn dvv_contact_atrs_and_contactless_atss_are_in_spec_bounds() {
    for &m in FineidCardModel::all_known() {
        for atr in m.contact_atrs() {
            let n = atr.to_wire_bytes().len();
            assert!(
                (ATR_MIN_LEN..=ATR_MAX_LEN).contains(&n),
                "{m:?} ATR length {n} out of ISO 7816-3 window"
            );
        }
        let expected_atss = match m {
            FineidCardModel::ThalesMultiAppV5_0 => super::THALES_MULTIAPP_V5_0_CONTACTLESS_ATSS,
            FineidCardModel::GemaltoMultiAppV4_2 => super::GEMALTO_MULTIAPP_V4_2_CONTACTLESS_ATSS,
            FineidCardModel::IdemiaCosmoX | FineidCardModel::FinnishPassport => &[],
        };
        assert_eq!(m.contactless_atss().len(), expected_atss.len());
    }
}

#[test]
fn citizen_pad_profiles_round_trip_without_claiming_other_interfaces() {
    use super::CitizenNfc;
    for &profile in CitizenNfc::ALL {
        let wire = profile.pcsc_atr();
        let atr = Atr::new(wire).expect("well-formed PC/SC answer including TCK");
        assert!(atr.has_contactless_envelope());
        assert_eq!(CitizenNfc::from_atr(&atr), Some(profile));
        assert_eq!(FineidCardModel::from_atr(&atr).ok(), Some(profile.model()));
        assert!(profile.model().contactless_atrs().contains(&atr));
        let mut damaged = wire;
        *damaged.last_mut().expect("check byte") ^= 1;
        assert!(Atr::new(damaged).is_err());
    }
    for model in [
        FineidCardModel::GemaltoMultiAppV4_2,
        FineidCardModel::ThalesMultiAppV5_0,
        FineidCardModel::IdemiaCosmoX,
    ] {
        for contact in model.contact_atrs() {
            assert!(!contact.has_contactless_envelope());
            assert!(CitizenNfc::from_atr(&contact).is_none());
        }
    }
    for passport in FineidCardModel::FinnishPassport.contactless_atrs() {
        assert!(passport.has_contactless_envelope());
        assert!(CitizenNfc::from_atr(&passport).is_none());
    }
}
