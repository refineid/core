// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ContactlessEntry::{CitizenCan, IdentityCard, Manual, OrganizationPin1, PassportCan},
    DocumentRegistry, EST_EID_2025, FineidCardModel, PinStatus,
};
use refineid_apdu::PinRetries;
use refineid_pace::CanCardType::{Organisation, Personal};

// FINEID S4-2 PIN counter fixtures, independent of production policy.
const MIN_SAFE_TRIES: u8 = 2;
const FULL_COUNTER: u8 = 5;

fn remaining(count: u8) -> PinStatus {
    PinStatus::Remaining(PinRetries::from_nibble(count).expect("retry fixture"))
}

#[test]
fn only_a_live_organizational_counter_above_the_floor_offers_pin1() {
    let entry = |status| DocumentRegistry::contactless_entry(Some(Organisation), &[], status);
    for count in MIN_SAFE_TRIES..=FULL_COUNTER {
        assert_eq!(entry(remaining(count)), OrganizationPin1);
    }
    for status in [
        PinStatus::NoInfo,
        PinStatus::Locked,
        PinStatus::Verified,
        remaining(0),
        remaining(1),
        remaining(FULL_COUNTER + 1),
    ] {
        assert_eq!(entry(status), Manual);
    }
    assert_eq!(
        DocumentRegistry::contactless_entry(None, &[], remaining(FULL_COUNTER)),
        Manual
    );
}

#[test]
fn only_complete_matching_profiles_name_the_document() {
    let personal = |history: &[u8]| {
        DocumentRegistry::contactless_entry(Some(Personal), history, PinStatus::NoInfo)
    };
    let check = |history: &[u8], expected| {
        assert_eq!(personal(history), expected);
        for end in 0..history.len() {
            assert_eq!(personal(&history[..end]), Manual);
        }
        assert_eq!(
            DocumentRegistry::contactless_entry(None, history, PinStatus::NoInfo),
            Manual
        );
        assert_eq!(
            DocumentRegistry::contactless_entry(
                Some(Organisation),
                history,
                remaining(FULL_COUNTER)
            ),
            Manual
        );
    };
    check(EST_EID_2025, IdentityCard);
    assert_eq!(personal(b"eID"), Manual);
    let passports = FineidCardModel::FinnishPassport.contactless_atrs();
    assert!(!passports.is_empty());
    for atr in passports {
        check(atr.historical_bytes().as_bytes(), PassportCan);
    }
    for model in [
        FineidCardModel::ThalesMultiAppV5_0,
        FineidCardModel::GemaltoMultiAppV4_2,
    ] {
        let atrs = model.contact_atrs();
        assert!(!atrs.is_empty());
        for atr in atrs {
            check(atr.historical_bytes().as_bytes(), CitizenCan);
            assert_eq!(personal(&atr.to_wire_bytes()), Manual);
        }
    }
}
