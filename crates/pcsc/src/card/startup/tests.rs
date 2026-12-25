// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CosmoRead, WarmSelect};
use crate::ReaderAccessCap;
use pcsc::Protocol;
use refineid_apdu::{Aid, StatusWord, iso7816::SelectByAidNoFci};
use refineid_atr::fineid::FineidCardModel;
use refineid_pkcs15::PKCS15_AID;

#[test]
fn only_a_matching_public_contact_session_qualifies() {
    let atr = FineidCardModel::IdemiaCosmoX
        .contact_atrs()
        .remove(0)
        .to_wire_bytes();
    assert!(CosmoRead::qualify(ReaderAccessCap::PinSequence, Protocol::T1, &atr).is_none());
    assert!(CosmoRead::qualify(ReaderAccessCap::Read, Protocol::T0, &atr).is_none());
    assert!(CosmoRead::qualify(ReaderAccessCap::Read, Protocol::T1, &atr[1..]).is_none());
    assert!(CosmoRead::qualify(ReaderAccessCap::Read, Protocol::T1, &atr).is_some());
}

#[test]
fn only_the_exact_initial_public_select_can_be_rebuilt() {
    let select = SelectByAidNoFci {
        aid: Aid::from_slice(PKCS15_AID).expect("standard AID"),
    }
    .into_apdu();
    let other = SelectByAidNoFci {
        aid: Aid::from_slice(refineid_pkcs15::ESIGN_AID).expect("signing AID"),
    }
    .into_apdu();
    assert!(
        CosmoRead
            .recovery(&select, StatusWord::SecurityNotSatisfied)
            .is_none()
    );
    assert!(
        CosmoRead
            .recovery(&select, StatusWord::FileNotFound)
            .is_none()
    );
    assert!(
        CosmoRead
            .recovery(&other, StatusWord::WrongParametersP1P2)
            .is_none()
    );
    let WarmSelect(command) = CosmoRead
        .recovery(&select, StatusWord::WrongParametersP1P2)
        .expect("cold contact SELECT");
    assert_eq!(command, select);
}
