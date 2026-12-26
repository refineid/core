// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{apdu_response, retries, select_pkcs15_wire};
use super::{ScriptedLoginCard, StatusWord, build_aod_record, probe_ref_wire, read_binary_wire};

#[cfg(not(feature = "pin-change"))]
#[test]
fn live_citizen_numbering_stops_an_organizational_change_before_credentials() {
    use refineid_auth::{Pin1, UnvalidatedSecret};
    // FINEID S1 v4.2 section 3.5.2, citizen global PIN1.
    const CITIZEN_PIN1: u8 = 0x11;
    const FULL_COUNTER: u8 = 5;
    let mut card = ScriptedLoginCard::new(
        vec![
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                probe_ref_wire(CITIZEN_PIN1),
                Ok(apdu_response(
                    &[],
                    StatusWord::PinIncorrect {
                        retries: retries(FULL_COUNTER),
                    },
                )),
            ),
        ],
        None,
    );
    let pin = || {
        Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(
            super::helpers::random_digits(),
        ))
        .expect("fixture PIN")
    };
    let result = super::super::card_pin_change::run_card_change_pin1_with_profile(
        &mut card,
        pin(),
        pin(),
        &super::super::CardSessionProfile::Fineid,
    );
    assert_eq!(result, Err(crate::ck::CKR_FUNCTION_NOT_SUPPORTED));
    assert_eq!(card.credentials_sent, 0);
}

#[test]
fn organizational_change_uses_one_credential_after_both_slot_checks() {
    use refineid_auth::{Pin1, UnvalidatedSecret};
    // FINEID S1 v4.2 section 3.5.2 and S4-2 v4.0 section 4.2.
    const CITIZEN_PIN1: u8 = 0x11;
    const ORG_PIN1: u8 = 0x03;
    const ORG_PIN2: u8 = 0x04;
    const FULL_COUNTER: u8 = 5;
    // FINEID S4-2 v4.0 EF.AOD and a synthetic PIN1 record.
    const AOD: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x4401);
    const AUTH_ID: u8 = 1;
    const MIN: u8 = 4;
    const MAX: u8 = 8;
    let aod = build_aod_record(AUTH_ID, ORG_PIN1, MIN, MAX, MAX, None);
    let select = || {
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        )
    };
    let probe = |reference| {
        (
            probe_ref_wire(reference),
            Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(FULL_COUNTER),
                },
            )),
        )
    };
    let mut card = ScriptedLoginCard::new(
        vec![
            select(),
            (
                probe_ref_wire(CITIZEN_PIN1),
                Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
            ),
            probe(ORG_PIN1),
            select(),
            (
                super::select_ef_wire(AOD),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&aod, StatusWord::EndOfFile)),
            ),
            probe(ORG_PIN1),
            probe(ORG_PIN2),
        ],
        Some(Ok(StatusWord::Success)),
    );
    let pin = || {
        let mut digits = super::helpers::random_digits();
        digits.truncate(usize::from(MAX));
        Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(digits)).expect("fixture PIN")
    };
    super::super::card_pin_change::run_card_change_pin1_with_profile(
        &mut card,
        pin(),
        pin(),
        &super::super::CardSessionProfile::Fineid,
    )
    .expect("active organizational profile");
    card.assert_drained();
    assert_eq!(card.credentials_sent, 1);
}
