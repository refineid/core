// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{apdu_response, retries, select_pkcs15_wire};
use super::{ScriptedLoginCard, StatusWord, build_aod_record, probe_ref_wire, read_binary_wire};

// FINEID S1 v4.2 section 3.5.2 and S4-2 v4.0 section 4.2.
// The acceptance fixtures start with full PIN counters on both profiles.
const CITIZEN_PIN1: u8 = 0x11;
const ORG_PIN1: u8 = 0x03;
const FULL_COUNTER: u8 = 5;

#[test]
fn citizen_pin_change_requires_the_accepted_issuance_and_key() {
    use super::super::{CardSessionProfile, supports_pin_change};
    use crate::sign::Mechanism::{Ecdsa, RsaPkcs};
    use refineid_auth::ActivationScheme::{ActivationCodeIsPuk, PresetActivationPin};
    use refineid_card_ops::document::DocumentKind::{
        FinnishCitizenV31, FinnishCitizenV40, Unrecognized,
    };
    let preset = Some(PresetActivationPin);
    let accepted = CardSessionProfile::fineid(FinnishCitizenV40, Ecdsa, preset);
    assert_eq!(accepted, CardSessionProfile::FineidPresetCitizen);
    assert!(supports_pin_change(&accepted));
    assert_eq!(
        CardSessionProfile::fineid(Unrecognized, Ecdsa, preset),
        CardSessionProfile::Fineid
    );
    #[cfg(feature = "pin-change")]
    let opted_in = true;
    #[cfg(not(feature = "pin-change"))]
    let opted_in = false;
    for profile in [
        CardSessionProfile::fineid(FinnishCitizenV31, Ecdsa, preset),
        CardSessionProfile::fineid(FinnishCitizenV40, RsaPkcs, preset),
        CardSessionProfile::fineid(FinnishCitizenV40, Ecdsa, Some(ActivationCodeIsPuk)),
        CardSessionProfile::fineid(FinnishCitizenV40, Ecdsa, None),
    ] {
        assert_eq!(profile, CardSessionProfile::FineidCitizen);
        assert_eq!(
            profile.pin_scheme(),
            Some(refineid_auth::PinReferenceScheme::Citizen)
        );
        assert_eq!(supports_pin_change(&profile), opted_in);
    }
}

#[test]
fn live_citizen_numbering_stops_an_organizational_change_before_credentials() {
    use refineid_auth::{Pin1, UnvalidatedSecret};
    // FINEID S1 v4.2 section 3.5.2, citizen global PIN1.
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
        &super::super::CardSessionProfile::FineidOrganizational,
    );
    assert_eq!(result, Err(crate::ck::CKR_FUNCTION_NOT_SUPPORTED));
    assert_eq!(card.credentials_sent, 0);
}

#[test]
fn organizational_change_uses_one_credential_after_both_slot_checks() {
    use refineid_auth::{Pin1, UnvalidatedSecret};
    // FINEID S1 v4.2 section 3.5.2 and S4-2 v4.0 section 4.2.
    const ORG_PIN2: u8 = 0x04;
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
        &super::super::CardSessionProfile::FineidOrganizational,
    )
    .expect("active organizational profile");
    card.assert_drained();
    assert_eq!(card.credentials_sent, 1);
}

fn citizen_pin() -> refineid_auth::Pin1 {
    use refineid_auth::{Pin1, UnvalidatedSecret};
    const MAX: usize = 8;
    let mut digits = super::helpers::random_digits();
    digits.truncate(MAX);
    Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(digits)).expect("fixture PIN")
}

#[test]
fn citizen_change_sends_one_command_even_when_the_response_is_lost() {
    use super::super::{CardSessionProfile, card_pin_change::run_card_change_pin1_with_profile};
    // FINEID S1 v4.2 section 3.5.2 and S4-1 v4.2 section 8.1.5.
    const CITIZEN_PIN2: u8 = 0x82;
    const CITIZEN_PUK: u8 = 0x83;
    // FINEID S4-1 v4.0 EF.AOD with a synthetic PIN1 record.
    const AOD: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x4401);
    const AUTH_ID: u8 = 1;
    const MIN: u8 = 4;
    const MAX: u8 = 8;
    const SIGN_ID: u8 = 2;
    const PUK_ID: u8 = 3;
    let mut aod = build_aod_record(AUTH_ID, CITIZEN_PIN1, MIN, MAX, MAX, None);
    aod.extend(build_aod_record(SIGN_ID, CITIZEN_PIN2, MIN, MAX, MAX, None));
    aod.extend(build_aod_record(PUK_ID, CITIZEN_PUK, MAX, MAX, MAX, None));
    let select = || {
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        )
    };
    let probe = || {
        (
            probe_ref_wire(CITIZEN_PIN1),
            Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(FULL_COUNTER),
                },
            )),
        )
    };
    for (response, expected) in [
        (Ok(StatusWord::Success), Ok(())),
        (
            Err("response lost".to_owned()),
            Err(crate::ck::CKR_DEVICE_ERROR),
        ),
    ] {
        let mut card = ScriptedLoginCard::new(
            vec![
                select(),
                probe(),
                select(),
                (
                    super::select_ef_wire(AOD),
                    Ok(apdu_response(&[], StatusWord::Success)),
                ),
                (
                    read_binary_wire(0),
                    Ok(apdu_response(&aod, StatusWord::EndOfFile)),
                ),
                probe(),
                // ScriptedLoginCard answers both citizen activation container checks.
            ],
            Some(response),
        );
        let result = run_card_change_pin1_with_profile(
            &mut card,
            citizen_pin(),
            citizen_pin(),
            &CardSessionProfile::FineidPresetCitizen,
        );
        assert_eq!(result, expected);
        card.assert_drained();
        assert_eq!(card.credentials_sent, 1);
    }
}

#[test]
fn live_organizational_numbering_stops_a_citizen_change_before_credentials() {
    use super::super::{CardSessionProfile, card_pin_change::run_card_change_pin1_with_profile};
    for profile in [
        CardSessionProfile::FineidPresetCitizen,
        CardSessionProfile::FineidCitizen,
    ] {
        let mut card = ScriptedLoginCard::new(
            vec![
                (
                    select_pkcs15_wire(),
                    Ok(apdu_response(&[], StatusWord::Success)),
                ),
                (
                    probe_ref_wire(CITIZEN_PIN1),
                    Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
                ),
                (
                    probe_ref_wire(ORG_PIN1),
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
        let result =
            run_card_change_pin1_with_profile(&mut card, citizen_pin(), citizen_pin(), &profile);
        assert_eq!(result, Err(crate::ck::CKR_FUNCTION_NOT_SUPPORTED));
        assert_eq!(card.credentials_sent, 0);
        if super::super::supports_pin_change(&profile) {
            card.assert_drained();
        } else {
            assert_eq!(card.cursor, 0);
        }
    }
}
