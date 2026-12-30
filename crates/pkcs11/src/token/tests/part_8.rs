// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    LOGIN_READER_EVENTS, apdu_response, held_login_cache, login_cache, random_pin, retries,
    select_pkcs15_wire,
};
#[cfg(feature = "pin-change")]
use super::select_aid_wire;
use super::{
    CKR_DEVICE_ERROR, PinStatus, ScriptedLoginCard, StatusWord, build_aod_record,
    parsed_directory_profile, probe_ref_wire, read_binary_wire, select_abs_path_no_fci_wire,
};

pub(super) const DOC_NUMBER_TEXT: &str = "AA0000000";
fn select_document() -> Vec<u8> {
    let doc_path = refineid_apdu::iso7816::AbsolutePath::new(vec![
        refineid_pkcs15::DF_ESTONIAN_PERSONAL_DATA_FID,
        refineid_pkcs15::EF_ESTONIAN_DOCUMENT_NUMBER_FID,
    ])
    .expect("DF.DD / EF.5007 absolute path is valid");
    refineid_apdu::iso7816::SelectFile {
        class: refineid_apdu::ApduClass::Plain,
        target: refineid_apdu::iso7816::SelectFileTarget::AbsolutePath(doc_path),
        response_mode: refineid_apdu::iso7816::SelectFileResponseMode::Fcp,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

type Step = (Vec<u8>, Result<refineid_apdu::ResponseApdu, String>);
pub(super) fn document_steps() -> Vec<Step> {
    document_read(DOC_NUMBER_TEXT)
}

fn document_read(text: &str) -> Vec<Step> {
    let select_doc_wire = select_document();
    let probe_cap = u8::try_from(refineid_pkcs15::DOCUMENT_NUMBER_CHARS + 1)
        .expect("document-number probe cap fits u8");
    let read_doc_wire = refineid_apdu::iso7816::ReadBinary {
        class: refineid_apdu::ApduClass::Plain,
        offset: refineid_apdu::iso7816::ReadBinaryOffset::Direct(
            refineid_apdu::iso7816::DirectOffset15::try_new(0).expect("offset zero is valid"),
        ),
        le: probe_cap,
    }
    .into_apdu()
    .as_bytes()
    .to_vec();
    let doc_len_u16 = u16::try_from(text.len()).expect("document number length fits u16");
    let confirm_eof_one_wire = refineid_apdu::iso7816::ReadBinary {
        class: refineid_apdu::ApduClass::Plain,
        offset: refineid_apdu::iso7816::ReadBinaryOffset::Direct(
            refineid_apdu::iso7816::DirectOffset15::try_new(doc_len_u16)
                .expect("document number offset is valid"),
        ),
        le: 1,
    }
    .into_apdu()
    .as_bytes()
    .to_vec();
    let confirm_eof_full_wire = refineid_apdu::iso7816::ReadBinary {
        class: refineid_apdu::ApduClass::Plain,
        offset: refineid_apdu::iso7816::ReadBinaryOffset::Direct(
            refineid_apdu::iso7816::DirectOffset15::try_new(doc_len_u16)
                .expect("document number offset is valid"),
        ),
        le: 0,
    }
    .into_apdu()
    .as_bytes()
    .to_vec();
    vec![
        (select_doc_wire, Ok(apdu_response(&[], StatusWord::Success))),
        (
            read_doc_wire,
            Ok(apdu_response(text.as_bytes(), StatusWord::Success)),
        ),
        (
            confirm_eof_one_wire,
            Ok(apdu_response(&[], StatusWord::EndOfFile)),
        ),
        (
            confirm_eof_full_wire,
            Ok(apdu_response(&[], StatusWord::EndOfFile)),
        ),
    ]
}

#[test]
fn directory_binding_refuses_a_different_document_before_any_credential() {
    use super::directory_fixture::{CUSTOM_AID, CUSTOM_AOD_EF, CUSTOM_AUTH_ID, CUSTOM_KEY_REF};
    const OTHER: &str = "BB0000000";
    const AUTH: u8 = 0x81;
    const MIN: u8 = 4;
    const BLOCK: u8 = 12;
    const PAD: u8 = 0;
    let record = build_aod_record(CUSTOM_AUTH_ID, AUTH, MIN, BLOCK, BLOCK, Some(PAD));
    let selected = parsed_directory_profile(
        CUSTOM_AID,
        CUSTOM_AOD_EF,
        CUSTOM_KEY_REF,
        CUSTOM_AUTH_ID,
        &record,
        AUTH,
    );
    let mut card = ScriptedLoginCard::new(document_read(OTHER), None);
    let result = super::super::card_session::live_token_serial_in_application(
        &mut card,
        Some(&selected),
        refineid_auth::PinReferenceScheme::Estonian,
    );
    assert_eq!(result, Err(crate::ck::CKR_DEVICE_REMOVED));
    card.assert_drained();
    assert_eq!(card.credentials_sent, 0);
}

#[test]
fn estonian_login_uses_the_document_number_without_reading_token_info() {
    let scheme = refineid_auth::PinReferenceScheme::Estonian;
    let pristine = scheme.pin_retry_limit();
    let probe_for = |target: refineid_auth::PinReferenceScheme| {
        probe_ref_wire(target.reference(refineid_auth::PinSlot::Pin1))
    };
    let probe_ok = Ok(apdu_response(
        &[],
        StatusWord::PinIncorrect {
            retries: retries(pristine),
        },
    ));
    let mut steps = vec![
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            probe_for(refineid_auth::PinReferenceScheme::Citizen),
            Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
        ),
        (
            probe_for(refineid_auth::PinReferenceScheme::Organizational),
            Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
        ),
        (probe_for(scheme), probe_ok.clone()),
    ];
    steps.extend(document_steps());
    steps.push((
        select_pkcs15_wire(),
        Ok(apdu_response(&[], StatusWord::Success)),
    ));
    let mut changing = ScriptedLoginCard::new(steps.clone(), None);
    const SYNTHETIC_CHIP: &str = "01020304";
    let chip = refineid_pkcs15::ChipSerial::new(SYNTHETIC_CHIP.to_owned());
    let (numbering, binding) = super::super::card_pin_change::change_identity(
        &mut changing,
        &super::super::CardSessionProfile::Fineid,
        Some(&chip),
    )
    .expect("readable chip serial does not override the Estonian document");
    changing.assert_drained();
    assert_eq!(changing.credentials_sent, 0);
    assert_eq!(numbering, scheme);
    assert_eq!(binding.as_str(), DOC_NUMBER_TEXT);
    steps.push((probe_for(scheme), probe_ok));
    let mut card = ScriptedLoginCard::new(steps, Some(Ok(StatusWord::Success)));
    let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(login_cache()));
    super::super::run_card_login_with_profile(
        &mut card,
        || Ok(LOGIN_READER_EVENTS),
        &pin_cache,
        random_pin(),
        &super::super::CardSessionProfile::Fineid,
    )
    .expect("Estonian login binds to the document number");
    card.assert_drained();
    let mut guard = pin_cache.lock().expect("cache mutex is unpoisoned");
    let expected_serial = refineid_pkcs15::ChipSerial::new(DOC_NUMBER_TEXT.to_owned());
    assert!(
        guard
            .checkout_pin1(
                &expected_serial,
                LOGIN_READER_EVENTS,
                scheme,
                PinStatus::Remaining(retries(pristine)),
            )
            .is_some(),
        "held PIN1 must bind to the document number and Estonian scheme"
    );
}

#[test]
fn estonian_login_stops_before_verify_on_document_read_error() {
    let scheme = refineid_auth::PinReferenceScheme::Estonian;
    let pristine = scheme.pin_retry_limit();
    let probe_for = |target: refineid_auth::PinReferenceScheme| {
        probe_ref_wire(target.reference(refineid_auth::PinSlot::Pin1))
    };
    let steps = vec![
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            probe_for(refineid_auth::PinReferenceScheme::Citizen),
            Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
        ),
        (
            probe_for(refineid_auth::PinReferenceScheme::Organizational),
            Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
        ),
        (
            probe_for(scheme),
            Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(pristine),
                },
            )),
        ),
        (
            select_document(),
            Err("document transport fault".to_owned()),
        ),
    ];
    let mut card = ScriptedLoginCard::new(steps, None);
    let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
    let res = super::super::run_card_login_with_profile(
        &mut card,
        || Ok(LOGIN_READER_EVENTS),
        &pin_cache,
        random_pin(),
        &super::super::CardSessionProfile::Fineid,
    );
    assert_eq!(res, Err(CKR_DEVICE_ERROR));
    card.assert_drained();
    assert!(
        !pin_cache
            .lock()
            .expect("cache mutex is unpoisoned")
            .holds_pin1()
    );
}

#[cfg(feature = "pin-change")]
#[test]
fn directory_change_pin1_honors_live_aod_parameters_and_fails_closed_on_drift() {
    use super::directory_fixture::{
        CUSTOM_AID, CUSTOM_AOD_EF, CUSTOM_AUTH_ID, CUSTOM_MAX, CUSTOM_MIN, CUSTOM_PAD,
        CUSTOM_PIN1_REF, CUSTOM_STORED,
    };
    const CURRENT_PIN1_DIGITS: &[u8] = b"54321";
    const REPLACEMENT_PIN1_DIGITS: &[u8] = b"67890";
    const TWO_PIN_BLOCKS: u8 = 2;
    /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
    const APDU_P2_INDEX: usize = 3;
    const APDU_LC_INDEX: usize = 4;
    const APDU_DATA_START: usize = 5;

    let ef_aod = build_aod_record(
        CUSTOM_AUTH_ID,
        CUSTOM_PIN1_REF,
        CUSTOM_MIN,
        CUSTOM_STORED,
        CUSTOM_MAX,
        Some(CUSTOM_PAD),
    );
    let profile = super::estonian_session();
    let pristine = refineid_auth::PinReferenceScheme::Estonian.pin_retry_limit();
    let steps = vec![
        (
            select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_binary_wire(0),
            Ok(apdu_response(&ef_aod, StatusWord::EndOfFile)),
        ),
        (
            select_aid_wire(CUSTOM_AID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            probe_ref_wire(CUSTOM_PIN1_REF),
            Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(pristine),
                },
            )),
        ),
    ];
    let mut card = ScriptedLoginCard::new(steps, Some(Ok(StatusWord::Success)));
    let current = refineid_auth::Pin1::reconstruct(
        refineid_auth::UnvalidatedSecret::from_owned_bytes(CURRENT_PIN1_DIGITS.to_vec()),
    )
    .expect("current PIN1");
    let next = refineid_auth::Pin1::reconstruct(
        refineid_auth::UnvalidatedSecret::from_owned_bytes(REPLACEMENT_PIN1_DIGITS.to_vec()),
    )
    .expect("new PIN1");
    super::super::run_card_change_pin1_with_profile(&mut card, current, next, &profile)
        .expect("directory PIN1 change succeeds");
    card.assert_drained();
    let wire = card
        .last_credential_wire
        .as_ref()
        .expect("CHANGE REFERENCE DATA wire recorded");
    assert_eq!(wire[1], refineid_auth::manage::CHANGE_REFERENCE_DATA_INS);
    assert_eq!(wire[APDU_P2_INDEX], CUSTOM_PIN1_REF);
    assert_eq!(wire[APDU_LC_INDEX], CUSTOM_STORED * TWO_PIN_BLOCKS);
    assert_eq!(
        &wire[APDU_DATA_START..],
        &[
            b'5', b'4', b'3', b'2', b'1', CUSTOM_PAD, CUSTOM_PAD, CUSTOM_PAD, b'6', b'7', b'8',
            b'9', b'0', CUSTOM_PAD, CUSTOM_PAD, CUSTOM_PAD,
        ]
    );
}

#[test]
fn directory_login_and_sign_fail_closed_with_zero_credentials_when_live_aod_drifts_or_omits_pad() {
    const CUSTOM_AID: &[u8] = &[0xD2, 0x33, 0x00, 0x00, 0x00, 0x45, 0x45, 0x32];
    const CUSTOM_AOD_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5203);
    const AUTH_ID: u8 = 0x11;
    const PIN_REF: u8 = 0x84;
    const KEY_REF: u8 = 0x01;
    const MIN_LEN: u8 = 4;
    const STORED_LEN: u8 = 12;
    const ORIGINAL_PAD: u8 = 0x00;
    const DRIFTED_PAD: u8 = 0xFF;

    let original_aod = build_aod_record(
        AUTH_ID,
        PIN_REF,
        MIN_LEN,
        STORED_LEN,
        STORED_LEN,
        Some(ORIGINAL_PAD),
    );
    let profile = super::super::CardSessionProfile::Directory(parsed_directory_profile(
        CUSTOM_AID,
        CUSTOM_AOD_EF,
        KEY_REF,
        AUTH_ID,
        &original_aod,
        PIN_REF,
    ));

    let drifted_pad = build_aod_record(
        AUTH_ID,
        PIN_REF,
        MIN_LEN,
        STORED_LEN,
        STORED_LEN,
        Some(DRIFTED_PAD),
    );
    let omitted_pad = build_aod_record(AUTH_ID, PIN_REF, MIN_LEN, STORED_LEN, STORED_LEN, None);
    let digest = refineid_digest::Sha384::of(b"drifted aod sign must send zero credentials");

    for bad_aod in [drifted_pad, omitted_pad] {
        let login_steps = vec![
            (
                select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&bad_aod, StatusWord::EndOfFile)),
            ),
        ];
        let mut login_card = ScriptedLoginCard::new(login_steps.clone(), None);
        let login_cache_arc = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let login_res = super::super::run_card_login_with_profile(
            &mut login_card,
            || Ok(LOGIN_READER_EVENTS),
            &login_cache_arc,
            random_pin(),
            &profile,
        );
        assert_eq!(login_res, Err(CKR_DEVICE_ERROR));
        login_card.assert_drained();
        assert_eq!(login_card.credentials_sent, 0);
        assert!(
            !login_cache_arc
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );

        let mut sign_card = ScriptedLoginCard::new(login_steps, None);
        let sign_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let request =
            crate::sign::CardSignInput::parse(crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                digest.as_bytes(),
            ))
            .expect("SHA-384 ECDSA digest parses");
        let sign_res = super::super::run_card_sign_with_profile(
            &mut sign_card,
            || Ok(LOGIN_READER_EVENTS),
            &sign_cache,
            &profile,
            request,
        );
        assert_eq!(sign_res, Err(CKR_DEVICE_ERROR));
        sign_card.assert_drained();
        assert_eq!(sign_card.credentials_sent, 0);
        assert!(
            !sign_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }
}
