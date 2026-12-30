// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::manage::PinManageOps;

use super::{
    ApduClass, AuthError, CHANGE_COMMAND_COUNT, CHANGE_INDEX, CHANGE_P1_CURRENT_THEN_NEW,
    CHANGE_REFERENCE_DATA_INS, CITIZEN_UNBLOCK_COMMAND_COUNT, CONTAINER_READ_COMMAND_COUNT,
    CREDENTIAL_BODY_SCRATCH, CURRENT_DIGITS, CardPinLengths, DATA_OFFSET, GET_DATA_INS, INS_INDEX,
    LC_INDEX, ManageOutcome, NEW_DIGITS, NEW_PIN2_DIGITS, P1_INDEX, P2_INDEX, PIN_STORED_LENGTH,
    PUK_DIGITS, PinReferenceScheme, PinSlot, PinStatus, RESET_P1_CODE_THEN_NEW,
    RESET_RETRY_COUNTER_INS, RETRIES_THREE, Recorder, StatusWord, pin_counter, pin1, pin2, puk,
    puk_counter,
};

#[test]
fn estonian_change_and_unblock_pin2_work_while_activate_card_fails_closed() {
    const FIVE_DIGIT_PIN2: &[u8] = b"12345";
    const FIVE_DIGIT_NEW_PIN2: &[u8] = b"54321";

    let lengths = CardPinLengths::not_listed(PinReferenceScheme::Estonian);
    let mut change_transport = Recorder::new(vec![pin_counter(RETRIES_THREE), StatusWord::Success]);
    let changed = change_transport
        .change_pin2(&lengths, pin2(FIVE_DIGIT_PIN2), pin2(FIVE_DIGIT_NEW_PIN2))
        .expect("Estonian change_pin2 succeeds with 5-digit PIN 2");
    assert_eq!(changed, ManageOutcome::Ok);
    assert_eq!(change_transport.commands.len(), CHANGE_COMMAND_COUNT);
    let change_wire = &change_transport.commands[CHANGE_INDEX];
    assert_eq!(change_wire[INS_INDEX], CHANGE_REFERENCE_DATA_INS);
    assert_eq!(change_wire[P1_INDEX], CHANGE_P1_CURRENT_THEN_NEW);
    assert_eq!(
        change_wire[P2_INDEX],
        PinReferenceScheme::Estonian.reference(PinSlot::Pin2)
    );
    assert_eq!(usize::from(change_wire[LC_INDEX]), CREDENTIAL_BODY_SCRATCH);
    assert_eq!(
        &change_wire[DATA_OFFSET..DATA_OFFSET + FIVE_DIGIT_PIN2.len()],
        FIVE_DIGIT_PIN2
    );
    assert!(
        change_wire[DATA_OFFSET + FIVE_DIGIT_PIN2.len()..DATA_OFFSET + PIN_STORED_LENGTH]
            .iter()
            .all(|&byte| byte == crate::verify::ESTONIAN_EID_PAD_OCTET)
    );
    let new_start = DATA_OFFSET + PIN_STORED_LENGTH;
    assert_eq!(
        &change_wire[new_start..new_start + FIVE_DIGIT_NEW_PIN2.len()],
        FIVE_DIGIT_NEW_PIN2
    );
    assert!(
        change_wire[new_start + FIVE_DIGIT_NEW_PIN2.len()..]
            .iter()
            .all(|&byte| byte == crate::verify::ESTONIAN_EID_PAD_OCTET)
    );

    // A 4-digit PIN 2 is refused locally under Estonian bounds (5..=12) with zero APDUs.
    let mut short_pin2_transport = Recorder::new(vec![]);
    let short_err = short_pin2_transport
        .change_pin2(&lengths, pin2(CURRENT_DIGITS), pin2(FIVE_DIGIT_NEW_PIN2))
        .expect_err("Estonian change_pin2 refuses 4-digit PIN 2");
    assert!(matches!(short_err, AuthError::PinLength(_)));
    assert!(short_pin2_transport.commands.is_empty());

    let mut unblock_transport =
        Recorder::new(vec![puk_counter(RETRIES_THREE), StatusWord::Success]);
    let unblocked = unblock_transport
        .unblock_pin2(&lengths, puk(PUK_DIGITS), pin2(FIVE_DIGIT_NEW_PIN2))
        .expect("Estonian unblock_pin2 succeeds in one command");
    assert_eq!(unblocked, ManageOutcome::Ok);
    assert_eq!(
        unblock_transport.commands.len(),
        CITIZEN_UNBLOCK_COMMAND_COUNT
    );
    let reset_wire = &unblock_transport.commands[1];
    assert_eq!(reset_wire[INS_INDEX], RESET_RETRY_COUNTER_INS);
    assert_eq!(reset_wire[P1_INDEX], RESET_P1_CODE_THEN_NEW);
    assert_eq!(
        reset_wire[P2_INDEX],
        PinReferenceScheme::Estonian.reference(PinSlot::Pin2)
    );
    assert_eq!(usize::from(reset_wire[LC_INDEX]), CREDENTIAL_BODY_SCRATCH);
    assert_eq!(
        &reset_wire[DATA_OFFSET..DATA_OFFSET + PUK_DIGITS.len()],
        PUK_DIGITS
    );
    assert!(
        reset_wire[DATA_OFFSET + PUK_DIGITS.len()..DATA_OFFSET + PIN_STORED_LENGTH]
            .iter()
            .all(|&byte| byte == crate::verify::ESTONIAN_EID_PAD_OCTET)
    );
    let reset_new_start = DATA_OFFSET + PIN_STORED_LENGTH;
    assert_eq!(
        &reset_wire[reset_new_start..reset_new_start + FIVE_DIGIT_NEW_PIN2.len()],
        FIVE_DIGIT_NEW_PIN2
    );
    assert!(
        reset_wire[reset_new_start + FIVE_DIGIT_NEW_PIN2.len()..]
            .iter()
            .all(|&byte| byte == crate::verify::ESTONIAN_EID_PAD_OCTET)
    );

    /// PUK probe on EstEID 2025 falls back to GET DATA container when VERIFY returns no counter. FINEID S1 v4.2 section 3.15.2, GET DATA for PIN information.
    const GET_DATA_P1: u8 = 0x00;
    /// FINEID S1 v4.2 section 3.15.2, GET DATA for PIN information.
    const GET_DATA_P2: u8 = 0xFF;
    const GET_DATA_LC: u8 = 5;
    const GET_DATA_LE: u8 = 0x00;
    const TEMPLATE_LEN: u8 = 3;
    const REF_LEN: u8 = 1;
    let mut puk_fallback = Recorder::new(vec![
        StatusWord::AuthenticationFailed,
        StatusWord::AuthenticationBlocked,
    ]);
    let puk_state = puk_fallback
        .probe_puk_status_with_scheme(PinReferenceScheme::Estonian)
        .expect("Estonian PUK falls back to GET DATA container");
    assert_eq!(
        puk_state,
        PinStatus::Other(StatusWord::AuthenticationBlocked)
    );
    assert_eq!(puk_fallback.commands.len(), CONTAINER_READ_COMMAND_COUNT);
    assert_eq!(
        puk_fallback.commands[1],
        vec![
            ApduClass::Plain.as_byte(),
            GET_DATA_INS,
            GET_DATA_P1,
            GET_DATA_P2,
            GET_DATA_LC,
            crate::activation::PIN_CONTAINER_TEMPLATE_TAG,
            TEMPLATE_LEN,
            crate::activation::PIN_CONTAINER_REF_TAG,
            REF_LEN,
            PinReferenceScheme::Estonian.puk_reference(),
            GET_DATA_LE,
        ]
    );

    let mut transport = Recorder::new(vec![]);
    let activation_code = crate::activation::ActivationCode::reconstruct(
        crate::credentials::UnvalidatedSecret::from_owned_bytes(PUK_DIGITS.to_vec()),
        crate::activation::ActivationScheme::ActivationCodeIsPuk,
    )
    .expect("valid PUK-form activation code");
    let activate_pin2_err = transport
        .activate_bound(
            &lengths,
            activation_code,
            None,
            Some(pin2(NEW_PIN2_DIGITS)),
            |_| Ok::<(), AuthError<String>>(()),
        )
        .expect_err("Estonian activate_card with PIN2 must fail closed");
    assert!(matches!(
        activate_pin2_err,
        AuthError::UnsupportedSlot {
            scheme: PinReferenceScheme::Estonian,
            slot: PinSlot::Pin2,
        }
    ));
    assert!(
        transport.commands.is_empty(),
        "no APDU sent on activate_card with PIN2"
    );

    let activation_code = crate::activation::ActivationCode::reconstruct(
        crate::credentials::UnvalidatedSecret::from_owned_bytes(PUK_DIGITS.to_vec()),
        crate::activation::ActivationScheme::ActivationCodeIsPuk,
    )
    .expect("valid PUK-form activation code");
    let activate_pin1_err = transport
        .activate_bound(
            &lengths,
            activation_code,
            Some(pin1(NEW_DIGITS)),
            None,
            |_| Ok::<(), AuthError<String>>(()),
        )
        .expect_err("Estonian activate_card must fail closed even for PIN1-only");
    assert!(matches!(
        activate_pin1_err,
        AuthError::UnsupportedSlot {
            scheme: PinReferenceScheme::Estonian,
            slot: PinSlot::Pin1,
        }
    ));
    assert!(
        transport.commands.is_empty(),
        "no APDU sent on activate_card with PIN1 only"
    );
}
