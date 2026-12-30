// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PUK-channel PIN resets and PIN 1-channel PIN 1 changes over PACE and
//! secure messaging.

use refineid_apdu::{ResponseApdu, StatusWord};
use refineid_auth::manage::{CHANGE_P1_CURRENT_THEN_NEW, CHANGE_REFERENCE_DATA_INS};
use refineid_auth::verify::{VERIFY_INS, VERIFY_P1};
use refineid_auth::{
    AuthError, ChannelProof, FlooredCredential, ManageOutcome, Pin1PaceChannel as _,
    Pin1PaceChannelOps as _, PinReferenceScheme, PinSlot, PinStatus, PukPaceChannel as _,
    PukPaceChannelOps as _, RetryFloorRefusal,
};

use super::{
    NEW_PIN1, NEW_PIN2, SHORT_PIN2, SYNTHETIC_PIN1, SYNTHETIC_PUK, TRIES_AT_FLOOR,
    TRIES_BELOW_FLOOR, answer, counter, lengths, pin1, pin2, plain, puk, reset_wire, tries,
};
use crate::testkit::{OrganizationalCard, organizational_card_access};
use crate::{OpenedByPin1, OpenedByPuk, PoisonedTransport, SmTransport, run_pace};

/// The PUK's initial tries on the organizational card (FINEID S4-2 v4.0
/// section 4.3.2).
const PUK_INITIAL_TRIES: u8 = 5;
/// A status word outside the modeled set, an answer whose effect on the
/// counter is unknown. ISO/IEC 7816-4 response status bytes SW1 and SW2.
const UNMODELED_SW: u16 = 0x6F00;

fn verify_puk_wire() -> Vec<u8> {
    plain(
        VERIFY_INS,
        VERIFY_P1,
        PinReferenceScheme::Organizational.puk_reference(),
        &[SYNTHETIC_PUK],
    )
}

fn puk_channel_answering(
    mse: StatusWord,
    answers: Vec<ResponseApdu>,
) -> SmTransport<OrganizationalCard, OpenedByPuk> {
    let mut card = OrganizationalCard::new(
        PinReferenceScheme::Organizational.puk_reference(),
        SYNTHETIC_PUK,
        answers,
    )
    .answering_mse_with(mse);
    let session = run_pace(&mut card, &organizational_card_access(), &puk())
        .expect("the synthetic card accepts the PUK");
    SmTransport::new(card, session)
}

fn puk_channel(answers: Vec<ResponseApdu>) -> SmTransport<OrganizationalCard, OpenedByPuk> {
    puk_channel_answering(StatusWord::Success, answers)
}

fn pin1_channel_answering(
    mse: StatusWord,
    answers: Vec<ResponseApdu>,
) -> SmTransport<OrganizationalCard, OpenedByPin1> {
    let mut card = OrganizationalCard::new(
        PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
        SYNTHETIC_PIN1,
        answers,
    )
    .answering_mse_with(mse);
    let session = run_pace(
        &mut card,
        &organizational_card_access(),
        &pin1(SYNTHETIC_PIN1),
    )
    .expect("the synthetic card accepts PIN 1");
    SmTransport::new(card, session)
}

#[test]
fn a_puk_channel_starts_from_the_puk_s_initial_tries() {
    let channel = puk_channel(Vec::new());
    assert_eq!(
        channel.puk_counter(),
        PinStatus::Remaining(tries(PUK_INITIAL_TRIES))
    );
}

#[test]
fn the_handshake_proof_resets_each_pin_with_only_the_new_pin_and_no_puk() {
    let mut channel = puk_channel(vec![
        answer(StatusWord::Success),
        answer(StatusWord::Success),
    ]);
    let pin1_outcome = channel
        .reset_pin1_after_puk_pace(&lengths(), pin1(NEW_PIN1), ChannelProof::PaceHandshake)
        .expect("sent");
    let pin2_outcome = channel
        .reset_pin2_after_puk_pace(&lengths(), pin2(NEW_PIN2), ChannelProof::PaceHandshake)
        .expect("sent");
    assert_eq!(pin1_outcome, ManageOutcome::Ok);
    assert_eq!(pin2_outcome, ManageOutcome::Ok);
    let card = channel
        .into_inner()
        .unwrap_or_else(PoisonedTransport::into_transport_for_reset);
    assert_eq!(
        card.protected_commands(),
        [
            reset_wire(PinSlot::Pin1, NEW_PIN1),
            reset_wire(PinSlot::Pin2, NEW_PIN2)
        ]
    );
    assert_eq!(card.credential_commands(), card.protected_commands().len());
}

#[test]
fn a_reset_the_card_does_not_authorise_leaves_the_puk_record_alone() {
    let mut channel = puk_channel(vec![answer(StatusWord::SecurityNotSatisfied)]);
    let outcome = channel
        .reset_pin1_after_puk_pace(&lengths(), pin1(NEW_PIN1), ChannelProof::PaceHandshake)
        .expect("sent");
    assert_eq!(
        outcome,
        ManageOutcome::Other(StatusWord::SecurityNotSatisfied)
    );
    assert_eq!(
        channel.puk_counter(),
        PinStatus::Remaining(tries(PUK_INITIAL_TRIES))
    );
}

#[test]
fn presenting_the_puk_again_verifies_it_inside_the_channel_before_the_reset() {
    let mut channel = puk_channel(vec![
        answer(StatusWord::Success),
        answer(StatusWord::Success),
    ]);
    let outcome = channel
        .reset_pin2_after_puk_pace(
            &lengths(),
            pin2(NEW_PIN2),
            ChannelProof::PresentAgain(puk()),
        )
        .expect("sent");
    assert_eq!(outcome, ManageOutcome::Ok);
    let card = channel
        .into_inner()
        .unwrap_or_else(PoisonedTransport::into_transport_for_reset);
    assert_eq!(
        card.protected_commands(),
        [verify_puk_wire(), reset_wire(PinSlot::Pin2, NEW_PIN2)]
    );
}

#[test]
fn a_refused_puk_sends_no_reset_and_the_floor_then_refuses_it_with_nothing_sent() {
    let mut channel = puk_channel(vec![answer(counter(TRIES_BELOW_FLOOR))]);
    let outcome = channel
        .reset_pin1_after_puk_pace(
            &lengths(),
            pin1(NEW_PIN1),
            ChannelProof::PresentAgain(puk()),
        )
        .expect("sent");
    assert_eq!(
        outcome,
        ManageOutcome::WrongCredential {
            retries_left: tries(TRIES_BELOW_FLOOR)
        }
    );
    assert_eq!(
        channel.puk_counter(),
        PinStatus::Remaining(tries(TRIES_BELOW_FLOOR))
    );
    let refused = channel.reset_pin1_after_puk_pace(
        &lengths(),
        pin1(NEW_PIN1),
        ChannelProof::PresentAgain(puk()),
    );
    assert!(matches!(
        refused,
        Err(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
            credential: FlooredCredential::Puk,
            remaining,
        })) if remaining.get() == TRIES_BELOW_FLOOR
    ));
    let card = channel
        .into_inner()
        .unwrap_or_else(PoisonedTransport::into_transport_for_reset);
    assert_eq!(card.protected_commands(), [verify_puk_wire()]);
}

#[test]
fn a_channel_opened_at_three_puk_tries_serves_one_presentation_at_the_floor() {
    let mut channel = puk_channel_answering(
        counter(TRIES_AT_FLOOR),
        vec![answer(StatusWord::Success), answer(StatusWord::Success)],
    );
    assert_eq!(
        channel.puk_counter(),
        PinStatus::Remaining(tries(TRIES_AT_FLOOR))
    );
    let outcome = channel
        .reset_pin1_after_puk_pace(
            &lengths(),
            pin1(NEW_PIN1),
            ChannelProof::PresentAgain(puk()),
        )
        .expect("served at the floor");
    assert_eq!(outcome, ManageOutcome::Ok);
}

#[test]
fn an_unknown_answer_to_the_puk_ends_presentations_on_the_channel() {
    let mut channel = puk_channel(vec![answer(StatusWord::from_u16(UNMODELED_SW))]);
    let outcome = channel
        .reset_pin1_after_puk_pace(
            &lengths(),
            pin1(NEW_PIN1),
            ChannelProof::PresentAgain(puk()),
        )
        .expect("sent");
    assert_eq!(
        outcome,
        ManageOutcome::Other(StatusWord::from_u16(UNMODELED_SW))
    );
    let refused = channel.reset_pin1_after_puk_pace(
        &lengths(),
        pin1(NEW_PIN1),
        ChannelProof::PresentAgain(puk()),
    );
    assert!(matches!(
        refused,
        Err(AuthError::RetryFloor(
            RetryFloorRefusal::CounterUnreadable {
                credential: FlooredCredential::Puk
            }
        ))
    ));
}

#[test]
fn a_new_pin_the_card_does_not_accept_is_refused_before_any_command() {
    let mut channel = puk_channel(Vec::new());
    let refused = channel.reset_pin2_after_puk_pace(
        &lengths(),
        pin2(SHORT_PIN2),
        ChannelProof::PaceHandshake,
    );
    assert!(matches!(refused, Err(AuthError::PinLength(_))));
    assert!(
        channel
            .into_inner()
            .unwrap_or_else(PoisonedTransport::into_transport_for_reset)
            .protected_commands()
            .is_empty()
    );
}

#[test]
fn the_puk_record_survives_a_channel_rebuild() {
    let mut channel = puk_channel(vec![answer(counter(TRIES_BELOW_FLOOR))]);
    let _ = channel.reset_pin1_after_puk_pace(
        &lengths(),
        pin1(NEW_PIN1),
        ChannelProof::PresentAgain(puk()),
    );
    let (card, session) = channel.into_parts();
    let session = session.expect("healthy channel yields session");
    let channel = SmTransport::new(card, session);
    assert_eq!(
        channel.puk_counter(),
        PinStatus::Remaining(tries(TRIES_BELOW_FLOOR))
    );
}

#[test]
fn the_handshake_proof_changes_pin1_with_a_reset_carrying_only_the_new_pin() {
    let mut channel =
        pin1_channel_answering(StatusWord::Success, vec![answer(StatusWord::Success)]);
    let outcome = channel
        .change_pin1_after_pin1_pace(&lengths(), pin1(NEW_PIN1), ChannelProof::PaceHandshake)
        .expect("sent");
    assert_eq!(outcome, ManageOutcome::Ok);
    assert_eq!(
        channel
            .into_inner()
            .unwrap_or_else(PoisonedTransport::into_transport_for_reset)
            .protected_commands(),
        [reset_wire(PinSlot::Pin1, NEW_PIN1)]
    );
}

#[test]
fn presenting_pin1_again_changes_it_with_the_current_and_the_new_pin() {
    let mut channel = pin1_channel_answering(
        StatusWord::Success,
        vec![answer(counter(TRIES_BELOW_FLOOR))],
    );
    let outcome = channel
        .change_pin1_after_pin1_pace(
            &lengths(),
            pin1(NEW_PIN1),
            ChannelProof::PresentAgain(pin1(SYNTHETIC_PIN1)),
        )
        .expect("sent");
    assert_eq!(
        outcome,
        ManageOutcome::WrongCredential {
            retries_left: tries(TRIES_BELOW_FLOOR)
        }
    );
    assert_eq!(
        channel.pin1_counter(),
        PinStatus::Remaining(tries(TRIES_BELOW_FLOOR))
    );
    let refused = channel.change_pin1_after_pin1_pace(
        &lengths(),
        pin1(NEW_PIN1),
        ChannelProof::PresentAgain(pin1(SYNTHETIC_PIN1)),
    );
    assert!(matches!(
        refused,
        Err(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
            credential: FlooredCredential::Pin1,
            ..
        }))
    ));
    assert_eq!(
        channel
            .into_inner()
            .unwrap_or_else(PoisonedTransport::into_transport_for_reset)
            .protected_commands(),
        [plain(
            CHANGE_REFERENCE_DATA_INS,
            CHANGE_P1_CURRENT_THEN_NEW,
            PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
            &[SYNTHETIC_PIN1, NEW_PIN1],
        )]
    );
}

#[test]
fn an_accepted_pin1_change_sends_current_and_new_and_keeps_the_record() {
    let mut channel =
        pin1_channel_answering(StatusWord::Success, vec![answer(StatusWord::Success)]);
    let before = channel.pin1_counter();
    let outcome = channel
        .change_pin1_after_pin1_pace(
            &lengths(),
            pin1(NEW_PIN1),
            ChannelProof::PresentAgain(pin1(SYNTHETIC_PIN1)),
        )
        .expect("sent");
    assert_eq!(outcome, ManageOutcome::Ok);
    assert_eq!(channel.pin1_counter(), before);
    assert_eq!(
        channel
            .into_inner()
            .unwrap_or_else(PoisonedTransport::into_transport_for_reset)
            .protected_commands(),
        [plain(
            CHANGE_REFERENCE_DATA_INS,
            CHANGE_P1_CURRENT_THEN_NEW,
            PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
            &[SYNTHETIC_PIN1, NEW_PIN1],
        )]
    );
}
