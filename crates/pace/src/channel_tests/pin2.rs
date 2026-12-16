// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PIN 2 verification and PIN 2 change on a channel PACE opened with PIN 2.

use refineid_apdu::iso7816::{
    SelectByAidNoFci, SelectFile, SelectFileResponseMode, SelectFileTarget,
};
use refineid_apdu::{Aid, ApduClass, FileId, ResponseApdu, StatusWord};
use refineid_auth::manage::{CHANGE_P1_CURRENT_THEN_NEW, CHANGE_REFERENCE_DATA_INS};
use refineid_auth::verify::{VERIFY_INS, VERIFY_P1};
use refineid_auth::{
    AuthError, ChannelProof, FlooredCredential, ManageOutcome, Pin2ChangeError,
    Pin2PaceChannel as _, Pin2PaceChannelOps as _, PinReferenceScheme, PinSlot, PinStatus,
    RetryFloorRefusal, VerifyOutcome,
};
use refineid_pkcs15::ESIGN_AID;

use super::{
    NEW_PIN2, SHORT_PIN2, SYNTHETIC_PIN2, TRIES_AT_FLOOR, TRIES_BELOW_FLOOR, answer, counter,
    lengths, pin2, plain, reset_wire, tries,
};
use crate::testkit::{OrganizationalCard, organizational_card_access};
use crate::{OpenedByPin2, PoisonedTransport, SmError, SmTransport, run_pace};

/// A PIN's initial tries on the organizational card (FINEID S4-2 v4.0
/// section 4.3).
const PIN_INITIAL_TRIES: u8 = 5;

fn pin2_channel_answering(
    mse: StatusWord,
    answers: Vec<ResponseApdu>,
) -> SmTransport<OrganizationalCard, OpenedByPin2> {
    let mut card = OrganizationalCard::new(
        PinReferenceScheme::Organizational.reference(PinSlot::Pin2),
        SYNTHETIC_PIN2,
        answers,
    )
    .answering_mse_with(mse);
    let session = run_pace(
        &mut card,
        &organizational_card_access(),
        &pin2(SYNTHETIC_PIN2),
    )
    .expect("the synthetic card accepts PIN 2");
    SmTransport::new(card, session)
}

fn verify_pin2_wire() -> Vec<u8> {
    plain(
        VERIFY_INS,
        VERIFY_P1,
        PinReferenceScheme::Organizational.reference(PinSlot::Pin2),
        &[SYNTHETIC_PIN2],
    )
}

/// The SELECT of the MF that starts the way into DF.ESIGN.
fn select_mf_wire() -> Vec<u8> {
    SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AnyByFileId(Some(FileId::MF)),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

/// The SELECT of DF.ESIGN by its published name.
fn select_esign_by_name_wire() -> Vec<u8> {
    SelectByAidNoFci {
        aid: Aid::from_slice(ESIGN_AID).expect("the published name is an AID"),
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

fn change_pin2_wire() -> Vec<u8> {
    plain(
        CHANGE_REFERENCE_DATA_INS,
        CHANGE_P1_CURRENT_THEN_NEW,
        PinReferenceScheme::Organizational.reference(PinSlot::Pin2),
        &[SYNTHETIC_PIN2, NEW_PIN2],
    )
}

/// The card's answers to the two SELECTs into DF.ESIGN, then `change`.
fn into_esign_then(change: StatusWord) -> Vec<ResponseApdu> {
    vec![
        answer(StatusWord::Success),
        answer(StatusWord::Success),
        answer(change),
    ]
}

fn change_pin2_presenting_again(
    channel: &mut SmTransport<OrganizationalCard, OpenedByPin2>,
) -> Result<ManageOutcome, Pin2ChangeError<SmError<String>>> {
    channel.change_pin2_after_pin2_pace(
        &lengths(),
        pin2(NEW_PIN2),
        ChannelProof::PresentAgain(pin2(SYNTHETIC_PIN2)),
    )
}

#[test]
fn a_pin2_channel_starts_from_the_mse_answer() {
    let channel = pin2_channel_answering(StatusWord::Success, Vec::new());
    assert_eq!(
        channel.pin2_counter(),
        PinStatus::Remaining(tries(PIN_INITIAL_TRIES))
    );
    let channel = pin2_channel_answering(counter(TRIES_AT_FLOOR), Vec::new());
    assert_eq!(
        channel.pin2_counter(),
        PinStatus::Remaining(tries(TRIES_AT_FLOOR))
    );
}

#[test]
fn presenting_pin2_again_sends_the_verify_alone_and_an_accepted_one_leaves_pin2_verified() {
    let mut channel =
        pin2_channel_answering(counter(TRIES_AT_FLOOR), vec![answer(StatusWord::Success)]);
    let outcome = channel
        .verify_pin2_after_pin2_pace(pin2(SYNTHETIC_PIN2))
        .expect("served at the floor");
    assert_eq!(outcome, VerifyOutcome::Ok);
    assert_eq!(channel.pin2_counter(), PinStatus::Verified);
    let card = channel
        .into_inner()
        .unwrap_or_else(PoisonedTransport::into_transport_for_reset);
    assert_eq!(
        card.protected_commands(),
        [verify_pin2_wire()],
        "the VERIFY alone: no counter-safe probe over the channel"
    );
    assert_eq!(card.credential_commands(), 1);
}

#[test]
fn a_refused_pin2_lowers_the_record_and_the_floor_then_refuses_with_nothing_sent() {
    let mut channel = pin2_channel_answering(
        counter(TRIES_AT_FLOOR),
        vec![answer(counter(TRIES_BELOW_FLOOR))],
    );
    let outcome = channel
        .verify_pin2_after_pin2_pace(pin2(SYNTHETIC_PIN2))
        .expect("sent");
    assert_eq!(
        outcome,
        VerifyOutcome::WrongPin {
            retries_left: tries(TRIES_BELOW_FLOOR)
        }
    );
    assert_eq!(
        channel.pin2_counter(),
        PinStatus::Remaining(tries(TRIES_BELOW_FLOOR))
    );
    let refused = channel.verify_pin2_after_pin2_pace(pin2(SYNTHETIC_PIN2));
    assert!(matches!(
        refused,
        Err(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
            credential: FlooredCredential::Pin2,
            remaining,
        })) if remaining.get() == TRIES_BELOW_FLOOR
    ));
    let card = channel
        .into_inner()
        .unwrap_or_else(PoisonedTransport::into_transport_for_reset);
    assert_eq!(card.protected_commands(), [verify_pin2_wire()]);
}

#[test]
fn a_blocked_answer_to_pin2_ends_presentations_on_the_channel_at_the_card_s_word() {
    // The record reads blocked, which the floor serves: the card is the
    // one to refuse, and spends nothing doing so.
    let mut channel = pin2_channel_answering(
        counter(TRIES_AT_FLOOR),
        vec![
            answer(StatusWord::AuthenticationBlocked),
            answer(StatusWord::AuthenticationBlocked),
        ],
    );
    let first = channel
        .verify_pin2_after_pin2_pace(pin2(SYNTHETIC_PIN2))
        .expect("sent");
    assert_eq!(first, VerifyOutcome::Locked);
    assert_eq!(channel.pin2_counter(), PinStatus::Locked);
    let second = channel
        .verify_pin2_after_pin2_pace(pin2(SYNTHETIC_PIN2))
        .expect("the card answers for itself");
    assert_eq!(second, VerifyOutcome::Locked);
}

#[test]
fn an_accepted_pin2_change_enters_esign_sends_current_and_new_and_keeps_the_record() {
    let mut channel =
        pin2_channel_answering(StatusWord::Success, into_esign_then(StatusWord::Success));
    let before = channel.pin2_counter();
    let outcome = change_pin2_presenting_again(&mut channel).expect("sent");
    assert_eq!(outcome, ManageOutcome::Ok);
    assert_eq!(channel.pin2_counter(), before);
    let card = channel
        .into_inner()
        .unwrap_or_else(PoisonedTransport::into_transport_for_reset);
    assert_eq!(
        card.protected_commands(),
        [
            select_mf_wire(),
            select_esign_by_name_wire(),
            change_pin2_wire()
        ],
        "DF.ESIGN, then the change alone: no counter-safe probe, no VERIFY"
    );
    assert_eq!(card.credential_commands(), 1);
}

#[test]
fn a_refused_pin2_change_lowers_the_record_to_the_reported_tries() {
    let mut channel = pin2_channel_answering(
        StatusWord::Success,
        into_esign_then(counter(TRIES_BELOW_FLOOR)),
    );
    let outcome = change_pin2_presenting_again(&mut channel).expect("sent");
    assert_eq!(
        outcome,
        ManageOutcome::WrongCredential {
            retries_left: tries(TRIES_BELOW_FLOOR)
        }
    );
    assert_eq!(
        channel.pin2_counter(),
        PinStatus::Remaining(tries(TRIES_BELOW_FLOOR))
    );
}

#[test]
fn a_pin2_change_at_two_tries_left_is_refused_with_nothing_sent() {
    let mut channel = pin2_channel_answering(
        StatusWord::Success,
        into_esign_then(counter(TRIES_BELOW_FLOOR)),
    );
    let _ = change_pin2_presenting_again(&mut channel).expect("sent");
    let refused = change_pin2_presenting_again(&mut channel);
    assert!(matches!(
        refused,
        Err(Pin2ChangeError::Auth(AuthError::RetryFloor(
            RetryFloorRefusal::TriesBelowFloor {
                credential: FlooredCredential::Pin2,
                remaining,
            }
        ))) if remaining.get() == TRIES_BELOW_FLOOR
    ));
    let card = channel
        .into_inner()
        .unwrap_or_else(PoisonedTransport::into_transport_for_reset);
    assert_eq!(
        card.protected_commands(),
        [
            select_mf_wire(),
            select_esign_by_name_wire(),
            change_pin2_wire()
        ],
        "the first change alone: the refusal sends not even the SELECT into DF.ESIGN"
    );
    assert_eq!(card.credential_commands(), 1);
}

#[test]
fn the_handshake_proof_changes_pin2_in_esign_with_a_reset_carrying_only_the_new_pin() {
    let mut channel =
        pin2_channel_answering(StatusWord::Success, into_esign_then(StatusWord::Success));
    let outcome = channel
        .change_pin2_after_pin2_pace(&lengths(), pin2(NEW_PIN2), ChannelProof::PaceHandshake)
        .expect("sent");
    assert_eq!(outcome, ManageOutcome::Ok);
    assert_eq!(
        channel
            .into_inner()
            .unwrap_or_else(PoisonedTransport::into_transport_for_reset)
            .protected_commands(),
        [
            select_mf_wire(),
            select_esign_by_name_wire(),
            reset_wire(PinSlot::Pin2, NEW_PIN2)
        ]
    );
}

#[test]
fn a_new_pin2_the_card_does_not_accept_is_refused_before_any_command() {
    let mut channel = pin2_channel_answering(StatusWord::Success, Vec::new());
    let refused = channel.change_pin2_after_pin2_pace(
        &lengths(),
        pin2(SHORT_PIN2),
        ChannelProof::PresentAgain(pin2(SYNTHETIC_PIN2)),
    );
    assert!(matches!(
        refused,
        Err(Pin2ChangeError::Auth(AuthError::PinLength(_)))
    ));
    assert!(
        channel
            .into_inner()
            .unwrap_or_else(PoisonedTransport::into_transport_for_reset)
            .protected_commands()
            .is_empty()
    );
}

#[test]
fn a_directory_the_card_refuses_sends_no_pin2() {
    // Both SELECT shapes into the MF are refused; the change never goes.
    let refusals = vec![
        answer(StatusWord::FileNotFound),
        answer(StatusWord::FileNotFound),
    ];
    let mut channel = pin2_channel_answering(StatusWord::Success, refusals);
    let refused = change_pin2_presenting_again(&mut channel);
    assert!(matches!(refused, Err(Pin2ChangeError::Directory(_))));
    assert_eq!(
        channel.pin2_counter(),
        PinStatus::Remaining(tries(PIN_INITIAL_TRIES))
    );
    let card = channel
        .into_inner()
        .unwrap_or_else(PoisonedTransport::into_transport_for_reset);
    assert_eq!(card.credential_commands(), 0);
    assert_eq!(card.answers_left(), 0);
}
