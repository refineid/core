// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::pace_channel::Pin1PaceChannel;
use crate::pace_channel::Pin1PaceChannelOps;
use crate::pace_channel::Pin2PaceChannel;
use crate::pace_channel::Pin2PaceChannelOps;
use crate::pace_channel::PukPaceChannel;
use crate::pace_channel::PukPaceChannelOps;

use super::{
    AT_FLOOR, AuthError, BELOW_FLOOR, CHANNEL_NUMBERING, CURRENT_PIN, CardPinLengths, ChannelProof,
    CredentialFault, LISTED_PUK, LISTED_PUK_LENGTH, LONG_PUK, ManageOutcome, NEW_PIN1, NEW_PIN2,
    PRISTINE, PasswordLengthRange, Pin1, Pin2ChangeError, PinStatus, Puk, SilentChannel,
    StatusWord, UNMODELED_SW, UnansweredChannel, UnvalidatedSecret, VerifyOutcome,
    counter_after_unanswered, counter_after_verify, listed_lengths, lowered_counter, pin1, pin2,
    puk, remaining, tries, wrong,
};

#[test]
fn a_puk_the_card_does_not_accept_is_refused_before_any_command() {
    let puk_listing =
        PasswordLengthRange::new(LISTED_PUK_LENGTH, LISTED_PUK_LENGTH).expect("a range");
    let lengths = CardPinLengths::from_card(CHANNEL_NUMBERING, None, |reference| {
        (reference == CHANNEL_NUMBERING.puk_reference()).then_some(puk_listing)
    });
    let puk = Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(LONG_PUK.to_vec()))
        .expect("valid PUK");
    let new = Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(NEW_PIN1.to_vec()))
        .expect("valid PIN 1");
    let mut channel = SilentChannel { sent: 0 };
    let refused = channel.reset_pin1_after_puk_pace(&lengths, new, ChannelProof::PresentAgain(puk));
    assert!(matches!(refused, Err(AuthError::PinLength(_))));
    assert_eq!(channel.sent, 0);
}

#[test]
fn an_accepted_presentation_leaves_the_record() {
    for record in [remaining(AT_FLOOR), PinStatus::Locked, PinStatus::NoInfo] {
        assert_eq!(lowered_counter(record, ManageOutcome::Ok), record);
    }
}

#[test]
fn a_refusal_lowers_the_record_to_the_reported_tries() {
    assert_eq!(
        lowered_counter(remaining(PRISTINE), wrong(BELOW_FLOOR)),
        remaining(BELOW_FLOOR)
    );
    assert_eq!(
        lowered_counter(remaining(AT_FLOOR), wrong(0)),
        PinStatus::Locked
    );
}

#[test]
fn a_report_of_more_tries_never_raises_the_record() {
    assert_eq!(
        lowered_counter(remaining(BELOW_FLOOR), wrong(PRISTINE)),
        remaining(BELOW_FLOOR)
    );
}

#[test]
fn an_accepted_verify_leaves_the_record_verified_whatever_it_held() {
    for record in [
        remaining(PRISTINE),
        remaining(BELOW_FLOOR),
        PinStatus::Locked,
        PinStatus::NoInfo,
    ] {
        assert_eq!(
            counter_after_verify(record, VerifyOutcome::Ok),
            PinStatus::Verified
        );
    }
}

#[test]
fn a_refused_verify_lowers_the_record_like_any_presentation() {
    let wrong_verify = |count| VerifyOutcome::WrongPin {
        retries_left: tries(count),
    };
    assert_eq!(
        counter_after_verify(remaining(PRISTINE), wrong_verify(BELOW_FLOOR)),
        remaining(BELOW_FLOOR)
    );
    assert_eq!(
        counter_after_verify(PinStatus::Verified, wrong_verify(AT_FLOOR)),
        remaining(AT_FLOOR)
    );
    assert_eq!(
        counter_after_verify(remaining(AT_FLOOR), wrong_verify(0)),
        PinStatus::Locked
    );
    assert_eq!(
        counter_after_verify(remaining(PRISTINE), VerifyOutcome::Locked),
        PinStatus::Locked
    );
    assert_eq!(
        counter_after_verify(
            remaining(PRISTINE),
            VerifyOutcome::Other(StatusWord::from_u16(UNMODELED_SW))
        ),
        PinStatus::NoInfo
    );
    assert_eq!(
        counter_after_verify(PinStatus::Locked, wrong_verify(PRISTINE)),
        PinStatus::Locked
    );
}

#[test]
fn blocked_and_unknown_answers_end_the_record() {
    assert_eq!(
        lowered_counter(remaining(PRISTINE), ManageOutcome::Locked),
        PinStatus::Locked
    );
    let other = ManageOutcome::Other(StatusWord::from_u16(UNMODELED_SW));
    assert_eq!(
        lowered_counter(remaining(PRISTINE), other),
        PinStatus::NoInfo
    );
    for record in [PinStatus::Locked, PinStatus::NoInfo] {
        assert_eq!(lowered_counter(record, wrong(PRISTINE)), record);
    }
}

#[test]
fn an_unanswered_presentation_leaves_only_blocked_as_blocked() {
    let other = PinStatus::Other(StatusWord::from_u16(UNMODELED_SW));
    for record in [
        remaining(PRISTINE),
        remaining(AT_FLOOR),
        remaining(BELOW_FLOOR),
        PinStatus::Verified,
        PinStatus::NoInfo,
        other,
    ] {
        assert_eq!(counter_after_unanswered(record), PinStatus::NoInfo);
    }
    assert_eq!(
        counter_after_unanswered(PinStatus::Locked),
        PinStatus::Locked
    );
}

#[test]
fn an_unanswered_pin2_verify_marks_the_record_unknown_and_floors_retry() {
    for fault in [
        CredentialFault::TransportError,
        CredentialFault::StateTransition,
    ] {
        let mut channel = UnansweredChannel::new(remaining(PRISTINE), fault);
        let first = channel.verify_pin2_after_pin2_pace(pin2(CURRENT_PIN));
        assert!(matches!(
            first,
            Err(AuthError::Transport(_) | AuthError::Outcome(_))
        ));
        assert_eq!(channel.pin2_counter(), PinStatus::NoInfo);
        assert_eq!(channel.credentials_sent, 1);

        let second = channel.verify_pin2_after_pin2_pace(pin2(CURRENT_PIN));
        assert!(matches!(second, Err(AuthError::RetryFloor(_))));
        assert_eq!(channel.credentials_sent, 1);
    }
}

#[test]
fn an_unanswered_pin2_change_marks_the_record_unknown_only_after_sending() {
    let lengths = listed_lengths();
    let mut unreached =
        UnansweredChannel::new(remaining(PRISTINE), CredentialFault::TransportError);
    unreached.fail_plain = true;
    let directory_err = unreached.change_pin2_after_pin2_pace(
        &lengths,
        pin2(NEW_PIN2),
        ChannelProof::PresentAgain(pin2(CURRENT_PIN)),
    );
    assert!(matches!(directory_err, Err(Pin2ChangeError::Directory(_))));
    assert_eq!(unreached.pin2_counter(), remaining(PRISTINE));
    assert_eq!(unreached.credentials_sent, 0);

    for fault in [
        CredentialFault::TransportError,
        CredentialFault::StateTransition,
    ] {
        let mut channel = UnansweredChannel::new(remaining(PRISTINE), fault);
        let first = channel.change_pin2_after_pin2_pace(
            &lengths,
            pin2(NEW_PIN2),
            ChannelProof::PresentAgain(pin2(CURRENT_PIN)),
        );
        assert!(matches!(
            first,
            Err(Pin2ChangeError::Auth(
                AuthError::Transport(_) | AuthError::Outcome(_)
            ))
        ));
        assert_eq!(channel.pin2_counter(), PinStatus::NoInfo);
        assert_eq!(channel.credentials_sent, 1);

        let second = channel.change_pin2_after_pin2_pace(
            &lengths,
            pin2(NEW_PIN2),
            ChannelProof::PresentAgain(pin2(CURRENT_PIN)),
        );
        assert!(matches!(
            second,
            Err(Pin2ChangeError::Auth(AuthError::RetryFloor(_)))
        ));
        assert_eq!(channel.credentials_sent, 1);

        let mut handshake_channel = UnansweredChannel::new(PinStatus::Verified, fault);
        let handshake_err = handshake_channel.change_pin2_after_pin2_pace(
            &lengths,
            pin2(NEW_PIN2),
            ChannelProof::PaceHandshake,
        );
        assert!(matches!(
            handshake_err,
            Err(Pin2ChangeError::Auth(
                AuthError::Transport(_) | AuthError::Outcome(_)
            ))
        ));
        assert_eq!(handshake_channel.pin2_counter(), PinStatus::NoInfo);
        assert_eq!(handshake_channel.credentials_sent, 1);

        let follow_up = handshake_channel.verify_pin2_after_pin2_pace(pin2(CURRENT_PIN));
        assert!(matches!(follow_up, Err(AuthError::RetryFloor(_))));
        assert_eq!(handshake_channel.credentials_sent, 1);
    }
}

#[test]
fn an_unanswered_pin1_change_marks_the_record_unknown_and_floors_retry() {
    let lengths = listed_lengths();
    for fault in [
        CredentialFault::TransportError,
        CredentialFault::StateTransition,
    ] {
        let mut channel = UnansweredChannel::new(remaining(PRISTINE), fault);
        let first = channel.change_pin1_after_pin1_pace(
            &lengths,
            pin1(NEW_PIN1),
            ChannelProof::PresentAgain(pin1(CURRENT_PIN)),
        );
        assert!(matches!(
            first,
            Err(AuthError::Transport(_) | AuthError::Outcome(_))
        ));
        assert_eq!(channel.pin1_counter(), PinStatus::NoInfo);
        assert_eq!(channel.credentials_sent, 1);

        let second = channel.change_pin1_after_pin1_pace(
            &lengths,
            pin1(NEW_PIN1),
            ChannelProof::PresentAgain(pin1(CURRENT_PIN)),
        );
        assert!(matches!(second, Err(AuthError::RetryFloor(_))));
        assert_eq!(channel.credentials_sent, 1);

        let mut handshake_channel = UnansweredChannel::new(PinStatus::Verified, fault);
        let handshake_err = handshake_channel.change_pin1_after_pin1_pace(
            &lengths,
            pin1(NEW_PIN1),
            ChannelProof::PaceHandshake,
        );
        assert!(matches!(
            handshake_err,
            Err(AuthError::Transport(_) | AuthError::Outcome(_))
        ));
        assert_eq!(handshake_channel.pin1_counter(), PinStatus::NoInfo);
        assert_eq!(handshake_channel.credentials_sent, 1);

        let follow_up = handshake_channel.change_pin1_after_pin1_pace(
            &lengths,
            pin1(NEW_PIN1),
            ChannelProof::PresentAgain(pin1(CURRENT_PIN)),
        );
        assert!(matches!(follow_up, Err(AuthError::RetryFloor(_))));
        assert_eq!(handshake_channel.credentials_sent, 1);
    }
}

#[test]
fn an_unanswered_puk_verify_marks_the_record_unknown_and_preserves_locked() {
    let lengths = listed_lengths();
    for fault in [
        CredentialFault::TransportError,
        CredentialFault::StateTransition,
    ] {
        let mut channel = UnansweredChannel::new(remaining(PRISTINE), fault);
        let first = channel.reset_pin1_after_puk_pace(
            &lengths,
            pin1(NEW_PIN1),
            ChannelProof::PresentAgain(puk(LISTED_PUK)),
        );
        assert!(matches!(
            first,
            Err(AuthError::Transport(_) | AuthError::Outcome(_))
        ));
        assert_eq!(channel.puk_counter(), PinStatus::NoInfo);
        assert_eq!(channel.credentials_sent, 1);

        let second = channel.reset_pin2_after_puk_pace(
            &lengths,
            pin2(NEW_PIN2),
            ChannelProof::PresentAgain(puk(LISTED_PUK)),
        );
        assert!(matches!(second, Err(AuthError::RetryFloor(_))));
        assert_eq!(channel.credentials_sent, 1);
    }

    let mut locked = UnansweredChannel::new(PinStatus::Locked, CredentialFault::TransportError);
    let err = locked.reset_pin1_after_puk_pace(
        &lengths,
        pin1(NEW_PIN1),
        ChannelProof::PresentAgain(puk(LISTED_PUK)),
    );
    assert!(matches!(err, Err(AuthError::Transport(_))));
    assert_eq!(locked.puk_counter(), PinStatus::Locked);
}
