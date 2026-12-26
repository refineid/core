// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthError, CARD_A_SERIAL, CARD_B_SERIAL, CredentialBodyError, PinReferenceScheme, PinRetries,
    PinStatus, PreviouslyRejectedPin, READER_EVENTS, READER_EVENTS_AFTER_RETURN, REFUSED_STAGE,
    REPEATED_USES, RETRIES_ONE_SPENT, ScriptedFault, SignError, StatusWord, TransportErrorKind,
    TransportOutcome, VerifyAnswer, VerifyOutcome, accepted, accepted_held, cache,
    card_left_verifies, completed, fault, holding, pin_from, pristine, random_digits, random_pin,
    remaining, serial, unanswered_verifies,
};

#[test]
fn a_held_pin1_serves_every_operation_the_card_confirms() {
    let mut cache = holding(random_pin());
    for _ in 0..REPEATED_USES {
        let accepted = accepted_held(&mut cache);
        completed(accepted, &mut cache);
    }
    assert!(cache.holds_pin1());
}

#[test]
fn a_verified_card_keeps_the_held_pin1() {
    let mut cache = holding(random_pin());
    let checkout = cache.checkout_pin1(
        &serial(CARD_A_SERIAL),
        READER_EVENTS,
        PinReferenceScheme::Citizen,
        PinStatus::Verified,
    );
    assert!(
        checkout.is_some(),
        "a verified PIN1 is a counter at its limit"
    );
}

#[test]
fn an_estonian_pristine_counter_keeps_the_held_pin1() {
    let mut cache = cache();
    cache
        .store_pin1(
            serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Estonian,
            random_pin(),
        )
        .expect("a fresh PIN1 is not a rejected one");
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Estonian,
                remaining(PinReferenceScheme::Estonian.pin_retry_limit()),
            )
            .is_some()
    );
}

#[test]
fn a_different_scheme_destroys_the_held_pin1() {
    let mut citizen_cache = holding(random_pin());
    assert!(
        citizen_cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Estonian,
                remaining(PinReferenceScheme::Estonian.pin_retry_limit()),
            )
            .is_none()
    );
    assert!(!citizen_cache.holds_pin1());

    let mut estonian_cache = cache();
    estonian_cache
        .store_pin1(
            serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Estonian,
            random_pin(),
        )
        .expect("a fresh PIN1 is not a rejected one");
    assert!(
        estonian_cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .is_none()
    );
    assert!(!estonian_cache.holds_pin1());
}

#[test]
fn another_card_destroys_the_held_pin1() {
    let mut cache = holding(random_pin());
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_B_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .is_none()
    );
    assert!(!cache.holds_pin1());
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .is_none()
    );
}

/// The card left the reader and came back between two operations,
/// with no slot refresh in between: the second operation reads a
/// moved count and the held value is destroyed, as on removal.
#[test]
fn a_card_that_left_between_two_operations_takes_the_held_pin1() {
    let mut cache = holding(random_pin());
    let accepted = accepted_held(&mut cache);
    completed(accepted, &mut cache);
    assert!(cache.holds_pin1());
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS_AFTER_RETURN,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .is_none()
    );
    assert!(!cache.holds_pin1());
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .is_none(),
        "the moved count destroyed the value for its old stay too"
    );
}

#[test]
fn a_card_that_stayed_keeps_the_held_pin1_across_operations() {
    let mut cache = holding(random_pin());
    for _ in 0..REPEATED_USES {
        let checkout = cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .expect("an unmoved count keeps the value checked out");
        let accepted = checkout
            .settle_verify(&mut cache, &accepted())
            .expect("an accepted VERIFY leads to the operation");
        completed(accepted, &mut cache);
    }
    assert!(cache.holds_pin1());
}

#[test]
fn a_card_that_left_after_an_unanswered_verify_takes_the_held_pin1() {
    let mut cache = holding(random_pin());
    let checkout = cache
        .checkout_pin1(
            &serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pristine(),
        )
        .expect("the held value is checked out");
    let unanswered: VerifyAnswer = Err(AuthError::Transport(fault(TransportErrorKind::Backend)));
    assert!(checkout.settle_verify(&mut cache, &unanswered).is_none());
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS_AFTER_RETURN,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .is_none()
    );
    assert!(!cache.holds_pin1());
}

#[test]
fn a_counter_below_pristine_destroys_the_held_pin1() {
    let mut cache = holding(random_pin());
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                remaining(RETRIES_ONE_SPENT),
            )
            .is_none()
    );
    assert!(!cache.holds_pin1());
}

#[test]
fn an_unavailable_or_blocked_counter_destroys_the_held_pin1() {
    for live in [
        PinStatus::NoInfo,
        PinStatus::Other(StatusWord::SecurityNotSatisfied),
        PinStatus::Locked,
    ] {
        let mut cache = holding(random_pin());
        assert!(
            cache
                .checkout_pin1(
                    &serial(CARD_A_SERIAL),
                    READER_EVENTS,
                    PinReferenceScheme::Citizen,
                    live,
                )
                .is_none()
        );
        assert!(!cache.holds_pin1());
    }
}

#[test]
fn an_unanswered_verify_returns_the_held_pin1() {
    for answer in unanswered_verifies() {
        let mut cache = holding(random_pin());
        let checkout = cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .expect("the held value is checked out");
        assert!(checkout.settle_verify(&mut cache, &answer).is_none());
        assert!(cache.holds_pin1());
    }
}

#[test]
fn a_verify_the_card_left_destroys_the_held_pin1() {
    for answer in card_left_verifies() {
        let mut cache = holding(random_pin());
        let checkout = cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .expect("the held value is checked out");
        assert!(checkout.settle_verify(&mut cache, &answer).is_none());
        assert!(!cache.holds_pin1());
    }
}

#[test]
fn a_refusal_counted_after_an_unanswered_verify_destroys_the_held_pin1() {
    let mut cache = holding(random_pin());
    let checkout = cache
        .checkout_pin1(
            &serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pristine(),
        )
        .expect("the held value is checked out");
    let unanswered: VerifyAnswer = Err(AuthError::Transport(fault(TransportErrorKind::Backend)));
    assert!(checkout.settle_verify(&mut cache, &unanswered).is_none());
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                remaining(RETRIES_ONE_SPENT),
            )
            .is_none()
    );
    assert!(!cache.holds_pin1());
}

#[test]
fn an_uncounted_unanswered_verify_keeps_serving() {
    let mut cache = holding(random_pin());
    let checkout = cache
        .checkout_pin1(
            &serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pristine(),
        )
        .expect("the held value is checked out");
    let unanswered: VerifyAnswer = Err(AuthError::Transport(fault(TransportErrorKind::Backend)));
    assert!(checkout.settle_verify(&mut cache, &unanswered).is_none());
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .is_some()
    );
}

#[test]
fn a_wrong_pin_destroys_the_value_and_remembers_it() {
    let digits = random_digits();
    let mut cache = holding(pin_from(&digits));
    let pin = pin_from(&digits);
    let checkout = cache
        .checkout_pin1(
            &serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pristine(),
        )
        .expect("the held value is checked out");
    let wrong: VerifyAnswer = Ok(VerifyOutcome::WrongPin {
        retries_left: PinRetries::from_nibble(RETRIES_ONE_SPENT)
            .expect("test retry count fits the status-word nibble"),
    });
    assert!(checkout.settle_verify(&mut cache, &wrong).is_none());
    assert!(!cache.holds_pin1());
    assert!(cache.is_rejected(&serial(CARD_A_SERIAL), &pin));
    assert_eq!(
        cache.store_pin1(
            serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pin,
        ),
        Err(PreviouslyRejectedPin)
    );
}

#[test]
fn a_blocked_or_malformed_answer_destroys_the_held_pin1() {
    const BLOCKED_OR_MALFORMED_COUNT: usize = 3;
    let answers: [VerifyAnswer; BLOCKED_OR_MALFORMED_COUNT] = [
        Ok(VerifyOutcome::Locked),
        Ok(VerifyOutcome::Other(StatusWord::SecurityNotSatisfied)),
        Err(AuthError::Command(CredentialBodyError::Empty)),
    ];
    for answer in answers {
        let mut cache = holding(random_pin());
        let checkout = cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .expect("the held value is checked out");
        assert!(checkout.settle_verify(&mut cache, &answer).is_none());
        assert!(!cache.holds_pin1());
    }
}

#[test]
fn an_operation_the_card_left_destroys_the_accepted_pin1() {
    const CARD_LEFT_FAILURE_COUNT: usize = 4;
    let failures: [SignError<ScriptedFault>; CARD_LEFT_FAILURE_COUNT] = [
        SignError::Outcome(TransportOutcome::NoCard),
        SignError::Outcome(TransportOutcome::ReaderRemoved),
        SignError::Transport(fault(TransportErrorKind::NoCard)),
        SignError::Transport(fault(TransportErrorKind::ReaderRemoved)),
    ];
    for failure in failures {
        let mut cache = holding(random_pin());
        let accepted = accepted_held(&mut cache);
        accepted.settle_operation(&mut cache, Some(&failure));
        assert!(!cache.holds_pin1());
    }
}

#[test]
fn an_operation_that_failed_with_the_card_present_keeps_the_accepted_pin1() {
    const CARD_PRESENT_FAILURE_COUNT: usize = 4;
    let failures: [SignError<ScriptedFault>; CARD_PRESENT_FAILURE_COUNT] = [
        SignError::Status(REFUSED_STAGE, StatusWord::SecurityNotSatisfied),
        SignError::Outcome(TransportOutcome::CardReset),
        SignError::Outcome(TransportOutcome::TimeoutUnknownState),
        SignError::Transport(fault(TransportErrorKind::Backend)),
    ];
    for failure in failures {
        let mut cache = holding(random_pin());
        let accepted = accepted_held(&mut cache);
        accepted.settle_operation(&mut cache, Some(&failure));
        assert!(cache.holds_pin1());
    }
}

#[test]
fn token_info_probe_invalidates_custody_even_during_a_checkout() {
    let scheme = PinReferenceScheme::Estonian;
    for status in [
        None,
        Some(PinStatus::Locked),
        Some(PinStatus::NoInfo),
        Some(remaining(scheme.pin_retry_limit() - 1)),
    ] {
        let mut cache = cache();
        cache
            .store_pin1(serial(CARD_A_SERIAL), READER_EVENTS, scheme, random_pin())
            .expect("held");
        cache.observe_pin1(Some(remaining(scheme.pin_retry_limit())), scheme);
        assert!(cache.holds_pin1());
        let checkout = cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                scheme,
                PinStatus::Verified,
            )
            .expect("checked out");
        cache.observe_pin1(status, scheme);
        assert!(!cache.holds_pin1());
        drop(checkout);
    }
}
