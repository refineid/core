// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use bp384::ArrayEncoding;
use elliptic_curve::Curve;
use elliptic_curve::PrimeField;

use super::helpers::{
    EXCHANGE_MSE, EXCHANGES_THROUGH_KEY_AGREEMENT, EXCHANGES_THROUGH_MAPPING,
    EXCHANGES_THROUGH_MSE, EXCHANGES_THROUGH_NONCE, EXCHANGES_THROUGH_TOKENS, NONCE_LEN,
    PART_BLOCK_NONCE_LEN, PUK_TEXT, SCALAR_ROUNDS, TRIES_AFTER_ONE_WRONG, TRIES_AT_FLOOR,
    TRIES_SUSPENDED, TWO_BLOCK_LEN, access, can, card_nonce, counter, expected_mse_wire, generic,
    nonce_length_run, p256_only_access, pin1, pin1_over_p384_deterministically, pin1_ref,
    pin1_run_with_mse_status, pin2, pin2_ref, puk, puk_run_with_mse_status, run, run_reflecting,
};
use super::{
    FlooredCredential, HonestCard, PASSWORD_REF_CAN, PUK_REFERENCE_ORGANIZATIONAL, PaceDomain,
    PaceError, Password, PasswordKind, PinReferenceScheme, PinStatus, Point, Reflect,
    RetryFloorRefusal, SW_PASSWORD_DEACTIVATED, Scalar, Ssc, StatusWord, U384, card_access_file,
    citizen_card_access, organizational_card_access, random_scalar_mod_n, reject_reflection,
    scalar_from_nonce,
};

#[test]
fn nonce_iv_and_initial_counter_are_zero_blocks() {
    let zero_block = [0_u8; NONCE_LEN];
    assert_eq!(super::nonce_iv(), zero_block);
    assert_eq!(Ssc::default().as_bytes(), &zero_block);
}

#[test]
fn can_on_the_citizen_card_access_runs_over_brainpool_p384() {
    let card_access = access(citizen_card_access());
    let suite = generic(PaceDomain::BrainpoolP384r1, &card_access);
    let mut card = HonestCard::<bp384::BrainpoolP384r1>::new(suite, PASSWORD_REF_CAN);
    let can = can();
    let session = run(&mut card, &card_access, &Password::Can(can.secret())).expect("succeeds");
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_TOKENS);
    assert_eq!(session.ssc, Ssc::default());
    assert_eq!(
        session.k_mac.as_bytes(),
        card.k_mac.expect("key agreement ran").as_bytes()
    );
}

#[test]
fn pin2_on_a_p256_card_access_runs_over_p256() {
    let card_access = p256_only_access();
    let suite = generic(PaceDomain::NistP256, &card_access);
    let mut card = HonestCard::<p256::NistP256>::new(suite, pin2_ref());
    let pin = pin2();
    let session = run(&mut card, &card_access, &Password::Pin2(&pin)).expect("succeeds");
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_TOKENS);
    assert_eq!(
        session.k_mac.as_bytes(),
        card.k_mac.expect("key agreement ran").as_bytes()
    );
}

#[test]
fn a_pin2_session_carries_one_presentation_across_a_rebuild() {
    let card_access = p256_only_access();
    let suite = generic(PaceDomain::NistP256, &card_access);
    let mut card = HonestCard::<p256::NistP256>::new(suite, pin2_ref());
    let pin = pin2();
    let session = super::super::run_pace(&mut card, &card_access, &pin).expect("succeeds");
    let mut channel = crate::SmTransport::new(card, session);
    assert_eq!(channel.spend_pin2_presentation(), Ok(()));
    assert_eq!(
        channel.spend_pin2_presentation(),
        Err(super::super::Pin2PresentationSpent)
    );
    let (card, session) = channel.into_parts();
    let session = session.expect("healthy channel yields session");
    let mut channel = crate::SmTransport::new(card, session);
    assert_eq!(
        channel.spend_pin2_presentation(),
        Err(super::super::Pin2PresentationSpent)
    );
}

#[test]
fn pin1_on_the_organizational_card_access_runs_over_p384_deterministically() {
    pin1_over_p384_deterministically(&card_nonce(NONCE_LEN));
}

/// The organizational card sends a two-block nonce.
#[test]
fn a_two_block_nonce_runs_over_p384_deterministically() {
    pin1_over_p384_deterministically(&card_nonce(TWO_BLOCK_LEN));
}

#[test]
fn a_nonce_that_is_not_whole_blocks_is_refused_before_any_further_command() {
    for length in [
        0,
        PART_BLOCK_NONCE_LEN,
        super::super::NONCE_MAX_LEN + NONCE_LEN,
    ] {
        let (exchanges, result) = nonce_length_run(length);
        assert_eq!(exchanges, EXCHANGES_THROUGH_NONCE);
        assert!(matches!(
            result,
            Err(PaceError::UnexpectedResponse(
                "encrypted nonce wrong length"
            ))
        ));
    }
}

#[test]
fn the_longest_nonce_is_accepted() {
    let (exchanges, result) = nonce_length_run(super::super::NONCE_MAX_LEN);
    // A nonce not encrypted under the password maps to a generator the
    // card does not share; the terminal still reaches the token round.
    assert_eq!(exchanges, EXCHANGES_THROUGH_TOKENS);
    assert!(result.is_err());
}

#[test]
fn a_two_block_nonce_lifts_as_the_library_reduces_it() {
    type C = p384::NistP384;
    let mut padded = elliptic_curve::FieldBytes::<C>::default();
    let nonce = card_nonce(TWO_BLOCK_LEN);
    let start = padded.len() - nonce.len();
    padded[start..].copy_from_slice(&nonce);
    let expected =
        <Scalar<C> as elliptic_curve::bigint::Reduce<elliptic_curve::FieldBytes<C>>>::reduce(
            &padded,
        );
    assert_eq!(*scalar_from_nonce::<C>(&nonce), expected);
}

#[test]
fn a_long_nonce_lifts_to_its_integer_modulo_the_order() {
    type C = p256::NistP256;
    // The full-width nonce exceeds the P-256 order; split it as
    // high || low and recombine in the scalar field.
    let nonce = loop {
        let candidate = card_nonce(super::super::NONCE_MAX_LEN);
        if candidate[0] != 0 {
            break candidate;
        }
    };
    let (high, low) = nonce.split_at(NONCE_LEN);
    let mut shift = Scalar::<C>::ONE;
    for _octet in low {
        shift *= Scalar::<C>::from(super::super::OCTET_RADIX);
    }
    let expected = *scalar_from_nonce::<C>(high) * shift + *scalar_from_nonce::<C>(low);
    assert_eq!(*scalar_from_nonce::<C>(&nonce), expected);
}

#[test]
fn the_mse_wire_names_mechanism_password_and_domain() {
    // Asserted inside the honest card for every run; here for each
    // password reference against one suite.
    let card_access = access(organizational_card_access());
    let suite = generic(PaceDomain::NistP384, &card_access);
    for (password_ref, credential) in [
        (pin1_ref(), PasswordKind::Pin1),
        (pin2_ref(), PasswordKind::Pin2),
        (PASSWORD_REF_CAN, PasswordKind::Can),
    ] {
        let mut card = HonestCard::<p384::NistP384>::new(suite, password_ref);
        let (can, pin1, pin2) = (can(), pin1(), pin2());
        let password = match credential {
            PasswordKind::Can => Password::Can(can.secret()),
            PasswordKind::Pin1 => Password::Pin1(&pin1),
            PasswordKind::Pin2 => Password::Pin2(&pin2),
        };
        run(&mut card, &card_access, &password).expect("succeeds");
        assert_eq!(
            card.commands[EXCHANGE_MSE],
            expected_mse_wire(suite, password_ref)
        );
    }
}

#[test]
fn the_organizational_pin_references_are_the_tr03110_pin_and_puk_references() {
    /// BSI TR-03110-3 section B.14.1 password reference "PIN".
    const TR03110_PASSWORD_REF_PIN: u8 = 3;
    /// BSI TR-03110-3 section B.14.1 password reference "PUK".
    const TR03110_PASSWORD_REF_PUK: u8 = 4;
    assert_eq!(pin1_ref(), TR03110_PASSWORD_REF_PIN);
    assert_eq!(pin2_ref(), TR03110_PASSWORD_REF_PUK);
}

#[test]
fn the_floor_serves_a_pin_at_two_tries_left() {
    let (exchanges, result) = pin1_run_with_mse_status(counter(TRIES_AT_FLOOR));
    assert!(result.is_ok());
    assert_eq!(exchanges, EXCHANGES_THROUGH_TOKENS);
}

#[test]
fn the_floor_refuses_a_suspended_pin_and_sends_nothing_further() {
    let (exchanges, result) = pin1_run_with_mse_status(counter(TRIES_SUSPENDED));
    assert_eq!(exchanges, EXCHANGES_THROUGH_MSE);
    assert!(matches!(
        result,
        Err(PaceError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
            credential: FlooredCredential::Pin1,
            remaining,
        })) if remaining.get() == TRIES_SUSPENDED
    ));
}

#[test]
fn a_blocked_organizational_pin_never_starts_general_authenticate() {
    let (exchanges, result) = pin1_run_with_mse_status(counter(0));
    assert_eq!(exchanges, EXCHANGES_THROUGH_MSE);
    assert!(matches!(result, Err(PaceError::Status("MSE:Set AT", _))));
}

#[test]
fn an_unconfigured_partner_pin_stops_before_general_authenticate() {
    let card_access = access(organizational_card_access());
    let suite = generic(PaceDomain::NistP384, &card_access);
    let mut card = HonestCard::<p384::NistP384>::new(suite, pin2_ref());
    card.partner_status = StatusWord::AuthenticationBlocked;
    let pin = pin2();
    let result = run(&mut card, &card_access, &Password::Pin2(&pin));
    assert!(matches!(
        result,
        Err(PaceError::Status("other PIN activation", _))
    ));
    assert_eq!(card.exchanges, 0);
}

#[test]
fn a_deactivated_pin_is_refused_and_nothing_further_is_sent() {
    let (exchanges, result) =
        pin1_run_with_mse_status(StatusWord::from_u16(SW_PASSWORD_DEACTIVATED));
    assert_eq!(exchanges, EXCHANGES_THROUGH_MSE);
    assert!(matches!(result, Err(PaceError::PasswordDeactivated)));
}

#[test]
fn another_mse_refusal_names_the_stage() {
    let (exchanges, result) = pin1_run_with_mse_status(StatusWord::ReferenceDataNotFound);
    assert_eq!(exchanges, EXCHANGES_THROUGH_MSE);
    assert!(matches!(
        result,
        Err(PaceError::Status(
            "MSE:Set AT",
            StatusWord::ReferenceDataNotFound
        ))
    ));
}

#[test]
fn a_counter_answer_to_a_can_is_a_status_failure() {
    let card_access = access(citizen_card_access());
    let suite = generic(PaceDomain::BrainpoolP384r1, &card_access);
    let mut card = HonestCard::<bp384::BrainpoolP384r1>::new(suite, PASSWORD_REF_CAN);
    card.mse_status = counter(TRIES_SUSPENDED);
    let can = can();
    let result = run(&mut card, &card_access, &Password::Can(can.secret()));
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_MSE);
    assert!(matches!(result, Err(PaceError::Status("MSE:Set AT", _))));
}

#[test]
fn a_counter_answer_to_the_token_round_is_a_wrong_pin() {
    let card_access = access(organizational_card_access());
    let suite = generic(PaceDomain::NistP384, &card_access);
    let mut card = HonestCard::<p384::NistP384>::new(suite, pin2_ref());
    card.token_status = counter(TRIES_AFTER_ONE_WRONG);
    let pin = pin2();
    let result = run(&mut card, &card_access, &Password::Pin2(&pin));
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_TOKENS);
    assert!(matches!(
        result,
        Err(PaceError::WrongPin { retries_left }) if retries_left.get() == TRIES_AFTER_ONE_WRONG
    ));
}

#[test]
fn a_card_access_without_a_generic_suite_sends_nothing() {
    let card_access = access(card_access_file(&[]));
    let suite = generic(PaceDomain::NistP384, &access(organizational_card_access()));
    let mut card = HonestCard::<p384::NistP384>::new(suite, pin1_ref());
    let pin = pin1();
    let result = run(&mut card, &card_access, &Password::Pin1(&pin));
    assert_eq!(card.exchanges, 0);
    assert!(matches!(result, Err(PaceError::NoSupportedSuite)));
}

#[test]
fn the_puk_is_announced_under_the_organizational_puk_reference_and_completes() {
    let (card, result) = puk_run_with_mse_status(StatusWord::Success);
    let completed = result.expect("the card accepts the PUK");
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_TOKENS);
    let suite = generic(PaceDomain::NistP384, &access(organizational_card_access()));
    assert_eq!(
        card.commands[EXCHANGE_MSE],
        expected_mse_wire(suite, PUK_REFERENCE_ORGANIZATIONAL)
    );
    assert_eq!(
        completed.keys.k_mac.as_bytes(),
        card.k_mac.expect("key agreement ran").as_bytes()
    );
}

#[test]
fn the_puk_reference_is_the_organizational_numbering_s_puk() {
    assert_eq!(
        crate::handshake::password::PasswordReference::of_password(&Password::Puk(&puk()))
            .wire_byte(),
        PinReferenceScheme::Organizational.puk_reference()
    );
}

#[test]
fn a_success_answer_is_the_puk_s_initial_tries_and_travels_to_the_session() {
    let (_card, result) = puk_run_with_mse_status(StatusWord::Success);
    let counter = result.expect("succeeds").counter;
    assert!(matches!(
        counter,
        Some(PinStatus::Remaining(tries)) if tries.get() == super::super::ORGANIZATIONAL_PUK_INITIAL_TRIES
    ));
}

#[test]
fn the_floor_serves_the_puk_at_two_tries_and_the_session_keeps_the_count() {
    let (card, result) = puk_run_with_mse_status(counter(TRIES_AT_FLOOR));
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_TOKENS);
    assert!(matches!(
        result.expect("succeeds").counter,
        Some(PinStatus::Remaining(tries)) if tries.get() == TRIES_AT_FLOOR
    ));
}

#[test]
fn the_floor_refuses_the_puk_at_one_try_and_sends_nothing_further() {
    let (card, result) = puk_run_with_mse_status(counter(TRIES_SUSPENDED));
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_MSE);
    assert!(matches!(
        result,
        Err(PaceError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
            credential: FlooredCredential::Puk,
            remaining,
        })) if remaining.get() == TRIES_SUSPENDED
    ));
}

#[test]
fn the_floor_lets_the_card_answer_a_puk_at_no_tries() {
    // A blocked PUK is the card's to refuse, at no cost: the
    // handshake goes on past `MSE:Set AT` and the session carries
    // the blocked state the card reported.
    let (card, result) = puk_run_with_mse_status(counter(0));
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_TOKENS);
    assert!(matches!(
        result.expect("the card answers for itself").counter,
        Some(PinStatus::Locked)
    ));
}

#[test]
fn a_deactivated_or_unknown_puk_reference_sends_nothing_further() {
    let (card, result) = puk_run_with_mse_status(StatusWord::from_u16(SW_PASSWORD_DEACTIVATED));
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_MSE);
    assert!(matches!(result, Err(PaceError::PasswordDeactivated)));

    let (card, result) = puk_run_with_mse_status(StatusWord::ReferenceDataNotFound);
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_MSE);
    assert!(matches!(
        result,
        Err(PaceError::Status(
            "MSE:Set AT",
            StatusWord::ReferenceDataNotFound
        ))
    ));
}

#[test]
fn a_counter_answer_to_a_puk_handshake_is_a_wrong_puk() {
    let card_access = access(organizational_card_access());
    let suite = generic(PaceDomain::NistP384, &card_access);
    let mut card = HonestCard::<p384::NistP384>::new(suite, PUK_REFERENCE_ORGANIZATIONAL);
    card.password = PUK_TEXT;
    card.token_status = counter(TRIES_AFTER_ONE_WRONG);
    let puk = puk();
    let result = run(&mut card, &card_access, &Password::Puk(&puk));
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_TOKENS);
    assert!(matches!(
        result,
        Err(PaceError::WrongPuk { retries_left }) if retries_left.get() == TRIES_AFTER_ONE_WRONG
    ));
}

#[test]
fn a_pin_and_a_can_with_the_same_digits_derive_the_same_nonce_key() {
    let can = can();
    let pin = pin1();
    assert_eq!(
        Password::Can(can.secret()).key().as_bytes(),
        Password::Pin1(&pin).key().as_bytes()
    );
}

#[test]
fn reject_reflection_refuses_an_equal_point() {
    let g = Point::<p384::NistP384>::generator();
    assert!(matches!(
        reject_reflection::<_, core::convert::Infallible>(&g, &g),
        Err(PaceError::ReflectedKey)
    ));
    assert!(reject_reflection::<_, core::convert::Infallible>(&g, &g.add(&g)).is_ok());
}

#[test]
fn reflected_key_agreement_point_aborts_before_the_token_round() {
    let (exchanges, result) = run_reflecting(Reflect::KeyAgreement);
    assert!(matches!(result, Err(PaceError::ReflectedKey)));
    assert_eq!(exchanges, EXCHANGES_THROUGH_KEY_AGREEMENT);
}

#[test]
fn reflected_mapping_point_aborts() {
    let (exchanges, result) = run_reflecting(Reflect::Mapping);
    assert!(matches!(result, Err(PaceError::ReflectedKey)));
    assert_eq!(exchanges, EXCHANGES_THROUGH_MAPPING);
}

#[test]
fn random_scalars_are_in_range() {
    let order = p384::NistP384::ORDER.get();
    for _round in 0..SCALAR_ROUNDS {
        let scalar = random_scalar_mod_n::<p384::NistP384, core::convert::Infallible>(
            &mut super::super::rng::fill,
        )
        .expect("scalar generation succeeds");
        let value = U384::from_be_byte_array(scalar.to_repr());
        let nonzero = value != U384::ZERO;
        let in_range = value < order;
        assert!(nonzero);
        assert!(in_range);
    }
}
