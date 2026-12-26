// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::manage::PinManageOps;

use super::{
    ActivationCode, ActivationScheme, AuthError, BELOW_CAPACITY_MAX, BELOW_CAPACITY_MIN,
    CITIZEN_PIN1_MIN, CITIZEN_PIN2_MIN, CITIZEN_PUK_MIN, CardLengthSource, CardPinLengths,
    CredentialRole, FINEID_PIN1_MIN_LENGTH, FINEID_PIN2_MIN_LENGTH, LONG_MAX, ListedLength,
    ManageOutcome, NUMBERINGS, OLDER_ORGANIZATION_MAX, ORGANIZATION_PIN1_MAX,
    ORGANIZATION_PIN1_MIN, PIN_MAX_LENGTH, PIN_MIN_LENGTH, PIN1_REFERENCE,
    PIN1_REFERENCE_ORGANIZATIONAL, PIN2_REFERENCE, PIN2_REFERENCE_ORGANIZATIONAL, PUK_MAX_LENGTH,
    PUK_MIN_LENGTH, PUK_REFERENCE, PUK_REFERENCE_ORGANIZATIONAL, PasswordLengthRange, Pin1, Pin2,
    PinLengthRefusal, PinReferenceScheme, Puk, SHORT_PIN2_MIN, SPECIFIC_REFERENCE_BIT,
    STORED_LENGTH, SimulatedCard, TRUNCATED_LENGTH, UNKNOWN_REFERENCE, citizen_aod,
    citizen_directory, directory, from_directory, is_length_refusal, listed_from_directory,
    narrow_lengths, object, pin1, pin2, puk, range, secret,
};

#[test]
fn the_citizen_directory_maps_by_the_citizen_references() {
    let lengths = from_directory(PinReferenceScheme::Citizen, &citizen_directory());
    assert_eq!(lengths.numbering(), PinReferenceScheme::Citizen);
    assert_eq!(
        lengths.pin1().listed(),
        listed_from_directory(range(CITIZEN_PIN1_MIN, STORED_LENGTH))
    );
    assert_eq!(
        lengths.pin2().listed(),
        listed_from_directory(range(CITIZEN_PIN2_MIN, STORED_LENGTH))
    );
    assert_eq!(
        lengths.puk().listed(),
        listed_from_directory(range(CITIZEN_PUK_MIN, STORED_LENGTH))
    );
    assert_eq!(
        lengths.pin2().accepted(),
        Some(range(CITIZEN_PIN2_MIN, STORED_LENGTH))
    );
}

#[test]
fn the_organization_directory_maps_by_the_organization_references() {
    let objects = directory(&[
        object(
            PIN1_REFERENCE_ORGANIZATIONAL,
            ORGANIZATION_PIN1_MIN,
            STORED_LENGTH,
            Some(ORGANIZATION_PIN1_MAX),
        ),
        object(
            PIN2_REFERENCE_ORGANIZATIONAL | SPECIFIC_REFERENCE_BIT,
            CITIZEN_PIN2_MIN,
            STORED_LENGTH,
            Some(OLDER_ORGANIZATION_MAX),
        ),
        object(
            PUK_REFERENCE_ORGANIZATIONAL,
            CITIZEN_PUK_MIN,
            STORED_LENGTH,
            None,
        ),
    ]);
    let lengths = from_directory(PinReferenceScheme::Organizational, &objects);
    assert_eq!(
        lengths.pin1().accepted(),
        Some(range(ORGANIZATION_PIN1_MIN, ORGANIZATION_PIN1_MAX))
    );
    // The local form of the reference names the same PIN, and the
    // card's narrower maximum is the authority.
    assert_eq!(
        lengths.pin2().accepted(),
        Some(range(CITIZEN_PIN2_MIN, OLDER_ORGANIZATION_MAX))
    );
    assert_eq!(
        lengths.puk().accepted(),
        Some(range(CITIZEN_PUK_MIN, STORED_LENGTH))
    );
    // Under the citizen numbering none of these objects is consulted.
    let citizen = from_directory(PinReferenceScheme::Citizen, &objects);
    assert_eq!(citizen.pin1().listed(), ListedLength::NotListed);
    assert_eq!(citizen.pin2().listed(), ListedLength::NotListed);
}

#[test]
fn unknown_references_are_not_consulted() {
    let objects = directory(&[object(
        UNKNOWN_REFERENCE,
        OLDER_ORGANIZATION_MAX,
        OLDER_ORGANIZATION_MAX,
        None,
    )]);
    for numbering in [
        PinReferenceScheme::Citizen,
        PinReferenceScheme::Organizational,
    ] {
        assert_eq!(
            from_directory(numbering, &objects),
            CardPinLengths::not_listed(numbering)
        );
    }
}

#[test]
fn a_reference_listed_twice_is_not_listed() {
    let objects = directory(&[
        object(PIN1_REFERENCE, CITIZEN_PIN1_MIN, STORED_LENGTH, None),
        object(
            PIN1_REFERENCE | SPECIFIC_REFERENCE_BIT,
            CITIZEN_PIN2_MIN,
            STORED_LENGTH,
            None,
        ),
    ]);
    let lengths = from_directory(PinReferenceScheme::Citizen, &objects);
    assert_eq!(lengths.pin1().listed(), ListedLength::NotListed);
}

#[test]
fn not_listed_falls_back_to_profile_bounds() {
    let fallback = |min: usize, max: usize| {
        PasswordLengthRange::new(
            u8::try_from(min).expect("fits"),
            u8::try_from(max).expect("fits"),
        )
    };
    let fineid = CardPinLengths::not_listed(PinReferenceScheme::Organizational);
    assert_eq!(
        fineid.pin1().accepted(),
        fallback(FINEID_PIN1_MIN_LENGTH, PIN_MAX_LENGTH)
    );
    assert_eq!(
        fineid.pin2().accepted(),
        fallback(FINEID_PIN2_MIN_LENGTH, PIN_MAX_LENGTH)
    );
    assert_eq!(
        fineid.puk().accepted(),
        fallback(PUK_MIN_LENGTH, PUK_MAX_LENGTH)
    );

    let estonian = CardPinLengths::not_listed(PinReferenceScheme::Estonian);
    assert_eq!(
        estonian.pin1().accepted(),
        fallback(FINEID_PIN1_MIN_LENGTH, PIN_MAX_LENGTH)
    );
    assert_eq!(
        estonian.pin2().accepted(),
        fallback(crate::credentials::ESTONIAN_PIN2_MIN_LENGTH, PIN_MAX_LENGTH)
    );
    assert_eq!(
        estonian.puk().accepted(),
        fallback(PUK_MIN_LENGTH, PUK_MAX_LENGTH)
    );
}

#[test]
fn the_pin_policy_lists_what_the_directory_does_not() {
    let objects = directory(&[object(
        PIN1_REFERENCE,
        CITIZEN_PIN1_MIN,
        STORED_LENGTH,
        None,
    )]);
    let mut asked = Vec::new();
    let lengths =
        CardPinLengths::from_card(PinReferenceScheme::Citizen, Some(&objects), |reference| {
            asked.push(reference);
            (reference == PIN2_REFERENCE).then(|| range(CITIZEN_PIN2_MIN, OLDER_ORGANIZATION_MAX))
        });
    assert_eq!(asked, [PIN2_REFERENCE, PUK_REFERENCE]);
    assert_eq!(
        lengths.pin2().listed(),
        ListedLength::Listed {
            range: range(CITIZEN_PIN2_MIN, OLDER_ORGANIZATION_MAX),
            source: CardLengthSource::PinPolicy,
        }
    );
    assert_eq!(lengths.puk().listed(), ListedLength::NotListed);
}

#[test]
fn a_listed_range_is_used_as_listed_within_the_role_capacity() {
    let objects = directory(&[
        object(PIN1_REFERENCE, BELOW_CAPACITY_MIN, LONG_MAX, None),
        object(PIN2_REFERENCE, SHORT_PIN2_MIN, STORED_LENGTH, None),
    ]);
    let lengths = from_directory(PinReferenceScheme::Citizen, &objects);
    // Listed beyond what the role type carries: reported as listed,
    // used as the role type's minimum and maximum.
    assert_eq!(
        lengths.pin1().listed(),
        listed_from_directory(range(BELOW_CAPACITY_MIN, LONG_MAX))
    );
    assert_eq!(
        lengths.pin1().accepted(),
        Some(range(CITIZEN_PIN1_MIN, STORED_LENGTH))
    );
    // A PIN 2 minimum below the FINEID bound is the card's to set.
    assert_eq!(
        lengths.pin2().accepted(),
        Some(range(SHORT_PIN2_MIN, STORED_LENGTH))
    );
    let short = Pin2::reconstruct(secret(usize::from(SHORT_PIN2_MIN))).expect("valid PIN 2");
    assert_eq!(lengths.check_pin2(&short), Ok(()));
}

#[test]
fn checks_refuse_outside_the_accepted_range_without_the_entry_length() {
    let objects = directory(&[object(
        PIN1_REFERENCE,
        CITIZEN_PIN1_MIN,
        STORED_LENGTH,
        Some(OLDER_ORGANIZATION_MAX),
    )]);
    let lengths = from_directory(PinReferenceScheme::Citizen, &objects);
    let accepted = range(CITIZEN_PIN1_MIN, OLDER_ORGANIZATION_MAX);
    let long = Pin1::reconstruct(secret(PIN_MAX_LENGTH)).expect("valid PIN 1");
    let refusal = lengths
        .check_pin1(&long)
        .expect_err("above the card maximum");
    assert_eq!(
        refusal,
        PinLengthRefusal::OutsideAcceptedRange {
            role: CredentialRole::Pin1,
            accepted,
        }
    );
    assert_eq!(
        refusal.to_string(),
        format!(
            "PIN1 must contain {}-{} digits on this card",
            accepted.min(),
            accepted.max()
        )
    );
    let fits = Pin1::reconstruct(secret(usize::from(OLDER_ORGANIZATION_MAX))).expect("valid");
    assert_eq!(lengths.check_pin1(&fits), Ok(()));
    let pin2 = Pin2::reconstruct(secret(PIN_MAX_LENGTH)).expect("valid PIN 2");
    assert_eq!(lengths.check_pin2(&pin2), Ok(()));
    let puk = Puk::reconstruct(secret(PUK_MAX_LENGTH)).expect("valid PUK");
    assert_eq!(lengths.check_puk(&puk), Ok(()));
}

#[test]
fn a_card_range_sharing_no_length_with_the_role_type_accepts_nothing() {
    let objects = directory(&[object(
        PIN2_REFERENCE,
        BELOW_CAPACITY_MIN,
        BELOW_CAPACITY_MAX,
        None,
    )]);
    let lengths = from_directory(PinReferenceScheme::Citizen, &objects);
    assert_eq!(lengths.pin2().accepted(), None);
    let pin2 = Pin2::reconstruct(secret(FINEID_PIN2_MIN_LENGTH)).expect("valid PIN 2");
    assert_eq!(
        lengths.check_pin2(&pin2),
        Err(PinLengthRefusal::NoAcceptedLength {
            role: CredentialRole::Pin2
        })
    );
}

#[test]
fn an_unreadable_directory_lists_nothing() {
    let lengths = CardPinLengths::from_card(PinReferenceScheme::Citizen, None, |_| None);
    assert_eq!(
        lengths,
        CardPinLengths::not_listed(PinReferenceScheme::Citizen)
    );
}

#[test]
fn a_citizen_session_reads_the_directory_and_asks_no_pin_container() {
    let mut card = SimulatedCard::new(PinReferenceScheme::Citizen, Some(citizen_aod()));
    let lengths = card.read_card_pin_lengths().expect("reads");
    assert_eq!(
        lengths,
        from_directory(PinReferenceScheme::Citizen, &citizen_directory())
    );
    assert!(card.get_data_references.is_empty());
    assert_eq!(card.credential_commands, 0);
}

#[test]
fn an_organization_session_maps_the_cosmo_x_directory_and_asks_no_pin_container() {
    let aod = object(
        PIN1_REFERENCE_ORGANIZATIONAL,
        ORGANIZATION_PIN1_MIN,
        STORED_LENGTH,
        Some(ORGANIZATION_PIN1_MAX),
    );
    let mut card = SimulatedCard::new(PinReferenceScheme::Organizational, Some(aod));
    let lengths = card.read_card_pin_lengths().expect("reads");
    assert_eq!(lengths.numbering(), PinReferenceScheme::Organizational);
    assert_eq!(
        lengths.pin1().listed(),
        listed_from_directory(range(ORGANIZATION_PIN1_MIN, ORGANIZATION_PIN1_MAX))
    );
    assert_eq!(lengths.pin2().listed(), ListedLength::NotListed);
    assert!(card.get_data_references.is_empty());
}

#[test]
fn a_citizen_card_without_a_directory_falls_back_to_its_pin_policy() {
    let mut card = SimulatedCard::new(PinReferenceScheme::Citizen, None);
    card.policies.push((
        PIN2_REFERENCE,
        range(CITIZEN_PIN2_MIN, OLDER_ORGANIZATION_MAX),
    ));
    let lengths = card.read_card_pin_lengths().expect("reads");
    assert_eq!(
        card.get_data_references,
        [PIN1_REFERENCE, PIN2_REFERENCE, PUK_REFERENCE]
    );
    assert_eq!(lengths.pin1().listed(), ListedLength::NotListed);
    assert_eq!(
        lengths.pin2().listed(),
        ListedLength::Listed {
            range: range(CITIZEN_PIN2_MIN, OLDER_ORGANIZATION_MAX),
            source: CardLengthSource::PinPolicy,
        }
    );
    assert_eq!(lengths.puk().listed(), ListedLength::NotListed);
}

#[test]
fn a_truncated_directory_lists_nothing() {
    let mut aod = citizen_aod();
    aod.truncate(TRUNCATED_LENGTH);
    let mut card = SimulatedCard::new(PinReferenceScheme::Organizational, Some(aod));
    let lengths = card.read_card_pin_lengths().expect("reads");
    assert_eq!(
        lengths,
        CardPinLengths::not_listed(PinReferenceScheme::Organizational)
    );
}

#[test]
fn change_refuses_an_entry_outside_the_card_range_before_any_command() {
    for &numbering in NUMBERINGS {
        let lengths = narrow_lengths(numbering);
        let fits = usize::from(OLDER_ORGANIZATION_MAX);
        let mut card = SimulatedCard::new(numbering, None);
        let refused = card.change_pin1(&lengths, pin1(fits), pin1(PIN_MAX_LENGTH));
        assert!(is_length_refusal(refused, CredentialRole::Pin1));
        let refused = card.change_pin2(&lengths, pin2(PIN_MAX_LENGTH), pin2(fits));
        assert!(is_length_refusal(refused, CredentialRole::Pin2));
        assert_eq!(card.plain_commands + card.credential_commands, 0);

        let changed = card
            .change_pin1(&lengths, pin1(fits), pin1(PIN_MIN_LENGTH))
            .expect("accepted lengths reach the card");
        assert_eq!(changed, ManageOutcome::Ok);
        assert_eq!(card.credential_commands, 1);
    }
}

#[test]
fn unblock_refuses_an_entry_outside_the_card_range_before_any_command() {
    for &numbering in NUMBERINGS {
        let lengths = narrow_lengths(numbering);
        let mut card = SimulatedCard::new(numbering, None);
        let refused = card.unblock_pin1(&lengths, puk(PUK_MIN_LENGTH), pin1(PIN_MIN_LENGTH));
        assert!(is_length_refusal(refused, CredentialRole::Puk));
        let refused = card.unblock_pin2(&lengths, puk(PUK_MAX_LENGTH), pin2(PIN_MAX_LENGTH));
        assert!(is_length_refusal(refused, CredentialRole::Pin2));
        assert_eq!(card.plain_commands + card.credential_commands, 0);

        let unblocked = card
            .unblock_pin2(&lengths, puk(PUK_MAX_LENGTH), pin2(FINEID_PIN2_MIN_LENGTH))
            .expect("accepted lengths reach the card");
        assert_eq!(unblocked, ManageOutcome::Ok);
    }
}

#[test]
fn activation_refuses_an_entry_outside_the_card_range_before_any_command() {
    let lengths = narrow_lengths(PinReferenceScheme::Organizational);
    let code = |scheme: ActivationScheme| {
        ActivationCode::reconstruct(secret(scheme.activation_entry_digit_count()), scheme)
            .expect("valid activation PIN")
    };
    let mut card = SimulatedCard::new(PinReferenceScheme::Organizational, None);
    // The 8-digit activation PIN stands in for a PUK the card lists
    // from twelve digits.
    let refused = card.activate_bound(
        &lengths,
        code(ActivationScheme::ActivationCodeIsPuk),
        Some(pin1(PIN_MIN_LENGTH)),
        None,
        |_| Ok::<(), AuthError<String>>(()),
    );
    assert!(is_length_refusal(refused, CredentialRole::ActivationCode));
    let not_listed = CardPinLengths::not_listed(PinReferenceScheme::Organizational);
    let refused = card.activate_bound(
        &lengths,
        code(ActivationScheme::PresetActivationPin),
        None,
        Some(pin2(PIN_MAX_LENGTH)),
        |_| Ok::<(), AuthError<String>>(()),
    );
    assert!(is_length_refusal(refused, CredentialRole::Pin2));
    assert_eq!(card.plain_commands + card.credential_commands, 0);

    let narrow_pin2 = directory(&[object(
        PIN2_REFERENCE_ORGANIZATIONAL,
        CITIZEN_PIN2_MIN,
        STORED_LENGTH,
        Some(CITIZEN_PIN2_MIN),
    )]);
    let preset_refused = from_directory(PinReferenceScheme::Organizational, &narrow_pin2);
    let refused = card.activate_bound(
        &preset_refused,
        code(ActivationScheme::PresetActivationPin),
        None,
        Some(pin2(FINEID_PIN2_MIN_LENGTH)),
        |_| Ok::<(), AuthError<String>>(()),
    );
    assert!(is_length_refusal(refused, CredentialRole::ActivationCode));
    assert_eq!(card.plain_commands + card.credential_commands, 0);

    let result = card.activate_bound(
        &not_listed,
        code(ActivationScheme::ActivationCodeIsPuk),
        Some(pin1(PIN_MIN_LENGTH)),
        Some(pin2(FINEID_PIN2_MIN_LENGTH)),
        |_| Ok::<(), AuthError<String>>(()),
    );
    // Passed the length gate and probed the card, then refused because
    // SimulatedCard's PIN 1 is already active rather than silently skipping it.
    assert!(matches!(
        result,
        Err(AuthError::PinNotAwaitingActivation(
            crate::verify::PinSlot::Pin1
        ))
    ));
    assert!(card.plain_commands > 0);
}
