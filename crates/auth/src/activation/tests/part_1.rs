// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ActivationCode, ActivationScheme, AuthError, CUTOVER_AFTER, CUTOVER_BEFORE,
    CardActivationNeeds, DVV_PRESET_PIN_CUTOVER_EPOCH_SECONDS, EXACT_7_DIGITS, EXACT_8_DIGITS,
    MockTransport, PIN_ATTRIBUTES_LEN, PIN_ATTRIBUTES_TAG_HIGH, PIN_ATTRIBUTES_TAG_LOW,
    PIN_CHANGED_FLAG_CHANGED, PIN_CHANGED_FLAG_UNCHANGED, PIN_CHANGED_LEN, PIN_CHANGED_TAG_HIGH,
    PIN_CHANGED_TAG_LOW, PinChangeRecord, PinReferenceScheme, PinSlot, PinStatus, SIX_DIGITS,
    StatusWord, decide, exhausted, input, pin_awaits_activation, pristine, read_pin_change_record,
    read_puk_status_from_container,
};

#[test]
fn citizen_numbering_follows_the_validity_start() {
    let citizen = PinReferenceScheme::Citizen;
    assert_eq!(
        decide(citizen, Some(CUTOVER_BEFORE)),
        Some(ActivationScheme::ActivationCodeIsPuk)
    );
    assert_eq!(
        decide(citizen, Some(DVV_PRESET_PIN_CUTOVER_EPOCH_SECONDS)),
        Some(ActivationScheme::PresetActivationPin)
    );
    assert_eq!(
        decide(citizen, Some(CUTOVER_AFTER)),
        Some(ActivationScheme::PresetActivationPin)
    );
}

#[test]
fn organization_numbering_is_the_puk_scheme_whatever_the_date() {
    for validity_start in [
        Some(CUTOVER_BEFORE),
        Some(DVV_PRESET_PIN_CUTOVER_EPOCH_SECONDS),
        Some(CUTOVER_AFTER),
        None,
    ] {
        assert_eq!(
            decide(PinReferenceScheme::Organizational, validity_start),
            Some(ActivationScheme::ActivationCodeIsPuk)
        );
    }
}

#[test]
fn citizen_numbering_without_a_validity_start_gives_no_scheme() {
    assert_eq!(decide(PinReferenceScheme::Citizen, None), None);
}

#[test]
fn activation_code_carries_the_scheme_it_was_validated_for() {
    for (digits, scheme) in [
        (EXACT_7_DIGITS, ActivationScheme::PresetActivationPin),
        (EXACT_8_DIGITS, ActivationScheme::ActivationCodeIsPuk),
    ] {
        let code = ActivationCode::reconstruct(input(digits), scheme).expect("exact length");
        assert_eq!(code.scheme(), scheme);
    }
}

#[test]
fn activation_code_validation_enforces_scheme_lengths() {
    assert!(
        ActivationCode::reconstruct(input(EXACT_7_DIGITS), ActivationScheme::PresetActivationPin)
            .is_ok()
    );
    assert!(
        ActivationCode::reconstruct(input(EXACT_8_DIGITS), ActivationScheme::PresetActivationPin)
            .is_err()
    );
    assert!(
        ActivationCode::reconstruct(input(SIX_DIGITS), ActivationScheme::PresetActivationPin)
            .is_err()
    );

    assert!(
        ActivationCode::reconstruct(input(EXACT_8_DIGITS), ActivationScheme::ActivationCodeIsPuk)
            .is_ok()
    );
    assert!(
        ActivationCode::reconstruct(input(EXACT_7_DIGITS), ActivationScheme::ActivationCodeIsPuk)
            .is_err()
    );
}

/// A factory-fresh section 4.6.1 card can answer its blocked PINs
/// with an exhausted counter rather than a blocked method; the
/// unchanged flag is what marks it as awaiting activation.
#[test]
fn unchanged_flag_awaits_activation_whatever_the_counter() {
    for scheme in [
        ActivationScheme::ActivationCodeIsPuk,
        ActivationScheme::PresetActivationPin,
    ] {
        for status in [
            exhausted(),
            pristine(),
            PinStatus::Locked,
            PinStatus::NoInfo,
        ] {
            assert!(pin_awaits_activation(
                scheme,
                PinChangeRecord::Unchanged,
                status
            ));
        }
    }
}

#[test]
fn changed_flag_never_awaits_activation() {
    for scheme in [
        ActivationScheme::ActivationCodeIsPuk,
        ActivationScheme::PresetActivationPin,
    ] {
        for status in [
            exhausted(),
            pristine(),
            PinStatus::Locked,
            PinStatus::Verified,
        ] {
            assert!(!pin_awaits_activation(
                scheme,
                PinChangeRecord::Changed,
                status
            ));
        }
    }
}

#[test]
fn unreadable_flag_falls_back_to_a_blocked_counter_under_the_puk_scheme() {
    let scheme = ActivationScheme::ActivationCodeIsPuk;
    let unreadable = PinChangeRecord::Unreadable;
    assert!(pin_awaits_activation(scheme, unreadable, PinStatus::Locked));
    assert!(pin_awaits_activation(scheme, unreadable, exhausted()));
    assert!(!pin_awaits_activation(scheme, unreadable, pristine()));
    assert!(!pin_awaits_activation(
        scheme,
        unreadable,
        PinStatus::Verified
    ));
    assert!(!pin_awaits_activation(
        scheme,
        unreadable,
        PinStatus::NoInfo
    ));
}

#[test]
fn unreadable_flag_never_awaits_activation_under_the_preset_scheme() {
    let scheme = ActivationScheme::PresetActivationPin;
    for status in [
        exhausted(),
        pristine(),
        PinStatus::Locked,
        PinStatus::NoInfo,
    ] {
        assert!(!pin_awaits_activation(
            scheme,
            PinChangeRecord::Unreadable,
            status
        ));
    }
}

#[test]
fn activation_needs_reports_correctly() {
    let needs = CardActivationNeeds {
        pin1: true,
        pin2: false,
    };
    assert!(needs.any());
    let none = CardActivationNeeds {
        pin1: false,
        pin2: false,
    };
    assert!(!none.any());
}

#[test]
fn read_pin_change_record_reports_unchanged_and_changed() {
    let unchanged_body = vec![
        PIN_CHANGED_TAG_HIGH,
        PIN_CHANGED_TAG_LOW,
        PIN_CHANGED_LEN,
        PIN_CHANGED_FLAG_UNCHANGED,
    ];
    let mut t1 = MockTransport::success(unchanged_body);
    let record = read_pin_change_record(&mut t1, PinSlot::Pin1).expect("clean read");
    assert_eq!(record, PinChangeRecord::Unchanged);

    let changed_body = vec![
        PIN_CHANGED_TAG_HIGH,
        PIN_CHANGED_TAG_LOW,
        PIN_CHANGED_LEN,
        PIN_CHANGED_FLAG_CHANGED,
    ];
    let mut t2 = MockTransport::success(changed_body);
    let record = read_pin_change_record(&mut t2, PinSlot::Pin1).expect("clean read");
    assert_eq!(record, PinChangeRecord::Changed);
}

#[test]
fn read_pin_change_record_handles_non_9000_as_unreadable() {
    let mut t = MockTransport::sw(StatusWord::ReferenceDataNotFound);
    let record = read_pin_change_record(&mut t, PinSlot::Pin1).expect("clean read");
    assert_eq!(record, PinChangeRecord::Unreadable);
}

#[test]
fn read_pin_change_record_propagates_transport_error() {
    let mut t = MockTransport::error("card removed");
    let error = read_pin_change_record(&mut t, PinSlot::Pin1);
    assert!(matches!(error, Err(AuthError::Transport(_))));
}

#[test]
fn read_puk_status_propagates_transport_error() {
    let mut t = MockTransport::error("card removed");
    let error = read_puk_status_from_container(&mut t);
    assert!(matches!(error, Err(AuthError::Transport(_))));
}

#[test]
fn read_puk_status_handles_authentication_blocked_as_locked() {
    let mut t1 = MockTransport::sw(StatusWord::AuthenticationBlocked);
    let status = read_puk_status_from_container(&mut t1).expect("clean response");
    assert_eq!(status, PinStatus::Locked);

    let mut t2 = MockTransport::sw(StatusWord::ReferenceDataInvalidated);
    let status = read_puk_status_from_container(&mut t2).expect("clean response");
    assert_eq!(status, PinStatus::Locked);
}

#[test]
fn read_puk_status_handles_other_status_word() {
    let mut t = MockTransport::sw(StatusWord::ReferenceDataNotFound);
    let status = read_puk_status_from_container(&mut t).expect("clean response");
    assert_eq!(status, PinStatus::Other(StatusWord::ReferenceDataNotFound));
}

#[test]
fn read_puk_status_handles_missing_or_corrupt_tlv_as_no_info() {
    let mut t_empty = MockTransport::success(vec![]);
    let status = read_puk_status_from_container(&mut t_empty).expect("clean response");
    assert_eq!(status, PinStatus::NoInfo);

    // Valid tag and length, but invalid retry count nibble exceeding 4 bits.
    const OVERFLOW_NIBBLE: u8 = refineid_apdu::PinRetries::MAX + 1;
    const TLV_FILL_BYTE: u8 = 0;
    let corrupt_nibble = vec![
        PIN_ATTRIBUTES_TAG_HIGH,
        PIN_ATTRIBUTES_TAG_LOW,
        PIN_ATTRIBUTES_LEN,
        OVERFLOW_NIBBLE,
        TLV_FILL_BYTE,
        TLV_FILL_BYTE,
        TLV_FILL_BYTE,
    ];
    let mut t_corrupt = MockTransport::success(corrupt_nibble);
    let status = read_puk_status_from_container(&mut t_corrupt).expect("clean response");
    assert_eq!(status, PinStatus::NoInfo);
}

#[test]
fn publication_can_distinguish_a_refused_channel_from_an_absent_flag() {
    for refusal in [
        StatusWord::SecurityNotSatisfied,
        StatusWord::SmDataObjectsIncorrect,
    ] {
        let mut transport = MockTransport::sw(refusal);
        let probe = crate::probe_pin_change_record_with_scheme(
            &mut transport,
            PinReferenceScheme::Citizen,
            PinSlot::Pin1,
        );
        assert!(matches!(probe, Ok(crate::PinChangeProbe::Refused(sw)) if sw == refusal));
        let result = crate::activation::require_activated(
            &mut MockTransport::sw(refusal),
            PinReferenceScheme::Citizen,
            Some(ActivationScheme::ActivationCodeIsPuk),
            Some((PinSlot::Pin1, pristine())),
        );
        assert!(matches!(result, Err(AuthError::ActivationChannelRefused)));
    }
}

#[test]
fn refused_status_takes_precedence_over_a_changed_flag() {
    for refusal in [
        StatusWord::SecurityNotSatisfied,
        StatusWord::SmDataObjectsIncorrect,
    ] {
        let mut transport = MockTransport::success(vec![
            PIN_CHANGED_TAG_HIGH,
            PIN_CHANGED_TAG_LOW,
            PIN_CHANGED_LEN,
            PIN_CHANGED_FLAG_CHANGED,
        ]);
        let outcome = crate::activation::require_activated(
            &mut transport,
            PinReferenceScheme::Citizen,
            Some(ActivationScheme::ActivationCodeIsPuk),
            Some((PinSlot::Pin1, PinStatus::Other(refusal))),
        );
        assert!(matches!(outcome, Err(AuthError::ActivationChannelRefused)));
        let mut blocked = MockTransport::sw(refusal);
        let recovery = crate::activation::require_recovery_for_slot(
            &mut blocked,
            PinReferenceScheme::Organizational,
            Some(PinSlot::Pin1),
        );
        assert!(matches!(recovery, Err(AuthError::ActivationChannelRefused)));
    }
}
