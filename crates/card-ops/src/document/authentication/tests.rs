// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ActivationScheme, AuthenticationReadiness, PinChangeRecord, PinReferenceScheme, PinStatus,
    classify,
};
use refineid_apdu::PinRetries;

#[test]
fn a_preset_pin_needs_positive_change_evidence_even_with_full_retries() {
    const FULL: u8 = 5;
    let remaining = PinStatus::Remaining(PinRetries::from_nibble(FULL).expect("counter"));
    let preset = |record, status| {
        classify(
            PinReferenceScheme::Citizen,
            Some(ActivationScheme::PresetActivationPin),
            record,
            status,
        )
    };
    assert_eq!(
        preset(PinChangeRecord::Unchanged, remaining),
        AuthenticationReadiness::AwaitingActivation
    );
    assert_eq!(
        preset(PinChangeRecord::Unreadable, remaining),
        AuthenticationReadiness::Unavailable
    );
    assert_eq!(
        preset(PinChangeRecord::Changed, remaining),
        AuthenticationReadiness::Ready
    );
    const LAST: u8 = 1;
    const EMPTY: u8 = 0;
    for status in [
        PinStatus::Locked,
        PinStatus::NoInfo,
        PinStatus::Remaining(PinRetries::from_nibble(LAST).expect("last")),
        PinStatus::Remaining(PinRetries::from_nibble(EMPTY).expect("empty")),
    ] {
        assert_eq!(
            preset(PinChangeRecord::Changed, status),
            AuthenticationReadiness::Unavailable
        );
    }
}

#[test]
fn legacy_cards_without_change_flags_use_their_own_retry_status() {
    for numbering in [
        PinReferenceScheme::Citizen,
        PinReferenceScheme::Organizational,
    ] {
        let legacy = |status| {
            classify(
                numbering,
                Some(ActivationScheme::ActivationCodeIsPuk),
                PinChangeRecord::Unreadable,
                status,
            )
        };
        assert_eq!(legacy(PinStatus::Verified), AuthenticationReadiness::Ready);
        assert_eq!(
            legacy(PinStatus::Locked),
            AuthenticationReadiness::AwaitingActivation
        );
        assert_eq!(
            legacy(PinStatus::NoInfo),
            AuthenticationReadiness::Unavailable
        );
    }
}
