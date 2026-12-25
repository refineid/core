// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::AuthenticationReadiness::{AwaitingActivation, Ready, Unavailable};
use crate::pin::tests::authentication_readiness;
use refineid_apdu::{PinRetries, StatusWord};
use refineid_auth::{ActivationScheme, PinReferenceScheme};

const FULL: u8 = 5;
const LAST: u8 = 1;
const EMPTY: u8 = 0;

fn counter(count: u8) -> StatusWord {
    StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(count).expect("counter"),
    }
}

#[test]
fn a_preset_pin_needs_positive_change_evidence_even_with_full_retries() {
    let preset = |records, status| {
        authentication_readiness(
            ActivationScheme::PresetActivationPin,
            PinReferenceScheme::Citizen,
            records,
            [status, counter(FULL - 1)],
        )
    };
    for records in [[Some(false), Some(true)], [Some(true), Some(false)]] {
        assert_eq!(preset(records, counter(FULL)), AwaitingActivation);
    }
    for records in [[None, Some(true)], [Some(true), None]] {
        assert_eq!(preset(records, counter(FULL)), Unavailable);
    }
    let configured = [Some(true), Some(true)];
    assert_eq!(preset(configured, counter(FULL)), Ready);
    for status in [
        StatusWord::AuthenticationBlocked,
        StatusWord::AuthenticationFailed,
        counter(LAST),
        counter(EMPTY),
    ] {
        assert_eq!(preset(configured, status), Unavailable);
    }
}

#[test]
fn legacy_cards_without_change_flags_use_their_own_retry_status() {
    for numbering in [
        PinReferenceScheme::Citizen,
        PinReferenceScheme::Organizational,
    ] {
        let legacy = |first, second| {
            authentication_readiness(
                ActivationScheme::ActivationCodeIsPuk,
                numbering,
                [None, None],
                [first, second],
            )
        };
        assert_eq!(legacy(StatusWord::Success, counter(FULL)), Ready);
        assert_eq!(
            legacy(StatusWord::AuthenticationBlocked, counter(FULL)),
            AwaitingActivation
        );
        assert_eq!(
            legacy(counter(FULL), StatusWord::AuthenticationBlocked),
            AwaitingActivation
        );
        assert_eq!(
            legacy(StatusWord::AuthenticationFailed, counter(FULL)),
            Unavailable
        );
    }
}
