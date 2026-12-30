// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    FlooredCredential, PinReferenceScheme, PinRetryRisk, PinSlot, PinStatus, RETRIES_EXHAUSTED,
    RETRIES_FLOOR, RETRIES_LOCKDOWN_IMMINENT, RETRIES_ONE_SPENT, RETRIES_PRISTINE, RETRIES_THREE,
    RetryFloorRefusal, check_last_tries, check_retry_floor, check_retry_floor_with_scheme,
    pin1_status_permits_reusable_cache,
};
use refineid_apdu::{PinRetries, StatusWord};

/// One above the five-attempt limit, for the rejection test.
const ABOVE_LIMIT: u8 = 6;
/// A status word outside the modeled set. ISO/IEC 7816-4 response status bytes SW1 and SW2.
const UNMODELED_SW: u16 = 0x6F00;
/// Every credential the floor guards.
const CREDENTIALS: &[FlooredCredential] = &[
    FlooredCredential::Pin1,
    FlooredCredential::Pin2,
    FlooredCredential::Puk,
];
/// The two PINs.
const PINS: &[FlooredCredential] = &[FlooredCredential::Pin1, FlooredCredential::Pin2];
/// The counts at which an attempt is served while sparing the last try.
const SERVED: &[u8] = &[
    RETRIES_PRISTINE,
    RETRIES_ONE_SPENT,
    RETRIES_THREE,
    RETRIES_FLOOR,
];
/// The count at which an attempt is refused: the last try.
const REFUSED: &[u8] = &[RETRIES_LOCKDOWN_IMMINENT];

fn retries(count: u8) -> PinRetries {
    PinRetries::from_nibble(count).expect("fits a nibble")
}

fn risk(count: u8, scheme: PinReferenceScheme) -> Option<PinRetryRisk> {
    PinRetries::from_nibble(count).and_then(|r| PinRetryRisk::from_retries(r, scheme))
}

fn remaining(count: u8) -> PinStatus {
    PinStatus::Remaining(retries(count))
}

#[test]
fn the_five_attempt_ladder_is_total() {
    for scheme in [
        PinReferenceScheme::Citizen,
        PinReferenceScheme::Organizational,
    ] {
        assert_eq!(
            risk(RETRIES_PRISTINE, scheme),
            Some(PinRetryRisk::NormalOperatingConditions)
        );
        assert_eq!(
            risk(RETRIES_ONE_SPENT, scheme),
            Some(PinRetryRisk::DisturbanceDetected)
        );
        assert_eq!(
            risk(RETRIES_THREE, scheme),
            Some(PinRetryRisk::SecurityIncidentDeclared)
        );
        assert_eq!(
            risk(RETRIES_FLOOR, scheme),
            Some(PinRetryRisk::CriticalThreatLevel)
        );
        assert_eq!(
            risk(RETRIES_LOCKDOWN_IMMINENT, scheme),
            Some(PinRetryRisk::LockdownImminent)
        );
        assert_eq!(
            risk(RETRIES_EXHAUSTED, scheme),
            Some(PinRetryRisk::DefencesFallen)
        );
        assert_eq!(risk(ABOVE_LIMIT, scheme), None);
    }
}

#[test]
fn the_estonian_three_attempt_ladder_serves_three_and_two_and_rejects_above_three() {
    let estonian = PinReferenceScheme::Estonian;
    assert_eq!(
        risk(RETRIES_THREE, estonian),
        Some(PinRetryRisk::NormalOperatingConditions)
    );
    assert_eq!(
        risk(RETRIES_FLOOR, estonian),
        Some(PinRetryRisk::CriticalThreatLevel)
    );
    assert_eq!(
        risk(RETRIES_LOCKDOWN_IMMINENT, estonian),
        Some(PinRetryRisk::LockdownImminent)
    );
    assert_eq!(
        risk(RETRIES_EXHAUSTED, estonian),
        Some(PinRetryRisk::DefencesFallen)
    );
    assert_eq!(risk(RETRIES_ONE_SPENT, estonian), None);
    assert_eq!(risk(RETRIES_PRISTINE, estonian), None);
    assert_eq!(risk(ABOVE_LIMIT, estonian), None);

    for &credential in CREDENTIALS {
        assert_eq!(
            check_retry_floor_with_scheme(credential, remaining(RETRIES_THREE), estonian),
            Ok(())
        );
        assert_eq!(
            check_retry_floor_with_scheme(credential, remaining(RETRIES_FLOOR), estonian),
            Ok(())
        );
        assert_eq!(
            check_retry_floor_with_scheme(
                credential,
                remaining(RETRIES_LOCKDOWN_IMMINENT),
                estonian
            ),
            Err(RetryFloorRefusal::TriesBelowFloor {
                credential,
                remaining: retries(RETRIES_LOCKDOWN_IMMINENT),
            })
        );
        assert_eq!(
            check_retry_floor_with_scheme(credential, remaining(RETRIES_ONE_SPENT), estonian),
            Err(RetryFloorRefusal::CounterUnreadable { credential })
        );
        assert_eq!(
            check_retry_floor_with_scheme(credential, remaining(RETRIES_PRISTINE), estonian),
            Err(RetryFloorRefusal::CounterUnreadable { credential })
        );
    }
}

#[test]
fn risk_reusable_cache_matches_status_predicate_for_every_scheme() {
    for scheme in [
        PinReferenceScheme::Citizen,
        PinReferenceScheme::Organizational,
        PinReferenceScheme::Estonian,
    ] {
        for count in RETRIES_EXHAUSTED..=ABOVE_LIMIT {
            let by_risk = risk(count, scheme).is_some_and(PinRetryRisk::permits_reusable_cache);
            let by_status = pin1_status_permits_reusable_cache(remaining(count), scheme);
            assert_eq!(by_risk, by_status);
        }
    }
}

#[test]
fn a_pin_slot_is_floored_as_its_own_pin() {
    assert_eq!(
        FlooredCredential::from(PinSlot::Pin1),
        FlooredCredential::Pin1
    );
    assert_eq!(
        FlooredCredential::from(PinSlot::Pin2),
        FlooredCredential::Pin2
    );
}

#[test]
fn five_four_three_and_two_tries_are_served_for_every_credential() {
    for &credential in CREDENTIALS {
        for &count in SERVED {
            assert_eq!(check_retry_floor(credential, remaining(count)), Ok(()));
        }
    }
}

#[test]
fn one_try_is_refused_for_every_credential() {
    for &credential in CREDENTIALS {
        for &count in REFUSED {
            assert_eq!(
                check_retry_floor(credential, remaining(count)),
                Err(RetryFloorRefusal::TriesBelowFloor {
                    credential,
                    remaining: retries(count),
                })
            );
        }
    }
}

#[test]
fn every_credential_goes_to_the_card_at_no_tries_left_or_blocked() {
    for &credential in CREDENTIALS {
        for status in [remaining(RETRIES_EXHAUSTED), PinStatus::Locked] {
            assert_eq!(check_retry_floor(credential, status), Ok(()));
        }
    }
}

#[test]
fn a_verified_pin_is_served_and_a_verified_puk_is_unreadable() {
    for &credential in PINS {
        assert_eq!(check_retry_floor(credential, PinStatus::Verified), Ok(()));
    }
    assert_eq!(
        check_retry_floor(FlooredCredential::Puk, PinStatus::Verified),
        Err(RetryFloorRefusal::CounterUnreadable {
            credential: FlooredCredential::Puk
        })
    );
}

#[test]
fn states_without_a_counter_are_refused_for_every_credential() {
    for &credential in CREDENTIALS {
        for status in [
            PinStatus::NoInfo,
            PinStatus::Other(StatusWord::from_u16(UNMODELED_SW)),
            remaining(ABOVE_LIMIT),
        ] {
            assert_eq!(
                check_retry_floor(credential, status),
                Err(RetryFloorRefusal::CounterUnreadable { credential })
            );
        }
    }
}

#[test]
fn the_floor_is_the_last_tries_rule_for_every_pin_reading() {
    let readings = SERVED
        .iter()
        .chain(REFUSED)
        .chain(&[RETRIES_EXHAUSTED, ABOVE_LIMIT])
        .map(|&count| remaining(count))
        .chain([
            PinStatus::Verified,
            PinStatus::Locked,
            PinStatus::NoInfo,
            PinStatus::Other(StatusWord::from_u16(UNMODELED_SW)),
        ]);
    for status in readings {
        for &credential in PINS {
            assert_eq!(
                check_retry_floor(credential, status),
                check_last_tries(credential, status)
            );
        }
    }
}

#[test]
fn a_pin_refusal_names_the_pin_the_tries_left_and_the_puk() {
    for &count in REFUSED {
        let refusal = check_retry_floor(FlooredCredential::Pin2, remaining(count))
            .expect_err("below the floor");
        let text = refusal.to_string();
        assert!(text.contains("Signature PIN 2"), "{text}");
        assert!(text.contains(&count.to_string()), "{text}");
        assert!(text.contains("last one"), "{text}");
        assert!(text.contains("PUK"), "{text}");
    }
    // An unreadable counter names no recovery: whether the PUK path
    // is open is as unknown as the count.
    let unreadable = check_retry_floor(FlooredCredential::Pin1, PinStatus::NoInfo)
        .expect_err("unreadable")
        .to_string();
    assert!(unreadable.contains("Basic PIN 1"), "{unreadable}");
    assert!(!unreadable.contains("PUK"), "{unreadable}");
}

#[test]
fn a_puk_refusal_names_the_puk_and_the_tries_left_and_no_other_credential() {
    let refusals = REFUSED
        .iter()
        .map(|&count| (Some(count), remaining(count)))
        .chain([(None, PinStatus::NoInfo), (None, PinStatus::Verified)]);
    for (count, status) in refusals {
        let text = check_retry_floor(FlooredCredential::Puk, status)
            .expect_err("refused")
            .to_string();
        assert!(text.contains("the PUK"), "{text}");
        if let Some(count) = count {
            assert!(text.contains(&count.to_string()), "{text}");
        }
        assert!(!text.contains("PIN"), "{text}");
        assert!(!text.contains("can set"), "{text}");
    }
}

#[test]
fn pin1_is_held_only_at_a_pristine_or_verified_counter() {
    assert!(pin1_status_permits_reusable_cache(
        remaining(RETRIES_PRISTINE),
        PinReferenceScheme::Citizen
    ));
    assert!(pin1_status_permits_reusable_cache(
        PinStatus::Verified,
        PinReferenceScheme::Citizen
    ));
    assert!(!pin1_status_permits_reusable_cache(
        remaining(RETRIES_ONE_SPENT),
        PinReferenceScheme::Citizen
    ));
    assert!(!pin1_status_permits_reusable_cache(
        remaining(RETRIES_THREE),
        PinReferenceScheme::Citizen
    ));
    assert!(!pin1_status_permits_reusable_cache(
        remaining(RETRIES_FLOOR),
        PinReferenceScheme::Citizen
    ));
    assert!(!pin1_status_permits_reusable_cache(
        PinStatus::Locked,
        PinReferenceScheme::Citizen
    ));
    assert!(!pin1_status_permits_reusable_cache(
        PinStatus::NoInfo,
        PinReferenceScheme::Citizen
    ));
    assert!(!pin1_status_permits_reusable_cache(
        PinStatus::Other(StatusWord::from_u16(UNMODELED_SW)),
        PinReferenceScheme::Citizen
    ));
}

#[test]
fn estonian_pristine_three_permits_the_cache() {
    let pristine = PinReferenceScheme::Estonian.pin_retry_limit();
    assert!(pin1_status_permits_reusable_cache(
        remaining(pristine),
        PinReferenceScheme::Estonian
    ));
    assert!(!pin1_status_permits_reusable_cache(
        remaining(RETRIES_FLOOR),
        PinReferenceScheme::Estonian
    ));
    assert!(!pin1_status_permits_reusable_cache(
        remaining(pristine),
        PinReferenceScheme::Citizen
    ));
}

#[test]
fn the_reusable_cache_is_never_looser_than_the_floor() {
    for &count in REFUSED.iter().chain(&[RETRIES_EXHAUSTED, ABOVE_LIMIT]) {
        assert!(!pin1_status_permits_reusable_cache(
            remaining(count),
            PinReferenceScheme::Citizen
        ));
    }
    for status in [PinStatus::Locked, PinStatus::NoInfo] {
        assert!(!pin1_status_permits_reusable_cache(
            status,
            PinReferenceScheme::Citizen
        ));
    }
}
