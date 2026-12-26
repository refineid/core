// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_pkcs15::ChipSerial;

use super::{CACHE_FINGERPRINT_KEY_LEN, PinSafetyCache};
use crate::credentials::{PIN_MAX_LENGTH, Pin1, Pin2, UnvalidatedSecret};
use crate::verify::PinSlot;

/// Arbitrary fixed fingerprint-key byte, repeated across the key so that
/// test fingerprints are reproducible without touching the OS random source.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test fingerprint key fixture.
const TEST_FINGERPRINT_KEY_BYTE: u8 = 0xA5;
const DECIMAL_DIGIT_RADIX: u8 = 10;

/// Distinct synthetic card serials.
const CARD_A_SERIAL: &str = "CARD-A-FULL-SERIAL";
const CARD_B_SERIAL: &str = "CARD-B-FULL-SERIAL";

fn cache() -> PinSafetyCache {
    PinSafetyCache::with_fixed_fingerprint_key(
        [TEST_FINGERPRINT_KEY_BYTE; CACHE_FINGERPRINT_KEY_LEN],
    )
}

fn serial(text: &str) -> ChipSerial {
    ChipSerial::new(text.to_owned())
}

fn random_digits() -> Vec<u8> {
    let mut bytes = vec![0_u8; PIN_MAX_LENGTH];
    getrandom::fill(&mut bytes).expect("operating system random source is available");
    for byte in &mut bytes {
        *byte = b'0' + (*byte % DECIMAL_DIGIT_RADIX);
    }
    bytes
}

fn pin1_with_digits(digits: Vec<u8>) -> Pin1 {
    Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(digits))
        .expect("random local input satisfies credential policy")
}

fn pin2_with_digits(digits: Vec<u8>) -> Pin2 {
    Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(digits))
        .expect("random local input satisfies credential policy")
}

fn pin1() -> Pin1 {
    pin1_with_digits(random_digits())
}

fn pin2() -> Pin2 {
    pin2_with_digits(random_digits())
}

#[test]
fn new_draws_fresh_random_keys_across_instances() {
    let first = PinSafetyCache::new().expect("OS random source is available");
    let second = PinSafetyCache::new().expect("OS random source is available");
    assert!(first.fingerprint_key != second.fingerprint_key);
}

#[test]
fn recorded_value_is_rejected_for_its_serial_and_slot() {
    let mut cache = cache();
    let pin = pin1();
    cache.record_rejected_pin1(&serial(CARD_A_SERIAL), &pin);
    assert!(cache.is_rejected_pin1(&serial(CARD_A_SERIAL), &pin));
}

#[test]
fn recorded_pin2_value_is_rejected_and_deduped_for_its_serial_and_slot() {
    let mut cache = cache();
    let pin = pin2();
    cache.record_rejected_pin2(&serial(CARD_A_SERIAL), &pin);
    cache.record_rejected_pin2(&serial(CARD_A_SERIAL), &pin);
    assert_eq!(cache.rejected_count(PinSlot::Pin2), 1);
    assert!(cache.is_rejected_pin2(&serial(CARD_A_SERIAL), &pin));
}

#[test]
fn a_different_value_is_not_rejected() {
    let mut cache = cache();
    let rejected_digits = random_digits();
    let different_digits = loop {
        let candidate = random_digits();
        if candidate != rejected_digits {
            break candidate;
        }
    };
    let rejected = pin1_with_digits(rejected_digits);
    let different = pin1_with_digits(different_digits);
    cache.record_rejected_pin1(&serial(CARD_A_SERIAL), &rejected);
    assert!(!cache.is_rejected_pin1(&serial(CARD_A_SERIAL), &different));
}

#[test]
fn a_different_slot_is_not_rejected() {
    let mut cache = cache();
    let digits = random_digits();
    let pin = pin1_with_digits(digits.clone());
    let other_slot = pin2_with_digits(digits);
    cache.record_rejected_pin1(&serial(CARD_A_SERIAL), &pin);
    assert!(!cache.is_rejected_pin2(&serial(CARD_A_SERIAL), &other_slot));
}

#[test]
fn a_different_serial_is_not_rejected() {
    let mut cache = cache();
    let pin = pin1();
    cache.record_rejected_pin1(&serial(CARD_A_SERIAL), &pin);
    assert!(!cache.is_rejected_pin1(&serial(CARD_B_SERIAL), &pin));
}

#[test]
fn recording_the_same_value_twice_is_deduped() {
    let mut cache = cache();
    let pin = pin1();
    cache.record_rejected_pin1(&serial(CARD_A_SERIAL), &pin);
    cache.record_rejected_pin1(&serial(CARD_A_SERIAL), &pin);
    assert_eq!(cache.rejected_count(PinSlot::Pin1), 1);
    assert!(cache.is_rejected_pin1(&serial(CARD_A_SERIAL), &pin));
}

#[test]
fn rejected_pin_cache_bounds_growth_with_oldest_first_eviction() {
    /// Initial rejected PIN recorded before filling the cache to capacity.
    const OLDEST_EVICTED_PIN_DIGITS: &[u8] = b"0000";

    /// Expected per-slot negative cache capacity before oldest-first eviction.
    const EXPECTED_MAX_REJECTED_PER_SLOT: usize = 64;

    let mut cache = cache();
    let card = serial(CARD_A_SERIAL);
    let cap = EXPECTED_MAX_REJECTED_PER_SLOT;
    let first_pin = pin1_with_digits(OLDEST_EVICTED_PIN_DIGITS.to_vec());
    cache.record_rejected_pin1(&card, &first_pin);

    for index in 1..=cap {
        let digits = format!("{index:04}").into_bytes();
        let pin = pin1_with_digits(digits);
        cache.record_rejected_pin1(&card, &pin);
    }

    assert_eq!(cache.rejected_count(PinSlot::Pin1), cap);
    assert!(!cache.is_rejected_pin1(&card, &first_pin));
    let newest = pin1_with_digits(format!("{cap:04}").into_bytes());
    assert!(cache.is_rejected_pin1(&card, &newest));
}

#[test]
fn only_a_confirmed_change_retires_the_matching_card_and_pin1_refusal() {
    let mut cache = cache();
    let digits = random_digits();
    let replacement = pin1_with_digits(digits.clone());
    const REMAINING: u8 = 2;
    let other_digits = digits.clone();
    let other_role = pin2_with_digits(digits);
    let card = serial(CARD_A_SERIAL);
    let other = serial(CARD_B_SERIAL);
    let current = loop {
        let candidate = random_digits();
        if candidate != other_digits {
            break pin1_with_digits(candidate);
        }
    };
    cache.record_rejected_pin1(&card, &replacement);
    cache.record_rejected_pin1(&other, &replacement);
    cache.record_rejected_pin2(&card, &other_role);
    drop(
        cache
            .prepare_pin1_change(&card, &current, &replacement)
            .expect("fresh current"),
    );
    assert!(cache.is_rejected_pin1(&card, &replacement));
    cache
        .prepare_pin1_change(&card, &current, &replacement)
        .expect("fresh current")
        .settle(&mut cache, crate::ManageOutcome::Ok);
    assert!(!cache.is_rejected_pin1(&card, &replacement));
    assert!(!cache.is_rejected_pin1(&card, &current));
    cache
        .prepare_pin1_change(&card, &current, &replacement)
        .expect("fresh current")
        .settle(
            &mut cache,
            crate::ManageOutcome::WrongCredential {
                retries_left: refineid_apdu::PinRetries::from_nibble(REMAINING)
                    .expect("valid count"),
            },
        );
    assert!(
        cache
            .prepare_pin1_change(&card, &current, &replacement)
            .is_none()
    );
    assert!(cache.is_rejected_pin1(&card, &current));
    assert!(!cache.is_rejected_pin1(&card, &replacement));
    assert!(cache.is_rejected_pin1(&other, &replacement));
    assert!(cache.is_rejected_pin2(&card, &other_role));
}

#[test]
fn replacing_a_rejected_pin_reuses_its_space_before_evicting_any_other() {
    const CAP: usize = super::MAX_REJECTED_FINGERPRINTS_PER_SLOT;
    const HALF: usize = CAP / 2;
    let card = serial(CARD_A_SERIAL);
    let pin = |index: usize| pin1_with_digits(format!("{index:04}").into_bytes());
    for removed in [HALF, CAP - 1] {
        let mut cache = cache();
        for index in 0..CAP {
            cache.record_rejected_pin1(&card, &pin(index));
        }
        cache
            .prepare_pin1_change(&card, &pin(CAP), &pin(removed))
            .expect("fresh current")
            .settle(&mut cache, crate::ManageOutcome::Ok);
        cache.record_rejected_pin1(&card, &pin(CAP));
        for index in 0..=CAP {
            assert_eq!(cache.is_rejected_pin1(&card, &pin(index)), index != removed);
        }
        cache.record_rejected_pin1(&card, &pin(CAP + 1));
        assert!(!cache.is_rejected_pin1(&card, &pin(0)));
        assert!(cache.is_rejected_pin1(&card, &pin(1)));
    }
}
