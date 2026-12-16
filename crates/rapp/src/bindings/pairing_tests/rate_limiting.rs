// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::{RappBindingError, RappPreAuthenticationLimiter};
use super::{
    AFTER_STEP_3_OFFSET_MS, Attempt, CUSTODIAN_CPACE_RANDOM_FILL, NEXT_ATTEMPT_MS, PAIRING_CODE,
    SINGLE_BIT_FLIP_MASK, STARTED_AT_MS, STEP_CPACE_1_MS, STEP_CPACE_3_MS,
    WRONG_CODE_ATTEMPT_COUNT, attempt_through_step2, cpace_seed, custodian,
};
use crate::{
    BLE_CANDIDATE_ID, CPACE_ATTEMPT_WINDOW_MS, PRE_AUTHENTICATION_SPACING_MS, STREAM_CANDIDATE_ID,
    TransportProfile,
};

const AFTER_EXPIRED_ATTEMPT_OFFSET_MS: u64 = 10_000;

#[test]
fn cpace_kc2_bridge_wrong_code_fails_tag_b() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(STARTED_AT_MS));
    assert!(matches!(verdict, Err(RappBindingError::ProtocolFailure)));
}

#[test]
fn cpace_binds_the_transport_of_the_connection() {
    let custodian = custodian(&[TransportProfile::Ble, TransportProfile::Stream]);
    let (_, verdict) = attempt_through_step2(
        &custodian,
        &Attempt {
            custodian_candidate: BLE_CANDIDATE_ID,
            ..Attempt::honest(STARTED_AT_MS)
        },
    );
    assert!(matches!(verdict, Err(RappBindingError::ProtocolFailure)));
}

#[test]
fn wrong_codes_never_exhaust_the_custodian_offer() {
    let custodian = custodian(&[TransportProfile::Stream]);
    for attempt in 0..WRONG_CODE_ATTEMPT_COUNT {
        let at = STARTED_AT_MS + attempt * NEXT_ATTEMPT_MS;
        let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(at));
        assert!(matches!(verdict, Err(RappBindingError::ProtocolFailure)));
        // The requester hangs up after T_B fails; the offer stays as it was.
        assert!(
            custodian
                .candidate_failed(at + STEP_CPACE_3_MS)
                .expect("custodian classifies the lost candidate"),
            "attempt {attempt}"
        );
    }
    let later = STARTED_AT_MS + WRONG_CODE_ATTEMPT_COUNT * NEXT_ATTEMPT_MS;
    assert!(custodian.bootstrap_bytes(later).is_ok());
    let (requester, verdict) = attempt_through_step2(&custodian, &Attempt::honest(later));
    verdict.expect("T_B verifies after any number of wrong codes");
    let step3 = requester
        .write_cpace_frame(later + STEP_CPACE_3_MS)
        .expect("requester writes step 3");
    custodian
        .read_cpace_frame(step3, later + STEP_CPACE_3_MS)
        .expect("the right code consumes the offer");
}

#[test]
fn a_correct_code_on_the_second_attempt_succeeds() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(STARTED_AT_MS));
    assert!(verdict.is_err());
    assert!(
        custodian
            .candidate_failed(STARTED_AT_MS + STEP_CPACE_3_MS)
            .expect("custodian keeps the offer")
    );
    let at = STARTED_AT_MS + NEXT_ATTEMPT_MS;
    let (right, verdict) = attempt_through_step2(&custodian, &Attempt::honest(at));
    verdict.expect("T_B verifies");
    let step3 = right
        .write_cpace_frame(at + STEP_CPACE_3_MS)
        .expect("requester writes step 3");
    custodian
        .read_cpace_frame(step3, at + STEP_CPACE_3_MS)
        .expect("the second attempt consumes the offer");
    assert!(matches!(
        custodian.bootstrap_bytes(at + AFTER_STEP_3_OFFSET_MS),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn a_wrong_t_a_frees_the_slot_and_keeps_the_offer() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS;
    let (requester, verdict) = attempt_through_step2(&custodian, &Attempt::honest(at));
    verdict.expect("T_B verifies");
    let mut step3 = requester
        .write_cpace_frame(at + STEP_CPACE_3_MS)
        .expect("requester writes step 3");
    if let Some(byte) = step3.last_mut() {
        *byte ^= SINGLE_BIT_FLIP_MASK;
    }
    assert!(matches!(
        custodian.read_cpace_frame(step3, at + STEP_CPACE_3_MS),
        Err(RappBindingError::ProtocolFailure)
    ));
    let next = at + NEXT_ATTEMPT_MS;
    assert!(custodian.bootstrap_bytes(next).is_ok());
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::honest(next));
    verdict.expect("the offer admits the next attempt");
}

#[test]
fn an_attempt_past_its_window_is_spent() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS;
    let (requester, verdict) = attempt_through_step2(&custodian, &Attempt::honest(at));
    verdict.expect("T_B verifies");
    let step3 = requester
        .write_cpace_frame(at + STEP_CPACE_3_MS)
        .expect("requester writes step 3");
    assert!(matches!(
        custodian.read_cpace_frame(step3, at + STEP_CPACE_1_MS + CPACE_ATTEMPT_WINDOW_MS),
        Err(RappBindingError::ProtocolFailure)
    ));
    assert!(
        custodian
            .bootstrap_bytes(at + AFTER_EXPIRED_ATTEMPT_OFFSET_MS)
            .is_ok()
    );
}

#[test]
fn idle_connection_before_cpace_step1_expires_after_attempt_window() {
    const SHORT_SEED_LEN: usize = 32;
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS + 1;
    let seed = cpace_seed(CUSTODIAN_CPACE_RANDOM_FILL);

    // Wrong-length randomness restores the offer instead of failing the bridge.
    assert!(matches!(
        custodian.begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![CUSTODIAN_CPACE_RANDOM_FILL; SHORT_SEED_LEN],
            at,
        ),
        Err(RappBindingError::InvalidInput)
    ));

    // An idle connection begins CPace and never sends step 1.
    custodian
        .begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            seed.clone(),
            at,
        )
        .expect("idle connection enters step-1 wait");
    // While live, a second peer is refused as busy (WrongPhase).
    assert!(matches!(
        custodian.begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            seed,
            at + PRE_AUTHENTICATION_SPACING_MS,
        ),
        Err(RappBindingError::WrongPhase)
    ));
    // After CPACE_ATTEMPT_WINDOW_MS, the idle step-1 wait is evicted
    // and an honest peer can pair without waiting for the 5-minute offer.
    let after_timeout = at + CPACE_ATTEMPT_WINDOW_MS;
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::honest(after_timeout));
    verdict.expect("honest peer admitted after idle step-1 timeout");
}

#[test]
fn custodian_begin_cpace_refuses_a_malformed_code() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS + 1;
    let seed = cpace_seed(CUSTODIAN_CPACE_RANDOM_FILL);
    for malformed in ["7KX4M", "7KX4M9Z", "7KX4MO", "7KX4M_"] {
        assert!(matches!(
            custodian.begin_cpace(
                STREAM_CANDIDATE_ID.into(),
                malformed.into(),
                seed.clone(),
                at
            ),
            Err(RappBindingError::InvalidInput)
        ));
    }
    // The offer is still served, and neither the rate limit nor the
    // attempt slot saw the refused codes: a well-formed code begins
    // at the same instant.
    assert!(custodian.bootstrap_bytes(at).is_ok());
    custodian
        .begin_cpace(STREAM_CANDIDATE_ID.into(), PAIRING_CODE.into(), seed, at)
        .expect("a well-formed code begins");
}

#[test]
fn cpace_starts_inside_500_ms_are_rate_limited() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(STARTED_AT_MS));
    assert!(verdict.is_err());
    assert!(
        custodian
            .candidate_failed(STARTED_AT_MS + STEP_CPACE_3_MS)
            .expect("offer kept")
    );
    let seed = cpace_seed(CUSTODIAN_CPACE_RANDOM_FILL);
    let spaced = STARTED_AT_MS + 1 + PRE_AUTHENTICATION_SPACING_MS;
    assert!(matches!(
        custodian.begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            seed.clone(),
            spaced - 1
        ),
        Err(RappBindingError::RateLimited)
    ));
    custodian
        .begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            seed,
            spaced,
        )
        .expect("the limit lets the next attempt through");
}

#[test]
fn the_platform_limiter_spaces_accepted_connections() {
    let limiter = RappPreAuthenticationLimiter::new();
    assert!(limiter.admit(0).expect("lock"));
    assert!(
        !limiter
            .admit(PRE_AUTHENTICATION_SPACING_MS - 1)
            .expect("lock")
    );
    assert!(limiter.admit(PRE_AUTHENTICATION_SPACING_MS).expect("lock"));
}

#[test]
fn cpace_kc2_bridge_corrupted_step3_fails_custodian() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let (requester, verdict) = attempt_through_step2(&custodian, &Attempt::honest(STARTED_AT_MS));
    verdict.expect("T_B verifies");
    let mut step3 = requester
        .write_cpace_frame(STARTED_AT_MS + STEP_CPACE_3_MS)
        .expect("requester writes step 3");
    if let Some(byte) = step3.last_mut() {
        *byte ^= SINGLE_BIT_FLIP_MASK;
    }
    assert!(matches!(
        custodian.read_cpace_frame(step3, STARTED_AT_MS + STEP_CPACE_3_MS),
        Err(RappBindingError::ProtocolFailure)
    ));
}
