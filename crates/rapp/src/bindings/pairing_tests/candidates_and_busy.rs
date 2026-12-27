// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use super::super::{
    RappBindingError, RappNextCandidate, RappNextEndpoint, RappPairingCandidates,
    RappPreAuthenticationLimiter, rapp_pairing_busy_retry_after_ms,
};
use super::{
    AFTER_STEP_3_OFFSET_MS, Attempt, CUSTODIAN_CPACE_RANDOM_FILL, NEXT_ATTEMPT_MS, PAIRING_CODE,
    SINGLE_BIT_FLIP_MASK, STARTED_AT_MS, STEP_BEGIN_CPACE_MS, STEP_CPACE_1_MS, STEP_CPACE_2_MS,
    STEP_CPACE_3_MS, WRONG_CODE, WRONG_CODE_ATTEMPT_COUNT, attempt_through_step2, begin_both,
    bootstrap_wait, custodian, exchange_through_step2, other_custodian, requester, try_code,
};
use crate::{
    CPACE_ATTEMPT_WINDOW_MS, CPACE_RANDOM_SIZE, PRE_AUTHENTICATION_SPACING_MS, STREAM_CANDIDATE_ID,
    TransportProfile,
};

const SECOND_REQUESTER_CPACE_RANDOM_FILL: u8 = 0x55;
const SPACING_CHECK_ELAPSED_MS: u64 = 100;

#[test]
fn the_bridge_distinguishes_an_incompatible_peer_from_invalid_input() {
    use crate::{WIRE_VERSION, WireValue, decode_deterministic_cbor, encode_deterministic_cbor};

    let profile = TransportProfile::Stream;
    let bytes = custodian(&[profile])
        .bootstrap_bytes(STARTED_AT_MS)
        .expect("live");
    let value = decode_deterministic_cbor(&bytes).expect("bootstrap");
    assert!(matches!(value, WireValue::Map(_)));
    let WireValue::Map(mut map) = value else {
        return;
    };
    let (year, month, day) = WIRE_VERSION;
    let version =
        [year, month, day.saturating_sub(1)].map(|part| WireValue::Unsigned(u64::from(part)));
    let decode = |value| {
        let bytes = encode_deterministic_cbor(&value).expect("encodes");
        super::RappPairingBridge::from_bootstrap(bytes, profile.name().into(), STARTED_AT_MS)
    };
    map.insert("version".to_owned(), WireValue::Array(version.to_vec()));
    assert!(matches!(
        decode(WireValue::Map(map.clone())),
        Err(RappBindingError::VersionMismatch)
    ));
    map.insert("version".to_owned(), WireValue::Array(Vec::new()));
    assert!(matches!(
        decode(WireValue::Map(map)),
        Err(RappBindingError::InvalidInput)
    ));
}

#[test]
fn a_requester_tries_the_next_phone_before_refusing_the_code() {
    let other = other_custodian();
    let this = custodian(&[TransportProfile::Stream]);
    let candidates = RappPairingCandidates::new();
    candidates.found("other".into()).expect("lock");
    candidates.found("this".into()).expect("lock");

    assert_eq!(
        candidates.next_endpoint(STARTED_AT_MS).expect("none open"),
        RappNextEndpoint::Open {
            endpoint: "other".into()
        }
    );
    let first = requester(&other, TransportProfile::Stream, STARTED_AT_MS);
    assert!(candidates.begin_try(Arc::clone(&first)).expect("offer"));
    assert!(try_code(&first, &other, WRONG_CODE, STARTED_AT_MS).is_err());
    assert_eq!(candidates.closed().expect("open"), RappNextCandidate::Try);

    let at = STARTED_AT_MS + NEXT_ATTEMPT_MS;
    assert_eq!(
        candidates.next_endpoint(at).expect("none open"),
        RappNextEndpoint::Open {
            endpoint: "this".into()
        }
    );
    let second = requester(&this, TransportProfile::Stream, at);
    assert!(candidates.begin_try(Arc::clone(&second)).expect("offer"));
    try_code(&second, &this, PAIRING_CODE, at).expect("T_B verifies");
    candidates.accepted().expect("a try runs");
    assert!(matches!(
        candidates.next_endpoint(at),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn a_phone_found_twice_receives_one_guess() {
    let phone = custodian(&[TransportProfile::Ble, TransportProfile::Stream]);
    let candidates = RappPairingCandidates::new();
    candidates.found("stream".into()).expect("lock");
    candidates.found("ble".into()).expect("lock");

    candidates.next_endpoint(STARTED_AT_MS).expect("none open");
    let first = requester(&phone, TransportProfile::Stream, STARTED_AT_MS);
    assert!(candidates.begin_try(Arc::clone(&first)).expect("offer"));
    assert!(try_code(&first, &phone, WRONG_CODE, STARTED_AT_MS).is_err());
    assert!(
        phone
            .candidate_failed(STARTED_AT_MS + STEP_CPACE_3_MS)
            .expect("the phone keeps its offer")
    );
    assert_eq!(candidates.closed().expect("open"), RappNextCandidate::Try);

    candidates.next_endpoint(STARTED_AT_MS).expect("none open");
    let again = requester(
        &phone,
        TransportProfile::Ble,
        STARTED_AT_MS + NEXT_ATTEMPT_MS,
    );
    assert!(!candidates.begin_try(again).expect("offer"));
    assert_eq!(
        candidates.closed().expect("open"),
        RappNextCandidate::NotAccepted
    );
}

#[test]
fn an_active_attempt_answers_busy_with_its_remaining_time() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS;
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::honest(at));
    verdict.expect("T_B verifies");
    // The attempt was admitted at `at + 2`; its deadline is the window
    // later, and the spacing from `at + 1` has passed by then.
    let later = at + STEP_CPACE_1_MS + PRE_AUTHENTICATION_SPACING_MS;
    assert_eq!(
        bootstrap_wait(&custodian, later),
        Some(CPACE_ATTEMPT_WINDOW_MS - PRE_AUTHENTICATION_SPACING_MS)
    );
    assert_eq!(
        bootstrap_wait(&custodian, at + STEP_CPACE_2_MS),
        Some(CPACE_ATTEMPT_WINDOW_MS - 1),
        "the larger of the attempt's and the spacing's time left"
    );
}

#[test]
fn inside_the_spacing_the_custodian_answers_busy_with_the_spacing_left() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS;
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(at));
    assert!(verdict.is_err());
    assert!(
        custodian
            .candidate_failed(at + STEP_CPACE_3_MS)
            .expect("offer kept")
    );
    // CPace began at `at + 1`; the spacing ends 500 ms later.
    assert_eq!(
        bootstrap_wait(
            &custodian,
            at + STEP_BEGIN_CPACE_MS + SPACING_CHECK_ELAPSED_MS
        ),
        Some(PRE_AUTHENTICATION_SPACING_MS - SPACING_CHECK_ELAPSED_MS)
    );
    assert_eq!(
        bootstrap_wait(&custodian, at + 1 + PRE_AUTHENTICATION_SPACING_MS),
        None
    );
}

#[test]
fn a_wrong_code_never_makes_the_custodian_busy_once_its_attempt_ended() {
    let custodian = custodian(&[TransportProfile::Stream]);
    for attempt in 0..WRONG_CODE_ATTEMPT_COUNT {
        let at = STARTED_AT_MS + attempt * NEXT_ATTEMPT_MS;
        assert_eq!(bootstrap_wait(&custodian, at), None, "attempt {attempt}");
        let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(at));
        assert!(verdict.is_err());
        assert!(
            custodian
                .candidate_failed(at + STEP_CPACE_3_MS)
                .expect("offer kept")
        );
    }
    assert_eq!(
        bootstrap_wait(
            &custodian,
            STARTED_AT_MS + WRONG_CODE_ATTEMPT_COUNT * NEXT_ATTEMPT_MS
        ),
        None
    );
}

#[test]
fn a_step_1_the_custodian_cannot_admit_is_answered_busy_in_place_of_step_2() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS;
    let first = requester(&custodian, TransportProfile::Stream, at);
    let second = requester(&custodian, TransportProfile::Stream, at);
    begin_both(&first, &custodian, &Attempt::honest(at));
    exchange_through_step2(&first, &custodian, at).expect("T_B verifies");
    second
        .begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![SECOND_REQUESTER_CPACE_RANDOM_FILL; CPACE_RANDOM_SIZE],
            at + STEP_CPACE_3_MS,
        )
        .expect("the second requester begins cpace");
    assert!(matches!(
        custodian.begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![CUSTODIAN_CPACE_RANDOM_FILL; CPACE_RANDOM_SIZE],
            at + STEP_CPACE_3_MS
        ),
        Err(RappBindingError::WrongPhase)
    ));
    let busy = custodian
        .busy_bytes(at + STEP_CPACE_3_MS, 0)
        .expect("the offer is live");
    assert_eq!(
        rapp_pairing_busy_retry_after_ms(busy.clone()).expect("a busy answer"),
        CPACE_ATTEMPT_WINDOW_MS - (STEP_CPACE_3_MS - STEP_CPACE_1_MS)
    );
    second
        .write_cpace_frame(at + STEP_CPACE_3_MS)
        .expect("step 1");
    assert!(matches!(
        second.read_cpace_frame(busy, at + AFTER_STEP_3_OFFSET_MS),
        Err(RappBindingError::CustodianBusy)
    ));
    assert!(
        second.offer_ttl_ms().is_ok(),
        "the requester keeps the offer"
    );
}

#[test]
fn busy_bytes_need_a_live_custodian_offer() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let requester = requester(&custodian, TransportProfile::Stream, STARTED_AT_MS);
    assert!(matches!(
        requester.busy_bytes(STARTED_AT_MS, 0),
        Err(RappBindingError::WrongPhase)
    ));
    assert!(matches!(
        rapp_pairing_busy_retry_after_ms(
            custodian
                .bootstrap_bytes(STARTED_AT_MS)
                .expect("the offer is live")
        ),
        Err(RappBindingError::InvalidInput)
    ));
    assert!(matches!(
        custodian.busy_bytes(STARTED_AT_MS + crate::OFFER_TTL_MS, 0),
        Err(RappBindingError::OfferExpired)
    ));
}

#[test]
fn a_busy_phone_is_asked_again_after_its_wait() {
    let busy_phone = custodian(&[TransportProfile::Stream]);
    let other = other_custodian();
    let candidates = RappPairingCandidates::new();
    candidates.found("busy".into()).expect("lock");
    candidates.found("other".into()).expect("lock");

    // Another computer's attempt holds the busy phone.
    let (_, verdict) = attempt_through_step2(&busy_phone, &Attempt::wrong_code(STARTED_AT_MS));
    assert!(verdict.is_err());
    let at = STARTED_AT_MS + STEP_CPACE_2_MS;
    candidates.next_endpoint(at).expect("none open");
    let answer = busy_phone.bootstrap_bytes(at).expect("the offer is live");
    let wait = rapp_pairing_busy_retry_after_ms(answer).expect("a busy answer");
    assert_eq!(
        candidates.busy(wait, at).expect("open"),
        RappNextCandidate::Deferred
    );

    assert_eq!(
        candidates.next_endpoint(at).expect("none open"),
        RappNextEndpoint::Open {
            endpoint: "other".into()
        }
    );
    let first = requester(&other, TransportProfile::Stream, at);
    assert!(candidates.begin_try(Arc::clone(&first)).expect("offer"));
    assert!(try_code(&first, &other, WRONG_CODE, at).is_err());
    assert_eq!(candidates.closed().expect("open"), RappNextCandidate::Try);
    assert_eq!(
        candidates
            .next_endpoint(at + STEP_CPACE_3_MS)
            .expect("none open"),
        RappNextEndpoint::NotBefore {
            monotonic_ms: at + wait
        }
    );

    // The other computer hangs up; the phone frees its attempt slot.
    assert!(busy_phone.candidate_failed(at + wait).expect("offer kept"));
    assert_eq!(
        candidates.next_endpoint(at + wait).expect("none open"),
        RappNextEndpoint::Open {
            endpoint: "busy".into()
        }
    );
    let second = requester(&busy_phone, TransportProfile::Stream, at + wait);
    assert!(candidates.begin_try(Arc::clone(&second)).expect("offer"));
    try_code(&second, &busy_phone, PAIRING_CODE, at + wait).expect("T_B verifies");
    candidates.accepted().expect("a try runs");
}

#[test]
fn a_wait_beyond_the_schema_is_refused() {
    let candidates = RappPairingCandidates::new();
    candidates.found("phone".into()).expect("lock");
    candidates.next_endpoint(STARTED_AT_MS).expect("none open");
    assert!(matches!(
        candidates.busy(crate::PAIRING_BUSY_RETRY_AFTER_MAX_MS + 1, STARTED_AT_MS),
        Err(RappBindingError::InvalidInput)
    ));
}

#[test]
fn a_connection_the_platform_limiter_refused_is_answered_with_its_wait() {
    const LIMITER_WAIT_MS: u64 = 300;
    let custodian = custodian(&[TransportProfile::Stream]);
    let limiter = RappPreAuthenticationLimiter::new();
    assert!(limiter.admit(STARTED_AT_MS).expect("lock"));
    let refused_at = STARTED_AT_MS + PRE_AUTHENTICATION_SPACING_MS - LIMITER_WAIT_MS;
    assert!(!limiter.admit(refused_at).expect("lock"));
    let wait = limiter.wait_ms(refused_at).expect("lock");
    assert_eq!(wait, LIMITER_WAIT_MS);
    let busy = custodian
        .busy_bytes(refused_at, wait)
        .expect("the idle bridge's offer is live");
    assert_eq!(
        rapp_pairing_busy_retry_after_ms(busy).expect("a busy answer"),
        LIMITER_WAIT_MS
    );
    assert_eq!(
        limiter
            .wait_ms(STARTED_AT_MS + PRE_AUTHENTICATION_SPACING_MS)
            .expect("lock"),
        0
    );
}

#[test]
fn a_corrupt_step_2_is_a_refused_code_not_a_busy_answer() {
    let phone = custodian(&[TransportProfile::Ble, TransportProfile::Stream]);
    let candidates = RappPairingCandidates::new();
    candidates.found("stream".into()).expect("lock");
    candidates.found("ble".into()).expect("lock");
    let at = STARTED_AT_MS;
    candidates.next_endpoint(at).expect("none open");
    let first = requester(&phone, TransportProfile::Stream, at);
    assert!(candidates.begin_try(Arc::clone(&first)).expect("offer"));
    begin_both(&first, &phone, &Attempt::honest(at));
    let step1 = first
        .write_cpace_frame(at + STEP_CPACE_1_MS)
        .expect("step 1");
    phone
        .read_cpace_frame(step1, at + STEP_CPACE_1_MS)
        .expect("step 1 admitted");
    let mut step2 = phone
        .write_cpace_frame(at + STEP_CPACE_2_MS)
        .expect("step 2");
    if let Some(byte) = step2.last_mut() {
        *byte ^= SINGLE_BIT_FLIP_MASK;
    }
    assert!(matches!(
        first.read_cpace_frame(step2, at + STEP_CPACE_2_MS),
        Err(RappBindingError::ProtocolFailure)
    ));
    assert_eq!(candidates.closed().expect("open"), RappNextCandidate::Try);
    assert_eq!(
        candidates
            .next_endpoint(at + STEP_CPACE_3_MS)
            .expect("none open"),
        RappNextEndpoint::Open {
            endpoint: "ble".into()
        },
        "the refused endpoint is not deferred"
    );
    assert!(
        phone
            .candidate_failed(at + STEP_CPACE_3_MS)
            .expect("offer kept")
    );
    let again = requester(&phone, TransportProfile::Ble, at + NEXT_ATTEMPT_MS);
    assert!(
        !candidates.begin_try(again).expect("offer"),
        "the offer counts as tried"
    );
}

#[test]
fn a_busy_answer_with_no_wait_is_reopened_at_once() {
    let candidates = RappPairingCandidates::new();
    candidates.found("phone".into()).expect("lock");
    candidates.next_endpoint(STARTED_AT_MS).expect("none open");
    assert_eq!(
        candidates.busy(0, STARTED_AT_MS).expect("open"),
        RappNextCandidate::Deferred
    );
    assert_eq!(
        candidates.next_endpoint(STARTED_AT_MS).expect("none open"),
        RappNextEndpoint::Open {
            endpoint: "phone".into()
        }
    );
}
