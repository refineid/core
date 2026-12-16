// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::pairing::*;
use super::*;
use crate::{
    BLE_CANDIDATE_ID, CPACE_ATTEMPT_WINDOW_MS, PRE_AUTHENTICATION_SPACING_MS, STREAM_CANDIDATE_ID,
};

const STARTED_AT_MS: u64 = 1_000;
const PAIRING_CODE: &str = "7KX4M9";
const WRONG_CODE: &str = "7KX4M8";
/// Spacing between attempts, beyond the §3.3 item 6 rate limit.
const NEXT_ATTEMPT_MS: u64 = 1_000;

fn custodian(transports: &[TransportProfile]) -> Arc<RappPairingBridge> {
    let counts = rapp_random_byte_counts();
    RappPairingBridge::create_custodian_offer(
        vec![0x11; usize::try_from(counts.offer_id).expect("offer id size fits usize")],
        vec![ProfileName::Authentication.as_str().to_owned()],
        transports
            .iter()
            .map(|profile| profile.name().to_owned())
            .collect(),
        STARTED_AT_MS,
    )
    .expect("custodian offer is valid")
}

fn requester(
    custodian: &RappPairingBridge,
    transport: TransportProfile,
    at: u64,
) -> Arc<RappPairingBridge> {
    RappPairingBridge::from_bootstrap(
        custodian
            .bootstrap_bytes(at)
            .expect("custodian serves its offer"),
        transport.name().to_owned(),
        at,
    )
    .expect("requester accepts the bootstrap")
}

struct Attempt<'a> {
    requester_candidate: &'a str,
    requester_code: &'a str,
    custodian_candidate: &'a str,
    at: u64,
}

impl Attempt<'_> {
    const fn honest(at: u64) -> Self {
        Attempt {
            requester_candidate: STREAM_CANDIDATE_ID,
            requester_code: PAIRING_CODE,
            custodian_candidate: STREAM_CANDIDATE_ID,
            at,
        }
    }

    const fn wrong_code(at: u64) -> Self {
        Attempt {
            requester_code: WRONG_CODE,
            ..Self::honest(at)
        }
    }
}

const REQUESTER_CPACE_RANDOM_FILL: u8 = 0x33;
const CUSTODIAN_CPACE_RANDOM_FILL: u8 = 0x44;
const CORRUPT_HELLO_FILL: u8 = 0x00;
const STEP_BEGIN_CPACE_MS: u64 = 1;
const STEP_CPACE_1_MS: u64 = 2;
const STEP_CPACE_2_MS: u64 = 3;
const STEP_CPACE_3_MS: u64 = 4;
const STEP_NOISE_MSG_1_MS: u64 = 5;
const STEP_NOISE_MSG_2_MS: u64 = 6;
const STEP_NOISE_MSG_3_MS: u64 = 7;
const STEP_ENTER_CONFIRMATION_MS: u64 = 9;
const STEP_HELLO_MS: u64 = 10;
const STEP_CONFIRMATION_MS: u64 = 11;
const STEP_BUILD_RECORD_MS: u64 = 12;
const STEP_STORED_MS: u64 = 13;
const STEP_ACTIVATE_MS: u64 = 14;
const ONE_TICK_MS: u64 = 1;
const NEAR_OFFER_EXPIRY_LEAD_MS: u64 = 10;
const PAST_OFFER_HANDSHAKE_MS: u64 = 1_000;

fn begin_both(requester: &RappPairingBridge, custodian: &RappPairingBridge, attempt: &Attempt) {
    requester
        .begin_cpace(
            attempt.requester_candidate.into(),
            attempt.requester_code.into(),
            vec![REQUESTER_CPACE_RANDOM_FILL; crate::CPACE_RANDOM_SIZE],
            attempt.at + STEP_BEGIN_CPACE_MS,
        )
        .expect("requester begins cpace");
    custodian
        .begin_cpace(
            attempt.custodian_candidate.into(),
            PAIRING_CODE.into(),
            vec![CUSTODIAN_CPACE_RANDOM_FILL; crate::CPACE_RANDOM_SIZE],
            attempt.at + STEP_BEGIN_CPACE_MS,
        )
        .expect("custodian begins cpace");
}

/// Runs CPace steps 1 and 2 and returns the requester's verdict on T_B.
fn exchange_through_step2(
    requester: &RappPairingBridge,
    custodian: &RappPairingBridge,
    at: u64,
) -> Result<(), RappBindingError> {
    let step1 = requester
        .write_cpace_frame(at + STEP_CPACE_1_MS)
        .expect("requester writes step 1");
    custodian
        .read_cpace_frame(step1, at + STEP_CPACE_1_MS)
        .expect("custodian reads step 1");
    let step2 = custodian
        .write_cpace_frame(at + STEP_CPACE_2_MS)
        .expect("custodian writes step 2");
    requester.read_cpace_frame(step2, at + STEP_CPACE_2_MS)
}

/// Runs one attempt over the stream transport through T_B.
fn attempt_through_step2(
    custodian: &RappPairingBridge,
    attempt: &Attempt,
) -> (Arc<RappPairingBridge>, Result<(), RappBindingError>) {
    let requester = requester(custodian, TransportProfile::Stream, attempt.at);
    begin_both(&requester, custodian, attempt);
    let verdict = exchange_through_step2(&requester, custodian, attempt.at);
    (requester, verdict)
}

/// Completes CPace and Noise from `at`; returns when both entered
/// confirmation at `at + STEP_ENTER_CONFIRMATION_MS`.
fn pair_into_confirmation(at: u64) -> (Arc<RappPairingBridge>, Arc<RappPairingBridge>) {
    let custodian = custodian(&[TransportProfile::Ble, TransportProfile::Stream]);
    let (requester, verdict) = attempt_through_step2(&custodian, &Attempt::honest(at));
    verdict.expect("T_B verifies");
    let step3 = requester
        .write_cpace_frame(at + STEP_CPACE_3_MS)
        .expect("requester writes step 3 and enters Noise");
    assert_eq!(step3.len(), crate::CPACE_STEP3_MSG_SIZE);
    custodian
        .read_cpace_frame(step3, at + STEP_CPACE_3_MS)
        .expect("custodian verifies T_A and enters Noise");
    let msg1 = requester
        .write_handshake_frame(at + STEP_NOISE_MSG_1_MS)
        .expect("requester emits Noise message 1");
    custodian
        .read_handshake_frame(msg1, at + STEP_NOISE_MSG_1_MS)
        .expect("custodian accepts Noise message 1");
    let msg2 = custodian
        .write_handshake_frame(at + STEP_NOISE_MSG_2_MS)
        .expect("custodian emits Noise message 2");
    requester
        .read_handshake_frame(msg2, at + STEP_NOISE_MSG_2_MS)
        .expect("requester accepts Noise message 2");
    let msg3 = requester
        .write_handshake_frame(at + STEP_NOISE_MSG_3_MS)
        .expect("requester emits Noise message 3");
    custodian
        .read_handshake_frame(msg3, at + STEP_NOISE_MSG_3_MS)
        .expect("custodian accepts Noise message 3");
    requester
        .enter_confirmation(at + STEP_ENTER_CONFIRMATION_MS)
        .expect("requester enters confirmation");
    custodian
        .enter_confirmation(at + STEP_ENTER_CONFIRMATION_MS)
        .expect("custodian enters confirmation");
    (requester, custodian)
}

/// Exchanges hello and confirmation frames for both peers after entering confirmation.
fn exchange_hello_and_confirmation(
    requester: &RappPairingBridge,
    custodian: &RappPairingBridge,
    at: u64,
) {
    let hello_at = at + STEP_HELLO_MS;
    let requester_hello = requester
        .send_hello("desktop".into(), "macos".into(), hello_at)
        .expect("requester sends hello");
    let custodian_hello = custodian
        .send_hello("phone".into(), "ios".into(), hello_at)
        .expect("custodian sends hello");
    custodian
        .receive_hello(requester_hello, hello_at)
        .expect("custodian receives hello");
    requester
        .receive_hello(custodian_hello, hello_at)
        .expect("requester receives hello");
    let confirmation_at = at + STEP_CONFIRMATION_MS;
    let grants = vec![ProfileName::Authentication.as_str().to_owned()];
    let requester_confirmation = requester
        .send_confirmation(grants.clone(), confirmation_at)
        .expect("requester sends confirmation");
    let custodian_confirmation = custodian
        .send_confirmation(grants, confirmation_at)
        .expect("custodian sends confirmation");
    custodian
        .receive_confirmation(requester_confirmation, confirmation_at)
        .expect("custodian receives confirmation");
    requester
        .receive_confirmation(custodian_confirmation, confirmation_at)
        .expect("requester receives confirmation");
}

#[test]
fn requester_refuses_a_bootstrap_over_an_unlisted_transport() {
    let custodian = custodian(&[TransportProfile::Ble]);
    let bytes = custodian
        .bootstrap_bytes(STARTED_AT_MS)
        .expect("custodian serves its offer");
    assert!(matches!(
        RappPairingBridge::from_bootstrap(
            bytes,
            TransportProfile::Stream.name().to_owned(),
            STARTED_AT_MS
        ),
        Err(RappBindingError::InvalidInput)
    ));
}

#[test]
fn only_the_custodian_serves_bootstrap_bytes() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let requester = requester(&custodian, TransportProfile::Stream, STARTED_AT_MS);
    assert!(matches!(
        requester.bootstrap_bytes(STARTED_AT_MS),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn the_offer_expires_after_its_lifetime() {
    let custodian = custodian(&[TransportProfile::Stream]);
    assert!(matches!(
        custodian.bootstrap_bytes(STARTED_AT_MS + crate::OFFER_TTL_MS),
        Err(RappBindingError::OfferExpired)
    ));
}

#[test]
fn cancellation_consumes_offer() {
    let custodian = custodian(&[TransportProfile::Stream]);
    custodian
        .cancel_pairing()
        .expect("active offer can be cancelled");
    assert!(matches!(
        custodian.bootstrap_bytes(STARTED_AT_MS + ONE_TICK_MS),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn cpace_kc2_bridge_3step_exchange_to_pair_records() {
    let at = STARTED_AT_MS;
    let (requester, custodian) = pair_into_confirmation(at);
    exchange_hello_and_confirmation(&requester, &custodian, at);

    let record_at = at + STEP_BUILD_RECORD_MS;
    let requester_record = requester
        .build_pair_record(record_at, record_at)
        .expect("requester builds its record");
    let custodian_record = custodian
        .build_pair_record(record_at, record_at)
        .expect("custodian builds its record");
    let requester_metadata = requester_record.metadata().expect("requester metadata");
    let custodian_metadata = custodian_record.metadata().expect("custodian metadata");
    assert_eq!(requester_metadata.pair_id, custodian_metadata.pair_id);
    assert!(!requester_metadata.storage_confirmed);
    assert!(!custodian_metadata.storage_confirmed);
    assert!(
        requester
            .activate_pairing(record_at)
            .expect("storage phase")
            .is_none()
    );

    let stored_at = at + STEP_STORED_MS;
    let requester_stored = requester
        .send_stored(stored_at)
        .expect("requester confirms storage");
    let custodian_stored = custodian
        .send_stored(stored_at)
        .expect("custodian confirms storage");
    custodian
        .receive_stored(requester_stored, stored_at)
        .expect("custodian verifies the requester's confirmation");
    requester
        .receive_stored(custodian_stored, stored_at)
        .expect("requester verifies the custodian's confirmation");
    let activate_at = at + STEP_ACTIVATE_MS;
    let requester_active = requester
        .activate_pairing(activate_at)
        .expect("exchange done")
        .expect("the confirmed record is returned");
    assert!(Arc::ptr_eq(&requester_active, &requester_record));
    assert!(
        requester_active
            .metadata()
            .expect("metadata")
            .storage_confirmed
    );
    assert!(
        custodian
            .activate_pairing(activate_at)
            .expect("exchange done")
            .expect("the custodian's record is returned")
            .metadata()
            .expect("metadata")
            .storage_confirmed
    );
    assert!(matches!(
        requester.activate_pairing(activate_at),
        Err(RappBindingError::WrongPhase)
    ));
    assert!(matches!(
        requester.send_stored(activate_at),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn a_pairing_the_peer_never_confirms_is_not_active() {
    let at = STARTED_AT_MS;
    let (requester, custodian) = pair_into_confirmation(at);
    exchange_hello_and_confirmation(&requester, &custodian, at);
    let record_at = at + STEP_BUILD_RECORD_MS;
    requester
        .build_pair_record(record_at, record_at)
        .expect("requester builds its record");
    requester
        .send_stored(at + STEP_STORED_MS)
        .expect("requester confirms storage");
    assert!(
        requester
            .activate_pairing(at + STEP_ACTIVATE_MS)
            .expect("still waiting")
            .is_none()
    );
    let confirmation_deadline = at + STEP_ENTER_CONFIRMATION_MS + POST_PAKE_CONFIRMATION_MS;
    assert!(matches!(
        requester.activate_pairing(confirmation_deadline),
        Err(RappBindingError::StorageUnconfirmed)
    ));
    assert!(matches!(
        requester.activate_pairing(confirmation_deadline + ONE_TICK_MS),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn the_handshake_deadline_replaces_the_offer_lifetime() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS + crate::OFFER_TTL_MS - NEAR_OFFER_EXPIRY_LEAD_MS;
    let (requester, verdict) = attempt_through_step2(&custodian, &Attempt::honest(at));
    verdict.expect("T_B verifies inside the offer lifetime");
    let handoff_at = at + STEP_CPACE_3_MS;
    let step3 = requester
        .write_cpace_frame(handoff_at)
        .expect("requester hands off to Noise");
    custodian
        .read_cpace_frame(step3, handoff_at)
        .expect("custodian hands off to Noise");
    // Past the offer lifetime, inside the 10 s handshake deadline.
    let delayed_at = at + PAST_OFFER_HANDSHAKE_MS;
    let msg1 = requester
        .write_handshake_frame(delayed_at)
        .expect("the ceremony survives the offer lifetime");
    custodian
        .read_handshake_frame(msg1, delayed_at)
        .expect("custodian reads message 1");
    assert!(matches!(
        custodian.write_handshake_frame(handoff_at + POST_PAKE_HANDSHAKE_MS),
        Err(RappBindingError::OfferExpired)
    ));
    assert!(matches!(
        custodian.write_handshake_frame(handoff_at),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn the_confirmation_deadline_destroys_candidate_trust() {
    let at = STARTED_AT_MS;
    let (requester, _custodian) = pair_into_confirmation(at);
    let entered_at = at + STEP_ENTER_CONFIRMATION_MS;
    requester
        .send_hello("desktop".into(), "macos".into(), entered_at + ONE_TICK_MS)
        .expect("hello inside the deadline");
    assert!(matches!(
        requester.send_confirmation(
            vec![ProfileName::Authentication.as_str().to_owned()],
            entered_at + POST_PAKE_CONFIRMATION_MS
        ),
        Err(RappBindingError::OfferExpired)
    ));
    assert!(matches!(
        requester.build_pair_record(at, at + STEP_HELLO_MS),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn a_failed_confirmation_step_destroys_candidate_trust() {
    let at = STARTED_AT_MS;
    let (requester, _custodian) = pair_into_confirmation(at);
    assert!(matches!(
        requester.receive_hello(
            vec![CORRUPT_HELLO_FILL; crate::NOISE_TAG_SIZE],
            at + STEP_HELLO_MS
        ),
        Err(RappBindingError::ProtocolFailure)
    ));
    assert!(matches!(
        requester.send_hello("desktop".into(), "macos".into(), at + STEP_CONFIRMATION_MS),
        Err(RappBindingError::WrongPhase)
    ));
}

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
    for attempt in 0..8 {
        let at = STARTED_AT_MS + attempt * NEXT_ATTEMPT_MS;
        let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(at));
        assert!(matches!(verdict, Err(RappBindingError::ProtocolFailure)));
        // The requester hangs up after T_B fails; the offer stays as it was.
        assert!(
            custodian
                .candidate_failed(at + 4)
                .expect("custodian classifies the lost candidate"),
            "attempt {attempt}"
        );
    }
    let later = STARTED_AT_MS + 8 * NEXT_ATTEMPT_MS;
    assert!(custodian.bootstrap_bytes(later).is_ok());
    let (requester, verdict) = attempt_through_step2(&custodian, &Attempt::honest(later));
    verdict.expect("T_B verifies after any number of wrong codes");
    let step3 = requester
        .write_cpace_frame(later + 4)
        .expect("requester writes step 3");
    custodian
        .read_cpace_frame(step3, later + 4)
        .expect("the right code consumes the offer");
}

#[test]
fn a_correct_code_on_the_second_attempt_succeeds() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(STARTED_AT_MS));
    assert!(verdict.is_err());
    assert!(
        custodian
            .candidate_failed(STARTED_AT_MS + 4)
            .expect("custodian keeps the offer")
    );
    let at = STARTED_AT_MS + NEXT_ATTEMPT_MS;
    let (right, verdict) = attempt_through_step2(&custodian, &Attempt::honest(at));
    verdict.expect("T_B verifies");
    let step3 = right
        .write_cpace_frame(at + 4)
        .expect("requester writes step 3");
    custodian
        .read_cpace_frame(step3, at + 4)
        .expect("the second attempt consumes the offer");
    assert!(matches!(
        custodian.bootstrap_bytes(at + 5),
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
        .write_cpace_frame(at + 4)
        .expect("requester writes step 3");
    if let Some(byte) = step3.last_mut() {
        *byte ^= 0x01;
    }
    assert!(matches!(
        custodian.read_cpace_frame(step3, at + 4),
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
        .write_cpace_frame(at + 4)
        .expect("requester writes step 3");
    assert!(matches!(
        custodian.read_cpace_frame(step3, at + 2 + CPACE_ATTEMPT_WINDOW_MS),
        Err(RappBindingError::ProtocolFailure)
    ));
    assert!(custodian.bootstrap_bytes(at + 10_000).is_ok());
}

#[test]
fn idle_connection_before_cpace_step1_expires_after_attempt_window() {
    const CPACE_SEED_BYTE: u8 = 0x44;
    const CPACE_SEED_LEN: usize = 64;
    const SHORT_SEED_LEN: usize = 32;
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS + 1;

    // Wrong-length randomness restores the offer instead of failing the bridge.
    assert!(matches!(
        custodian.begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![CPACE_SEED_BYTE; SHORT_SEED_LEN],
            at,
        ),
        Err(RappBindingError::InvalidInput)
    ));

    // An idle connection begins CPace and never sends step 1.
    custodian
        .begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![CPACE_SEED_BYTE; CPACE_SEED_LEN],
            at,
        )
        .expect("idle connection enters step-1 wait");
    // While live, a second peer is refused as busy (WrongPhase).
    assert!(matches!(
        custodian.begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![CPACE_SEED_BYTE; CPACE_SEED_LEN],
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
    for malformed in ["7KX4M", "7KX4M9Z", "7KX4MO", "7KX4M_"] {
        assert!(matches!(
            custodian.begin_cpace(
                STREAM_CANDIDATE_ID.into(),
                malformed.into(),
                vec![0x44; 64],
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
        .begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![0x44; 64],
            at,
        )
        .expect("a well-formed code begins");
}

#[test]
fn cpace_starts_inside_500_ms_are_rate_limited() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(STARTED_AT_MS));
    assert!(verdict.is_err());
    assert!(
        custodian
            .candidate_failed(STARTED_AT_MS + 4)
            .expect("offer kept")
    );
    assert!(matches!(
        custodian.begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![0x44; 64],
            STARTED_AT_MS + 1 + PRE_AUTHENTICATION_SPACING_MS - 1
        ),
        Err(RappBindingError::RateLimited)
    ));
    custodian
        .begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![0x44; 64],
            STARTED_AT_MS + 1 + PRE_AUTHENTICATION_SPACING_MS,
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
        .write_cpace_frame(STARTED_AT_MS + 4)
        .expect("requester writes step 3");
    if let Some(byte) = step3.last_mut() {
        *byte ^= 0x01;
    }
    assert!(matches!(
        custodian.read_cpace_frame(step3, STARTED_AT_MS + 4),
        Err(RappBindingError::ProtocolFailure)
    ));
}

/// A second phone in pairing mode, showing a code of its own.
fn other_custodian() -> Arc<RappPairingBridge> {
    let counts = rapp_random_byte_counts();
    RappPairingBridge::create_custodian_offer(
        vec![0x12; usize::try_from(counts.offer_id).expect("offer id size fits usize")],
        vec![ProfileName::Authentication.as_str().to_owned()],
        vec![TransportProfile::Stream.name().to_owned()],
        STARTED_AT_MS,
    )
    .expect("custodian offer is valid")
}

/// Runs CPace through T_B with the code the user typed against the code
/// the custodian shows.
fn try_code(
    requester: &RappPairingBridge,
    custodian: &RappPairingBridge,
    shown: &str,
    at: u64,
) -> Result<(), RappBindingError> {
    requester
        .begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![0x33; 64],
            at + 1,
        )
        .expect("requester begins cpace");
    custodian
        .begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            shown.into(),
            vec![0x44; 64],
            at + 1,
        )
        .expect("custodian begins cpace");
    exchange_through_step2(requester, custodian, at)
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
            .candidate_failed(STARTED_AT_MS + 4)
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

/// The wait a custodian's bootstrap answer asks for, or `None` when it
/// serves its offer.
fn bootstrap_wait(custodian: &RappPairingBridge, at: u64) -> Option<u64> {
    let bytes = custodian.bootstrap_bytes(at).expect("the offer is live");
    match RappPairingBridge::from_bootstrap(
        bytes.clone(),
        TransportProfile::Stream.name().to_owned(),
        at,
    ) {
        Ok(_) => None,
        Err(RappBindingError::CustodianBusy) => {
            Some(rapp_pairing_busy_retry_after_ms(bytes).expect("a busy answer"))
        }
        Err(other) => panic!("the bootstrap decodes, got {other:?}"),
    }
}

#[test]
fn an_active_attempt_answers_busy_with_its_remaining_time() {
    let custodian = custodian(&[TransportProfile::Stream]);
    let at = STARTED_AT_MS;
    let (_, verdict) = attempt_through_step2(&custodian, &Attempt::honest(at));
    verdict.expect("T_B verifies");
    // The attempt was admitted at `at + 2`; its deadline is the window
    // later, and the spacing from `at + 1` has passed by then.
    let later = at + 2 + PRE_AUTHENTICATION_SPACING_MS;
    assert_eq!(
        bootstrap_wait(&custodian, later),
        Some(CPACE_ATTEMPT_WINDOW_MS - PRE_AUTHENTICATION_SPACING_MS)
    );
    assert_eq!(
        bootstrap_wait(&custodian, at + 3),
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
    assert!(custodian.candidate_failed(at + 4).expect("offer kept"));
    // CPace began at `at + 1`; the spacing ends 500 ms later.
    assert_eq!(
        bootstrap_wait(&custodian, at + 101),
        Some(PRE_AUTHENTICATION_SPACING_MS - 100)
    );
    assert_eq!(
        bootstrap_wait(&custodian, at + 1 + PRE_AUTHENTICATION_SPACING_MS),
        None
    );
}

#[test]
fn a_wrong_code_never_makes_the_custodian_busy_once_its_attempt_ended() {
    let custodian = custodian(&[TransportProfile::Stream]);
    for attempt in 0..8 {
        let at = STARTED_AT_MS + attempt * NEXT_ATTEMPT_MS;
        assert_eq!(bootstrap_wait(&custodian, at), None, "attempt {attempt}");
        let (_, verdict) = attempt_through_step2(&custodian, &Attempt::wrong_code(at));
        assert!(verdict.is_err());
        assert!(custodian.candidate_failed(at + 4).expect("offer kept"));
    }
    assert_eq!(
        bootstrap_wait(&custodian, STARTED_AT_MS + 8 * NEXT_ATTEMPT_MS),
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
            vec![0x55; 64],
            at + 4,
        )
        .expect("the second requester begins cpace");
    assert!(matches!(
        custodian.begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            vec![0x44; 64],
            at + 4
        ),
        Err(RappBindingError::WrongPhase)
    ));
    let busy = custodian.busy_bytes(at + 4, 0).expect("the offer is live");
    assert_eq!(
        rapp_pairing_busy_retry_after_ms(busy.clone()).expect("a busy answer"),
        CPACE_ATTEMPT_WINDOW_MS - 2
    );
    second.write_cpace_frame(at + 4).expect("step 1");
    assert!(matches!(
        second.read_cpace_frame(busy, at + 5),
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
    let at = STARTED_AT_MS + 3;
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
        candidates.next_endpoint(at + 4).expect("none open"),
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
    let step1 = first.write_cpace_frame(at + 2).expect("step 1");
    phone
        .read_cpace_frame(step1, at + 2)
        .expect("step 1 admitted");
    let mut step2 = phone.write_cpace_frame(at + 3).expect("step 2");
    if let Some(byte) = step2.last_mut() {
        *byte ^= 0x01;
    }
    assert!(matches!(
        first.read_cpace_frame(step2, at + 3),
        Err(RappBindingError::ProtocolFailure)
    ));
    assert_eq!(candidates.closed().expect("open"), RappNextCandidate::Try);
    assert_eq!(
        candidates.next_endpoint(at + 4).expect("none open"),
        RappNextEndpoint::Open {
            endpoint: "ble".into()
        },
        "the refused endpoint is not deferred"
    );
    assert!(phone.candidate_failed(at + 4).expect("offer kept"));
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
