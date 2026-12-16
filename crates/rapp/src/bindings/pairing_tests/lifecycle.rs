// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use super::super::RappBindingError;
use super::super::pairing::RappPairingBridge;
use super::{
    Attempt, STARTED_AT_MS, STEP_CONFIRMATION_MS, STEP_CPACE_3_MS, STEP_ENTER_CONFIRMATION_MS,
    STEP_HELLO_MS, attempt_through_step2, custodian, exchange_hello_and_confirmation,
    pair_into_confirmation, requester,
};
use crate::{POST_PAKE_CONFIRMATION_MS, POST_PAKE_HANDSHAKE_MS, ProfileName, TransportProfile};

const CORRUPT_HELLO_FILL: u8 = 0x00;
const STEP_BUILD_RECORD_MS: u64 = 12;
const STEP_STORED_MS: u64 = 13;
const STEP_ACTIVATE_MS: u64 = 14;
const ONE_TICK_MS: u64 = 1;
const NEAR_OFFER_EXPIRY_LEAD_MS: u64 = 10;
const PAST_OFFER_HANDSHAKE_MS: u64 = 1_000;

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
