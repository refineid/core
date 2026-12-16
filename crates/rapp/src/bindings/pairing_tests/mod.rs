// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

mod candidates_and_busy;
mod lifecycle;
mod rate_limiting;

use std::sync::Arc;

use super::pairing::RappPairingBridge;
use super::{RappBindingError, rapp_pairing_busy_retry_after_ms, rapp_random_byte_counts};
use crate::{CPACE_RANDOM_SIZE, ProfileName, STREAM_CANDIDATE_ID, TransportProfile};

const STARTED_AT_MS: u64 = 1_000;
const PAIRING_CODE: &str = "7KX4M9";
const WRONG_CODE: &str = "7KX4M8";
/// Spacing between attempts, beyond the §3.3 item 6 rate limit.
const NEXT_ATTEMPT_MS: u64 = 1_000;
const OFFER_ID_FILL_BYTE: u8 = 0x11;
const OTHER_OFFER_ID_FILL_BYTE: u8 = 0x12;
const WRONG_CODE_ATTEMPT_COUNT: u64 = 8;
const SINGLE_BIT_FLIP_MASK: u8 = 0x01;
const AFTER_STEP_3_OFFSET_MS: u64 = 5;

const REQUESTER_CPACE_RANDOM_FILL: u8 = 0x33;
const CUSTODIAN_CPACE_RANDOM_FILL: u8 = 0x44;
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

fn custodian(transports: &[TransportProfile]) -> Arc<RappPairingBridge> {
    let counts = rapp_random_byte_counts();
    RappPairingBridge::create_custodian_offer(
        vec![
            OFFER_ID_FILL_BYTE;
            usize::try_from(counts.offer_id).expect("offer id size fits usize")
        ],
        vec![ProfileName::Authentication.as_str().to_owned()],
        transports
            .iter()
            .map(|profile| profile.name().to_owned())
            .collect(),
        STARTED_AT_MS,
    )
    .expect("custodian offer is valid")
}

/// A second phone in pairing mode, showing a code of its own.
fn other_custodian() -> Arc<RappPairingBridge> {
    let counts = rapp_random_byte_counts();
    RappPairingBridge::create_custodian_offer(
        vec![
            OTHER_OFFER_ID_FILL_BYTE;
            usize::try_from(counts.offer_id).expect("offer id size fits usize")
        ],
        vec![ProfileName::Authentication.as_str().to_owned()],
        vec![TransportProfile::Stream.name().to_owned()],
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

fn cpace_seed(fill: u8) -> Vec<u8> {
    vec![fill; CPACE_RANDOM_SIZE]
}

fn begin_both(requester: &RappPairingBridge, custodian: &RappPairingBridge, attempt: &Attempt) {
    requester
        .begin_cpace(
            attempt.requester_candidate.into(),
            attempt.requester_code.into(),
            cpace_seed(REQUESTER_CPACE_RANDOM_FILL),
            attempt.at + STEP_BEGIN_CPACE_MS,
        )
        .expect("requester begins cpace");
    custodian
        .begin_cpace(
            attempt.custodian_candidate.into(),
            PAIRING_CODE.into(),
            cpace_seed(CUSTODIAN_CPACE_RANDOM_FILL),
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

/// Runs CPace through T_B with the code the user typed against the code
/// the custodian shows.
fn try_code(
    requester: &RappPairingBridge,
    custodian: &RappPairingBridge,
    shown: &str,
    at: u64,
) -> Result<(), RappBindingError> {
    let req_seed = cpace_seed(REQUESTER_CPACE_RANDOM_FILL);
    let cus_seed = cpace_seed(CUSTODIAN_CPACE_RANDOM_FILL);
    requester
        .begin_cpace(
            STREAM_CANDIDATE_ID.into(),
            PAIRING_CODE.into(),
            req_seed,
            at + 1,
        )
        .expect("requester begins cpace");
    custodian
        .begin_cpace(STREAM_CANDIDATE_ID.into(), shown.into(), cus_seed, at + 1)
        .expect("custodian begins cpace");
    exchange_through_step2(requester, custodian, at)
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
        Ok(_) => Ok(None),
        Err(RappBindingError::CustodianBusy) => Ok(Some(
            rapp_pairing_busy_retry_after_ms(bytes).expect("a busy answer"),
        )),
        Err(other) => Err(other),
    }
    .expect("the bootstrap decodes")
}
