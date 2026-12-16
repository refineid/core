// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Multi-candidate pairing discovery, refusal fallback, and busy retry tests.

use std::collections::VecDeque;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use refineid_rapp::{
    BinaryFrame, CPACE_ATTEMPT_WINDOW_MS, CpaceKc2Responder, OFFER_ID_SIZE, OfferId,
    PAIRING_BUSY_RETRY_AFTER_MIN_MS, PAIRING_CANDIDATES_MAX, PairingBusy, PairingCode,
    PairingOffer, PairingState,
};
use refineid_rapp_requester::engine::{
    PairingCandidateSource, PairingConnection, PairingSearchError,
};
use refineid_rapp_requester::store::PairingStore;
use refineid_rapp_requester::transport::{FrameTransport, MemoryTransport, TransportError};

use crate::harness::{
    CANDIDATE, CUSTODIAN_ENTROPY, CUSTODIAN_NAME, DEADLINE, OTHER_CODE, SHOWN_CODE,
    StorageConfirmation, custodian_offer, custodian_offer_with, fail, proxy_pair,
    proxy_pair_serving, test_requester,
};

/// The offer one custodian serves on each endpoint it is found on.
const SHARED_OFFER_ID: [u8; OFFER_ID_SIZE] = *b"synthetic offer of one custodian";
/// The endpoint of the second scripted custodian a search finds.
const SECOND_ENDPOINT: usize = 1;
/// How long a scripted custodian waits for the requester while it tries
/// another custodian first: longer than the attempt deadline.
const OUTLASTS_ATTEMPT: Duration = Duration::from_secs(10);
/// The wait a busy scripted custodian asks for when a test measures it.
const BUSY_WAIT_MS: u64 = 300;

/// What a scripted custodian does on its half of one pairing connection.
type CustodianScript = Box<dyn FnOnce(MemoryTransport) + Send>;

/// Custodians in pairing mode at scripted endpoints, all found in the
/// first discovery round: endpoint `n` serves its scripted connections in
/// turn, one per opening.
struct ScriptedCustodians {
    connections: Vec<VecDeque<MemoryTransport>>,
    discovered: bool,
    /// The endpoints opened, in the order opened.
    opened: Vec<usize>,
}

impl PairingCandidateSource for ScriptedCustodians {
    type Endpoint = usize;
    type Transport = MemoryTransport;

    fn discover(&mut self) -> Option<Vec<usize>> {
        (!std::mem::replace(&mut self.discovered, true))
            .then(|| (0..self.connections.len()).collect())
    }

    fn open(&mut self, endpoint: &usize) -> Option<PairingConnection<MemoryTransport>> {
        let transport = self.connections.get_mut(*endpoint)?.pop_front()?;
        self.opened.push(*endpoint);
        PairingConnection::read(transport).ok()
    }
}

/// One scripted endpoint per script, each custodian on its own thread.
fn scripted(scripts: Vec<CustodianScript>) -> (ScriptedCustodians, Vec<JoinHandle<()>>) {
    scripted_openings(scripts.into_iter().map(|script| vec![script]).collect())
}

/// One scripted endpoint per list, serving one connection per script in
/// the list, each on its own thread.
fn scripted_openings(
    endpoints: Vec<Vec<CustodianScript>>,
) -> (ScriptedCustodians, Vec<JoinHandle<()>>) {
    let mut connections = Vec::new();
    let mut custodians = Vec::new();
    for scripts in endpoints {
        let mut openings = VecDeque::new();
        for script in scripts {
            let (requester_side, custodian_side) = MemoryTransport::pair(CANDIDATE, DEADLINE);
            openings.push_back(requester_side);
            custodians.push(std::thread::spawn(move || script(custodian_side)));
        }
        connections.push(openings);
    }
    let source = ScriptedCustodians {
        connections,
        discovered: false,
        opened: Vec::new(),
    };
    (source, custodians)
}

fn join(custodians: Vec<JoinHandle<()>>) {
    for custodian in custodians {
        custodian.join().expect("loopback fixture");
    }
}

/// A custodian showing `shown_code` and serving `offer`: it answers `CPace`
/// step 1, and the requester, refusing its `T_B`, closes the connection.
fn refusing_custodian(
    mut transport: MemoryTransport,
    (offer, bootstrap, context): (PairingOffer, Vec<u8>, Vec<u8>),
    shown_code: &str,
) {
    transport.send_frame(&bootstrap).expect("loopback fixture");
    let step_one = BinaryFrame::reconstruct(transport.receive_frame().expect("loopback fixture"))
        .expect("loopback fixture");
    let (step_two, _waiting) = CpaceKc2Responder::process_step1_frame(
        &PairingCode::parse(shown_code).expect("loopback fixture"),
        &context,
        &offer.offer_id,
        &step_one,
        &CUSTODIAN_ENTROPY,
    )
    .expect("loopback fixture");
    transport
        .send_frame(step_two.as_bytes())
        .expect("loopback fixture");
    assert_eq!(transport.receive_frame(), Err(TransportError::Eof));
}

/// A custodian showing another code, as a script.
fn refusing() -> CustodianScript {
    Box::new(|transport| refusing_custodian(transport, custodian_offer(), OTHER_CODE))
}

/// The custodian showing the code, as a script that waits out the tries
/// of the custodians before it.
fn accepting() -> CustodianScript {
    Box::new(|mut transport| {
        transport
            .set_receive_deadline(OUTLASTS_ATTEMPT)
            .expect("loopback fixture");
        proxy_pair(transport, SHOWN_CODE);
    })
}

/// A custodian serving `bootstrap` whose connection the requester closes
/// without sending `CPace` step 1.
fn untried_custodian(mut transport: MemoryTransport, bootstrap: &[u8]) {
    transport.send_frame(bootstrap).expect("loopback fixture");
    assert_eq!(transport.receive_frame(), Err(TransportError::Eof));
}

/// A custodian that cannot admit an attempt: it answers `pairing-busy`
/// asking for `wait_ms` at bootstrap and closes (section 4.2, "Busy
/// Refusal" item 1).
fn busy_for(wait_ms: u64) -> CustodianScript {
    Box::new(move |mut transport| {
        let busy = PairingBusy::new(wait_ms)
            .expect("loopback fixture")
            .to_cbor()
            .expect("loopback fixture");
        transport.send_frame(&busy).expect("loopback fixture");
    })
}

/// A custodian that served `offer` and can no longer admit the attempt
/// when step 1 arrives: it answers `pairing-busy` in place of step 2 and
/// closes (section 4.2, "Busy Refusal" item 2).
fn busy_after_step_one(offer: (PairingOffer, Vec<u8>, Vec<u8>)) -> CustodianScript {
    Box::new(move |mut transport| {
        let (_offer, bootstrap, _context) = offer;
        transport.send_frame(&bootstrap).expect("loopback fixture");
        assert!(transport.receive_frame().is_ok());
        let busy = PairingBusy::new(PAIRING_BUSY_RETRY_AFTER_MIN_MS)
            .expect("loopback fixture")
            .to_cbor()
            .expect("loopback fixture");
        transport.send_frame(&busy).expect("loopback fixture");
    })
}

/// A custodian connection the requester never opens: it sees the
/// connection close unanswered.
fn accepting_never_reached() -> CustodianScript {
    Box::new(|mut transport| {
        transport
            .set_receive_deadline(OUTLASTS_ATTEMPT)
            .expect("loopback fixture");
        assert_eq!(transport.receive_frame(), Err(TransportError::Eof));
    })
}

#[test]
fn a_refusal_moves_on_to_the_phone_that_shows_the_code() {
    let mut requester = test_requester();
    let (mut custodians, threads) = scripted(vec![refusing(), accepting()]);
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |peer, requested| {
        assert_eq!(peer.display_name.as_str(), CUSTODIAN_NAME);
        Some(requested.to_vec())
    });
    join(threads);
    let (pair_id, endpoint) = outcome.expect("loopback fixture");
    assert_eq!(endpoint, SECOND_ENDPOINT);
    assert_eq!(
        requester
            .store()
            .get(pair_id)
            .expect("loopback fixture")
            .state(),
        PairingState::PairedDisconnected
    );
}

#[test]
fn the_code_is_not_accepted_only_after_every_phone_refused_it() {
    let mut requester = test_requester();
    let (mut custodians, threads) = scripted(vec![refusing(), refusing()]);
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |_, _| {
        fail("no phone showing another code reaches confirmation")
    });
    join(threads);
    assert_eq!(outcome, Err(PairingSearchError::NotAccepted));
    assert_eq!(custodians.opened.len(), custodians.connections.len());
    assert_eq!(
        PairingSearchError::NotAccepted.to_string(),
        "the code was not accepted"
    );
    assert!(requester.store().pair_ids().is_empty());
}

#[test]
fn a_phone_found_on_two_endpoints_receives_one_guess() {
    let mut requester = test_requester();
    let offer = custodian_offer_with(OfferId::from_array(SHARED_OFFER_ID));
    let bootstrap = offer.1.clone();
    let (mut custodians, threads) = scripted(vec![
        Box::new(move |transport| refusing_custodian(transport, offer, OTHER_CODE)),
        Box::new(move |transport| untried_custodian(transport, &bootstrap)),
    ]);
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |_, _| {
        fail("a refused phone never reaches confirmation")
    });
    join(threads);
    assert_eq!(outcome, Err(PairingSearchError::NotAccepted));
}

#[test]
fn a_phone_silent_past_the_attempt_deadline_is_passed_over() {
    let mut requester = test_requester();
    let silent: CustodianScript = Box::new(|mut transport| {
        let (_offer, bootstrap, _context) = custodian_offer();
        transport
            .set_receive_deadline(OUTLASTS_ATTEMPT)
            .expect("loopback fixture");
        transport.send_frame(&bootstrap).expect("loopback fixture");
        assert!(transport.receive_frame().is_ok());
        assert_eq!(transport.receive_frame(), Err(TransportError::Eof));
    });
    let (mut custodians, threads) = scripted(vec![silent, accepting()]);
    let started = Instant::now();
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |_, requested| {
        Some(requested.to_vec())
    });
    join(threads);
    assert_eq!(outcome.map(|(_, endpoint)| endpoint), Ok(SECOND_ENDPOINT));
    assert!(started.elapsed() >= Duration::from_millis(CPACE_ATTEMPT_WINDOW_MS));
}

#[test]
fn a_search_opens_at_most_the_limit_of_connections() {
    let mut requester = test_requester();
    let mut scripts: Vec<CustodianScript> =
        (0..PAIRING_CANDIDATES_MAX).map(|_| refusing()).collect();
    scripts.push(Box::new(drop));
    let (mut custodians, threads) = scripted(scripts);
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |_, _| {
        fail("no phone showing another code reaches confirmation")
    });
    join(threads);
    assert_eq!(outcome, Err(PairingSearchError::NotAccepted));
    assert_eq!(custodians.opened.len(), PAIRING_CANDIDATES_MAX);
}

#[test]
fn a_search_that_tried_no_phone_finds_none_in_pairing_mode() {
    let mut requester = test_requester();
    let (mut nobody, _) = scripted(Vec::new());
    assert_eq!(
        requester.pair_with_code(SHOWN_CODE, &mut nobody, |_, _| None),
        Err(PairingSearchError::NoneInPairingMode)
    );
    let (mut offerless, threads) = scripted(vec![Box::new(drop)]);
    assert_eq!(
        requester.pair_with_code(SHOWN_CODE, &mut offerless, |_, _| None),
        Err(PairingSearchError::NoneInPairingMode)
    );
    join(threads);
    assert_eq!(
        PairingSearchError::NoneInPairingMode.to_string(),
        "no phone in pairing mode was found"
    );
}

#[test]
fn a_busy_phone_is_opened_again_after_the_phones_waiting() {
    let mut requester = test_requester();
    let (mut custodians, threads) = scripted_openings(vec![
        vec![busy_for(PAIRING_BUSY_RETRY_AFTER_MIN_MS), accepting()],
        vec![refusing()],
    ]);
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |_, requested| {
        Some(requested.to_vec())
    });
    join(threads);
    assert_eq!(outcome.map(|(_, endpoint)| endpoint), Ok(0));
    assert_eq!(custodians.opened, [0, SECOND_ENDPOINT, 0]);
}

#[test]
fn a_busy_phone_is_opened_again_no_sooner_than_its_wait() {
    let mut requester = test_requester();
    let (mut custodians, threads) =
        scripted_openings(vec![vec![busy_for(BUSY_WAIT_MS), accepting()]]);
    let started = Instant::now();
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |_, requested| {
        Some(requested.to_vec())
    });
    join(threads);
    assert_eq!(outcome.map(|(_, endpoint)| endpoint), Ok(0));
    assert_eq!(custodians.opened, [0, 0]);
    assert!(started.elapsed() >= Duration::from_millis(BUSY_WAIT_MS));
}

#[test]
fn a_phone_busy_in_place_of_step_two_keeps_its_guess() {
    let mut requester = test_requester();
    let offer = custodian_offer_with(OfferId::from_array(SHARED_OFFER_ID));
    let served = offer.clone();
    let (mut custodians, threads) = scripted_openings(vec![vec![
        busy_after_step_one(offer),
        Box::new(move |mut transport| {
            transport
                .set_receive_deadline(OUTLASTS_ATTEMPT)
                .expect("loopback fixture");
            proxy_pair_serving(
                transport,
                SHOWN_CODE,
                CUSTODIAN_NAME,
                StorageConfirmation::Confirmed,
                served,
            )
            .expect("loopback fixture");
        }),
    ]]);
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |_, requested| {
        Some(requested.to_vec())
    });
    join(threads);
    assert_eq!(outcome.map(|(_, endpoint)| endpoint), Ok(0));
    assert_eq!(custodians.opened, [0, 0]);
}

#[test]
fn a_phone_busy_at_the_limit_has_not_accepted_the_code() {
    let mut requester = test_requester();
    let mut openings: Vec<CustodianScript> = (0..PAIRING_CANDIDATES_MAX)
        .map(|_| busy_for(PAIRING_BUSY_RETRY_AFTER_MIN_MS))
        .collect();
    openings.push(accepting_never_reached());
    let (mut custodians, threads) = scripted_openings(vec![openings]);
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |_, _| {
        fail("a busy phone never reaches confirmation")
    });
    drop(custodians.connections);
    join(threads);
    assert_eq!(outcome, Err(PairingSearchError::NotAccepted));
    assert_eq!(custodians.opened.len(), PAIRING_CANDIDATES_MAX);
}

#[test]
fn a_search_that_saw_a_busy_answer_and_tried_no_phone_is_not_accepted() {
    let mut requester = test_requester();
    let (mut custodians, threads) = scripted_openings(vec![vec![
        busy_for(PAIRING_BUSY_RETRY_AFTER_MIN_MS),
        Box::new(drop),
    ]]);
    let outcome = requester.pair_with_code(SHOWN_CODE, &mut custodians, |_, _| {
        fail("no phone was tried")
    });
    join(threads);
    assert_eq!(outcome, Err(PairingSearchError::NotAccepted));
    assert_eq!(custodians.opened, [0, 0]);
}
