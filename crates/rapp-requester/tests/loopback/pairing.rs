// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Code pairing ceremony, storage confirmation, and offer validation tests.

use std::thread::JoinHandle;
use std::time::Duration;

use refineid_rapp::{
    BinaryFrame, BootstrapAnswer, CpaceKc2Responder, OFFER_ID_SIZE, OfferId,
    PAIRING_BUSY_RETRY_AFTER_MIN_MS, PairRecord, PairingBusy, PairingCode, PairingOffer,
    PairingState, ProfileName, TransportProfile,
};
use refineid_rapp_requester::engine::{
    OpenedConnection, PairingCandidateSource, PairingConnection, PairingError, PairingSearchError,
    Requester, RequesterConfig, SessionError,
};
use refineid_rapp_requester::store::PairingStore;
use refineid_rapp_requester::transport::{FrameTransport, MemoryTransport, TransportError};

use crate::harness::{
    CANDIDATE, CUSTODIAN_ENTROPY, CUSTODIAN_NAME, DEADLINE, HaltingStore, OTHER_CODE, SHOWN_CODE,
    StorageConfirmation, WORKSTATION_NAME, custodian_offer, fail, name, paired,
    proxy_pair_confirming, proxy_pair_serving, test_requester,
};

/// The name a phone introduces itself with when its system hands the app
/// only the device type.
const DEVICE_TYPE_NAME: &str = "iPhone";

#[test]
fn pairing_stores_matching_records_on_both_sides() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, _proxy) = paired(&mut requester, &granted);
    let record = requester.store().get(pair_id).expect("loopback fixture");
    assert_eq!(record.pairing().profiles(), granted);
    assert_eq!(record.state(), PairingState::PairedDisconnected);
    assert_eq!(record.peer_display_name().as_str(), CUSTODIAN_NAME);
}

#[test]
fn a_phone_is_listed_under_the_name_it_gave_inside_the_pairing_channel() {
    let mut requester = test_requester();
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    // The phone's system hands its app only the device type, so that is
    // the name its `pairing.hello` carries.
    let proxy = std::thread::spawn(move || {
        proxy_pair_confirming(
            proxy_transport,
            SHOWN_CODE,
            DEVICE_TYPE_NAME,
            StorageConfirmation::Confirmed,
        )
    });
    let (pair_id, ()) = requester
        .pair_with_code(
            SHOWN_CODE,
            &mut OpenedConnection::new(requester_transport),
            |peer, requested| {
                assert_eq!(peer.display_name.as_str(), DEVICE_TYPE_NAME);
                Some(requested.to_vec())
            },
        )
        .expect("loopback fixture");
    proxy
        .join()
        .expect("loopback fixture")
        .expect("loopback fixture");
    // The listed name is the one from the authenticated exchange alone;
    // nothing a discovery record names stands in for it.
    let stored = requester.store().get(pair_id).expect("loopback fixture");
    assert_eq!(stored.pair_id(), pair_id);
    assert_eq!(stored.peer_display_name().as_str(), DEVICE_TYPE_NAME);
}

#[test]
fn a_custodian_that_never_confirms_its_storage_leaves_no_record() {
    let mut requester = test_requester();
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || {
        proxy_pair_confirming(
            proxy_transport,
            SHOWN_CODE,
            CUSTODIAN_NAME,
            StorageConfirmation::Silent,
        )
    });
    let outcome = requester.pair_with_code(
        SHOWN_CODE,
        &mut OpenedConnection::new(requester_transport),
        |_, requested| Some(requested.to_vec()),
    );
    assert!(proxy.join().expect("loopback fixture").is_none());
    assert_eq!(
        outcome,
        Err(PairingSearchError::Ceremony(
            PairingError::StorageUnconfirmed
        ))
    );
    // Section 4.3 item 4: the record stored here is revoked, its key
    // destroyed at once.
    assert!(requester.store().pair_ids().is_empty());
}

#[test]
fn an_unconfirmed_record_found_at_start_up_is_revoked() {
    let mut requester = Requester::new(
        RequesterConfig {
            display_name: name(WORKSTATION_NAME),
            platform: "Linux".into(),
        },
        HaltingStore::default(),
    );
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || {
        proxy_pair_confirming(
            proxy_transport,
            SHOWN_CODE,
            CUSTODIAN_NAME,
            StorageConfirmation::Silent,
        )
    });
    // The computer stops after storing its record, before the record of a
    // pairing the phone never confirmed could go: it stays unconfirmed.
    requester.store_mut().halted = true;
    let outcome = requester.pair_with_code(
        SHOWN_CODE,
        &mut OpenedConnection::new(requester_transport),
        |_, requested| Some(requested.to_vec()),
    );
    assert!(proxy.join().expect("loopback fixture").is_none());
    assert_eq!(
        outcome,
        Err(PairingSearchError::Ceremony(
            PairingError::StorageUnconfirmed
        ))
    );
    let pair_ids = requester.store().pair_ids();
    let [pair_id] = pair_ids.as_slice() else {
        fail("one unconfirmed record");
    };
    assert_eq!(
        requester
            .store()
            .get(*pair_id)
            .expect("loopback fixture")
            .state(),
        PairingState::StorageConfirming
    );
    let (unused, _other) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    assert!(matches!(
        requester.connect(*pair_id, unused),
        Err(SessionError::NotPaired(PairingState::StorageConfirming))
    ));
    // At the next start, section 4.3 item 4 revokes it.
    requester.store_mut().halted = false;
    assert_eq!(requester.revoke_unconfirmed_pairings(), 1);
    assert!(requester.store().pair_ids().is_empty());
}

#[test]
fn a_mistyped_code_fails_at_the_custodian_tag_and_stores_nothing() {
    let mut requester = test_requester();
    let (requester_transport, mut proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || {
        let (offer, bootstrap, context) = custodian_offer();
        proxy_transport
            .send_frame(&bootstrap)
            .expect("loopback fixture");
        let step_one =
            BinaryFrame::reconstruct(proxy_transport.receive_frame().expect("loopback fixture"))
                .expect("loopback fixture");
        let (step_two, _waiting) = CpaceKc2Responder::process_step1_frame(
            &PairingCode::parse(SHOWN_CODE).expect("loopback fixture"),
            &context,
            &offer.offer_id,
            &step_one,
            &CUSTODIAN_ENTROPY,
        )
        .expect("loopback fixture");
        proxy_transport
            .send_frame(step_two.as_bytes())
            .expect("loopback fixture");
        // The requester refuses T_B and never answers with T_A.
        assert!(proxy_transport.receive_frame().is_err());
    });
    let outcome = requester.pair_with_code(
        OTHER_CODE,
        &mut OpenedConnection::new(requester_transport),
        |_, _| fail("an unauthenticated attempt must never reach confirmation"),
    );
    proxy.join().expect("loopback fixture");
    assert_eq!(outcome, Err(PairingSearchError::NotAccepted));
    assert!(requester.store().pair_ids().is_empty());
}

#[test]
fn an_incompatible_phone_suggests_an_update_without_trying_a_code() {
    use refineid_rapp::{
        WIRE_VERSION, WireValue, decode_deterministic_cbor, encode_deterministic_cbor,
    };

    let mut requester = test_requester();
    let (requester_transport, mut proxy) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let (offer, _, _) = custodian_offer();
    let bytes = offer.to_cbor().expect("offer");
    let WireValue::Map(mut map) = decode_deterministic_cbor(&bytes).expect("map") else {
        fail("offer map");
    };
    let (year, month, day) = WIRE_VERSION;
    let version =
        [year, month, day.saturating_sub(1)].map(|part| WireValue::Unsigned(u64::from(part)));
    map.insert("version".to_owned(), WireValue::Array(version.to_vec()));
    let frame = encode_deterministic_cbor(&WireValue::Map(map)).expect("versioned offer");
    proxy.send_frame(&frame).expect("bootstrap");
    let outcome = requester.pair_with_code(
        SHOWN_CODE,
        &mut OpenedConnection::new(requester_transport),
        |_, _| fail("mismatched version reached confirmation"),
    );
    assert_eq!(outcome, Err(PairingSearchError::VersionMismatch));
    assert!(proxy.receive_frame().is_err());
    assert!(requester.store().pair_ids().is_empty());
}

#[test]
fn an_offer_without_the_connection_transport_is_refused_before_cpace() {
    let mut requester = test_requester();
    let (requester_transport, mut proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || {
        let mut offer_id = [0_u8; OFFER_ID_SIZE];
        getrandom::fill(&mut offer_id).expect("loopback fixture");
        let ble_only = PairingOffer::create(
            OfferId::from_array(offer_id),
            vec![ProfileName::Authentication],
            &[TransportProfile::Ble],
        )
        .expect("loopback fixture");
        proxy_transport
            .send_frame(&ble_only.to_cbor().expect("loopback fixture"))
            .expect("loopback fixture");
        // The requester refuses the offer and never sends Y_A.
        assert!(proxy_transport.receive_frame().is_err());
    });
    let outcome = requester.pair_with_code(
        SHOWN_CODE,
        &mut OpenedConnection::new(requester_transport),
        |_, _| fail("a refused offer must never reach confirmation"),
    );
    proxy.join().expect("loopback fixture");
    // A custodian whose offer is refused is not tried (section 4.2, "Trying
    // Each Custodian in Pairing Mode" item 2).
    assert_eq!(outcome, Err(PairingSearchError::NoneInPairingMode));
    assert!(requester.store().pair_ids().is_empty());
}

#[test]
fn input_that_is_not_a_code_never_touches_the_transport() {
    let mut requester = test_requester();
    let (requester_transport, mut proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let outcome = requester.pair_with_code(
        "7KX4MU",
        &mut OpenedConnection::new(requester_transport),
        |_, _| None,
    );
    assert_eq!(outcome, Err(PairingSearchError::InvalidCode));
    assert!(proxy_transport.receive_frame().is_err());
}

#[test]
fn a_step_one_refusal_re_reads_bootstrap_and_retries_after_busy() {
    /// A transport that rejects the first `send_frame` with
    /// [`TransportError::Refused`] (modeling BLE ATT Application Error on
    /// CPace step 1), then stays open so the caller can re-read bootstrap.
    struct RefusingFirstSend {
        inner: MemoryTransport,
        refuse_next_send: bool,
    }

    impl FrameTransport for RefusingFirstSend {
        fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
            if self.refuse_next_send {
                self.refuse_next_send = false;
                return Err(TransportError::Refused);
            }
            self.inner.send_frame(frame)
        }

        fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
            self.inner.receive_frame()
        }

        fn set_receive_deadline(&mut self, deadline: Duration) -> Result<Duration, TransportError> {
            self.inner.set_receive_deadline(deadline)
        }

        fn profile(&self) -> &str {
            self.inner.profile()
        }

        fn candidate_id(&self) -> &str {
            self.inner.candidate_id()
        }
    }

    struct RefusingThenSucceeding {
        discovered: bool,
        attempts: usize,
        rereads: usize,
        offer: Option<(PairingOffer, Vec<u8>, Vec<u8>)>,
        proxy: Option<JoinHandle<PairRecord>>,
    }

    impl PairingCandidateSource for RefusingThenSucceeding {
        type Endpoint = usize;
        type Transport = RefusingFirstSend;

        fn discover(&mut self) -> Option<Vec<usize>> {
            if self.discovered {
                None
            } else {
                self.discovered = true;
                Some(vec![0])
            }
        }

        fn open(&mut self, _endpoint: &usize) -> Option<PairingConnection<RefusingFirstSend>> {
            self.attempts += 1;
            if self.attempts == 1 {
                let (offer, _bytes, _ctx) = custodian_offer();
                let (left, _right) = MemoryTransport::pair(CANDIDATE, DEADLINE);
                return Some(PairingConnection::Offer(
                    RefusingFirstSend {
                        inner: left,
                        refuse_next_send: true,
                    },
                    offer,
                ));
            }
            let (left, right) = MemoryTransport::pair(CANDIDATE, DEADLINE);
            let offer_bundle = self.offer.take().expect("second attempt offer");
            let offer = offer_bundle.0.clone();
            self.proxy = Some(std::thread::spawn(move || {
                proxy_pair_serving(
                    right,
                    SHOWN_CODE,
                    CUSTODIAN_NAME,
                    StorageConfirmation::Confirmed,
                    offer_bundle,
                )
                .expect("confirming custodian")
            }));
            // Consume bootstrap frame sent by proxy_pair_serving before returning Offer.
            let mut transport = RefusingFirstSend {
                inner: left,
                refuse_next_send: false,
            };
            let _bootstrap = transport.receive_frame().expect("bootstrap frame");
            Some(PairingConnection::Offer(transport, offer))
        }

        fn bootstrap_again(
            &mut self,
            _transport: &mut RefusingFirstSend,
        ) -> Option<BootstrapAnswer> {
            self.rereads += 1;
            Some(BootstrapAnswer::Busy(
                PairingBusy::new(PAIRING_BUSY_RETRY_AFTER_MIN_MS).expect("valid busy wait"),
            ))
        }
    }

    let mut source = RefusingThenSucceeding {
        discovered: false,
        attempts: 0,
        rereads: 0,
        offer: Some(custodian_offer()),
        proxy: None,
    };
    let mut requester = test_requester();
    let (pair_id, endpoint) = requester
        .pair_with_code(SHOWN_CODE, &mut source, |_, requested| {
            Some(requested.to_vec())
        })
        .expect("second attempt succeeds after step-1 busy refusal");
    /// One refused attempt followed by one retry after the wait.
    const EXPECTED_ATTEMPTS_AFTER_REFUSAL: usize = 2;
    assert_eq!(endpoint, 0);
    assert_eq!(source.attempts, EXPECTED_ATTEMPTS_AFTER_REFUSAL);
    assert_eq!(source.rereads, 1);
    let proxy_record = source
        .proxy
        .expect("proxy handle")
        .join()
        .expect("proxy thread");
    assert_eq!(proxy_record.pair_id(), pair_id);
}
