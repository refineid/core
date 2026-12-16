// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{
    CPACE_RANDOM_SIZE, CpaceKc2Initiator, CpaceKc2Responder, EndpointRole, ExplicitUserIntent,
    OFFER_ID_SIZE, OfferId, PairingCode, PairingHandshake, PairingOffer, ProfileName,
    SessionHandshake, TransportProfile, encode_kc2_step1_frame, generate_pair_key_material,
    standard_pairing_context_v2,
};

use crate::{
    CONFIRMATION_AT_MS, CUSTODIAN_NAME, HELLO_AT_MS, REQUESTER_NAME, STORAGE_CREATED_AT_MS,
    STORED_AT_MS, decode_offer, name,
};

const CPACE_OFFER_ID_FILL: u8 = 0x21;
const CPACE_INITIATOR_RANDOM_FILL: u8 = 0x33;
const CPACE_RESPONDER_RANDOM_FILL: u8 = 0x44;

#[test]
fn cpace_bootstrap_pairing_and_fresh_session_interoperate_end_to_end() {
    let pairing_code = PairingCode::parse("7KX4M9").expect("a valid pairing code");

    let profiles = vec![ProfileName::CardStatus, ProfileName::Authentication];
    let proxy_offer = PairingOffer::create(
        OfferId::from_array([CPACE_OFFER_ID_FILL; OFFER_ID_SIZE]),
        profiles,
        &[TransportProfile::Ble, TransportProfile::Stream],
    )
    .expect("custodian offer is valid");
    let bootstrap = proxy_offer.to_cbor().expect("the offer encodes");
    let requester_offer = decode_offer(&bootstrap, TransportProfile::Stream);
    let offer_id = requester_offer.offer_id;

    let offer_hash = requester_offer.offer_hash().expect("offer hash succeeds");
    let context = standard_pairing_context_v2(
        &offer_hash,
        TransportProfile::Stream.name(),
        TransportProfile::Stream.candidate_id(),
    )
    .expect("context succeeds");

    // Phase 1: CPace KC2 3-step mutual confirmation exchange
    let (initiator, ya) = CpaceKc2Initiator::new(
        &pairing_code,
        &context,
        &offer_id,
        &[CPACE_INITIATOR_RANDOM_FILL; CPACE_RANDOM_SIZE],
    )
    .expect("alice cpace init succeeds");
    let step1_frame = encode_kc2_step1_frame(&ya).expect("alice writes step 1 frame");

    let (step2_frame, bob_waiting) = CpaceKc2Responder::process_step1_frame(
        &pairing_code,
        &context,
        &offer_id,
        &step1_frame,
        &[CPACE_RESPONDER_RANDOM_FILL; CPACE_RANDOM_SIZE],
    )
    .expect("bob processes step 1 frame");

    let (step3_frame, alice_secret) = initiator
        .process_step2_frame(&step2_frame)
        .expect("alice processes step 2 frame");

    let bob_secret = bob_waiting
        .process_step3_frame(&step3_frame)
        .expect("bob processes step 3 frame");

    assert_eq!(alice_secret, bob_secret);

    // Phase 2: Noise XXpsk3 Handshake
    let mut requester = PairingHandshake::begin(
        EndpointRole::Requester,
        requester_offer,
        refineid_rapp::STREAM_CANDIDATE_ID,
        generate_pair_key_material().expect("requester key generation succeeds"),
        &alice_secret,
    )
    .expect("requester pairing starts");
    let mut proxy = PairingHandshake::begin(
        EndpointRole::Proxy,
        proxy_offer,
        refineid_rapp::STREAM_CANDIDATE_ID,
        generate_pair_key_material().expect("proxy key generation succeeds"),
        &bob_secret,
    )
    .expect("proxy pairing starts");

    let msg1 = requester.write_message().expect("msg1 writes");
    proxy.read_message(&msg1).expect("msg1 reads");

    let msg2 = proxy.write_message().expect("msg2 writes");
    requester.read_message(&msg2).expect("msg2 reads");

    let msg3 = requester.write_message().expect("msg3 writes");
    proxy.read_message(&msg3).expect("msg3 reads");

    assert!(requester.is_complete());
    assert!(proxy.is_complete());

    // Phase 3: Confirmation
    let mut requester_confirm = requester.into_confirmation().expect("requester confirms");
    let mut proxy_confirm = proxy.into_confirmation().expect("proxy confirms");

    let req_hello = requester_confirm
        .send_hello(
            name(REQUESTER_NAME),
            refineid_rapp::DisplayText::reconstruct("macOS".to_owned()).expect("valid platform"),
        )
        .expect("requester hello sends");
    proxy_confirm
        .receive_hello(&req_hello, HELLO_AT_MS)
        .expect("proxy receives hello");
    let proxy_hello = proxy_confirm
        .send_hello(
            name(CUSTODIAN_NAME),
            refineid_rapp::DisplayText::reconstruct("iOS".to_owned()).expect("valid platform"),
        )
        .expect("proxy hello sends");
    requester_confirm
        .receive_hello(&proxy_hello, HELLO_AT_MS)
        .expect("requester receives hello");
    let grants = vec![ProfileName::Authentication];
    let proxy_confirm_msg = proxy_confirm
        .send_confirmation(grants.clone())
        .expect("proxy confirms");
    requester_confirm
        .receive_confirmation(&proxy_confirm_msg, CONFIRMATION_AT_MS)
        .expect("requester receives confirm");
    let req_confirm_msg = requester_confirm
        .send_confirmation(grants)
        .expect("requester confirms");
    proxy_confirm
        .receive_confirmation(&req_confirm_msg, CONFIRMATION_AT_MS)
        .expect("proxy receives confirm");
    let (requester_record, mut requester_storage) = requester_confirm
        .into_storage(STORAGE_CREATED_AT_MS)
        .expect("requester builds its record");
    let (proxy_record, mut proxy_storage) = proxy_confirm
        .into_storage(STORAGE_CREATED_AT_MS)
        .expect("proxy builds its record");
    let proxy_stored = proxy_storage.send_stored().expect("proxy confirms storage");
    requester_storage
        .receive_stored(&proxy_stored, STORED_AT_MS)
        .expect("requester verifies the proxy's confirmation");
    let requester_stored = requester_storage
        .send_stored()
        .expect("requester confirms storage");
    proxy_storage
        .receive_stored(&requester_stored, STORED_AT_MS)
        .expect("proxy verifies the requester's confirmation");
    let requester_record = requester_storage
        .into_active()
        .expect("requester pairing is active")
        .confirm(requester_record)
        .expect("the requester's record is confirmed");
    let proxy_record = proxy_storage
        .into_active()
        .expect("proxy pairing is active")
        .confirm(proxy_record)
        .expect("the proxy's record is confirmed");

    assert_eq!(requester_record.pair_id(), proxy_record.pair_id());

    // Phase 4: Fresh Session Handshake
    let mut requester_session = SessionHandshake::begin_requester(
        &requester_record,
        TransportProfile::Stream,
        ExplicitUserIntent::record(),
    )
    .expect("explicit requester session starts");
    let mut proxy_session = SessionHandshake::begin_proxy(&proxy_record, TransportProfile::Stream)
        .expect("proxy session starts");

    let s_msg1 = requester_session.write_message().expect("KK message one");
    proxy_session
        .read_message(&s_msg1)
        .expect("proxy reads KK message one");
    let s_msg2 = proxy_session.write_message().expect("KK message two");
    requester_session
        .read_message(&s_msg2)
        .expect("requester reads KK message two");
    assert!(requester_session.is_complete());
    assert!(proxy_session.is_complete());

    let requester_session = requester_session
        .into_authentication()
        .expect("requester derives session");
    let proxy_session = proxy_session
        .into_authentication()
        .expect("proxy derives session");
    assert_eq!(requester_session.session_id(), proxy_session.session_id());
}
