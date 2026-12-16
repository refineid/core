// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! End-to-end cryptographic interoperability through the public RAPP API.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

mod rapp_interoperability_cases;

use refineid_rapp::{
    BootstrapAnswer, DisplayName, EndpointRole, EstablishedEndpoint, EstablishedSessionRuntime,
    ExplicitUserIntent, HandshakeChannel, HandshakeRole, OFFER_ID_SIZE, OfferId, PAIR_ID_SIZE,
    PairRecord, PairingHandshake, PairingOffer, PairingSecret, PairingState, ProfileName,
    RappState, ReceiveOutcome, SecureChannel, SessionAuthentication, SessionHandshake,
    SessionHandshakeParameters, SessionHelloMessage, SessionState, TransportProfile, TypedMessage,
    compute_grants_hash, generate_pair_key_material,
};

/// The name the requester sends for itself.
const REQUESTER_NAME: &str = "macOS - example-host";
/// The name the custodian sends for itself.
const CUSTODIAN_NAME: &str = "iPhone 16";
const PAIRING_OFFER_ID_FILL: u8 = 0x10;
const PAIRING_SECRET_FILL: u8 = 0x20;
const PAIRING_SECRET_SIZE: usize = 32;
const HELLO_AT_MS: u64 = 100;
const CONFIRMATION_AT_MS: u64 = 101;
const STORAGE_CREATED_AT_MS: u64 = 200;
const STORED_AT_MS: u64 = 201;
const RAW_PAIR_ID_FILL: u8 = 0x81;
/// Monotonic instant the sessions start at.
const SESSION_START_MS: u64 = 1_000;

fn name(text: &str) -> DisplayName {
    DisplayName::parse(text.to_owned()).expect("a valid name")
}

fn decode_offer(bootstrap: &[u8], profile: TransportProfile) -> PairingOffer {
    match BootstrapAnswer::from_bootstrap(bootstrap, profile) {
        Ok(BootstrapAnswer::Offer(offer)) => Some(offer),
        _ => None,
    }
    .expect("bootstrap decodes as offer")
}

#[allow(
    clippy::too_many_lines,
    reason = "the fixture constructs both complete pair records inline"
)]
fn paired_records() -> (PairRecord, PairRecord) {
    let profiles = vec![ProfileName::CardStatus, ProfileName::Authentication];
    let proxy_offer = PairingOffer::create(
        OfferId::from_array([PAIRING_OFFER_ID_FILL; OFFER_ID_SIZE]),
        profiles,
        &[TransportProfile::Stream],
    )
    .expect("the pairing offer fixture is valid");
    let bootstrap = proxy_offer.to_cbor().expect("the offer encodes");
    let offer = decode_offer(&bootstrap, TransportProfile::Stream);

    let pairing_secret =
        PairingSecret::from_random_bytes([PAIRING_SECRET_FILL; PAIRING_SECRET_SIZE]);

    let mut requester = PairingHandshake::begin(
        EndpointRole::Requester,
        offer,
        refineid_rapp::STREAM_CANDIDATE_ID,
        generate_pair_key_material().expect("requester key generation succeeds"),
        &pairing_secret,
    )
    .expect("requester pairing starts");
    let mut proxy = PairingHandshake::begin(
        EndpointRole::Proxy,
        proxy_offer,
        refineid_rapp::STREAM_CANDIDATE_ID,
        generate_pair_key_material().expect("proxy key generation succeeds"),
        &pairing_secret,
    )
    .expect("proxy pairing starts");

    let first = requester.write_message().expect("XX message one");
    proxy
        .read_message(&first)
        .expect("proxy reads XX message one");
    let second = proxy.write_message().expect("XX message two");
    requester
        .read_message(&second)
        .expect("requester reads XX message two");
    let third = requester.write_message().expect("XX message three");
    proxy
        .read_message(&third)
        .expect("proxy reads XX message three");
    assert!(requester.is_complete());
    assert!(proxy.is_complete());

    let mut requester = requester
        .into_confirmation()
        .expect("requester enters authenticated confirmation");
    let mut proxy = proxy
        .into_confirmation()
        .expect("proxy enters authenticated confirmation");
    assert_eq!(requester.pair_id(), proxy.pair_id());

    let requester_hello = requester
        .send_hello(
            name(REQUESTER_NAME),
            refineid_rapp::DisplayText::reconstruct("macOS".to_owned()).expect("valid platform"),
        )
        .expect("requester hello seals");
    proxy
        .receive_hello(&requester_hello, HELLO_AT_MS)
        .expect("proxy verifies requester hello");
    let proxy_hello = proxy
        .send_hello(
            name(CUSTODIAN_NAME),
            refineid_rapp::DisplayText::reconstruct("iOS".to_owned()).expect("valid platform"),
        )
        .expect("proxy hello seals");
    requester
        .receive_hello(&proxy_hello, HELLO_AT_MS)
        .expect("requester verifies proxy hello");

    let grants = vec![ProfileName::Authentication, ProfileName::CardStatus];
    let requester_confirmation = requester
        .send_confirmation(grants.clone())
        .expect("requester confirms grants");
    proxy
        .receive_confirmation(&requester_confirmation, CONFIRMATION_AT_MS)
        .expect("proxy verifies requester grants");
    let proxy_confirmation = proxy
        .send_confirmation(grants)
        .expect("proxy confirms equal grants");
    requester
        .receive_confirmation(&proxy_confirmation, CONFIRMATION_AT_MS)
        .expect("requester verifies equal grants");

    let (requester_record, mut requester_storage) = requester
        .into_storage(STORAGE_CREATED_AT_MS)
        .expect("requester record becomes persistable after both confirmations");
    let (proxy_record, mut proxy_storage) = proxy
        .into_storage(STORAGE_CREATED_AT_MS)
        .expect("proxy record becomes persistable after both confirmations");
    let requester_stored = requester_storage
        .send_stored()
        .expect("requester confirms storage");
    let proxy_stored = proxy_storage.send_stored().expect("proxy confirms storage");
    proxy_storage
        .receive_stored(&requester_stored, STORED_AT_MS)
        .expect("proxy verifies the requester's confirmation");
    requester_storage
        .receive_stored(&proxy_stored, STORED_AT_MS)
        .expect("requester verifies the proxy's confirmation");
    assert!(!requester_record.is_storage_confirmed());
    assert!(!proxy_record.is_storage_confirmed());
    let requester_active = requester_storage
        .into_active()
        .expect("both confirmations make the requester's pairing active");
    let proxy_active = proxy_storage
        .into_active()
        .expect("both confirmations make the proxy's pairing active");
    assert_eq!(requester_active.pair_id(), requester_record.pair_id());
    assert_eq!(proxy_active.pair_id(), proxy_record.pair_id());
    let requester_record = requester_active
        .confirm(requester_record)
        .expect("the active pairing confirms the requester's record");
    let proxy_record = proxy_active
        .confirm(proxy_record)
        .expect("the active pairing confirms the proxy's record");
    assert!(requester_record.is_storage_confirmed());
    assert!(proxy_record.is_storage_confirmed());
    assert_eq!(requester_record.pair_id(), proxy_record.pair_id());
    assert_eq!(requester_record.peer_display_name(), &name(CUSTODIAN_NAME));
    assert_eq!(proxy_record.peer_display_name(), &name(REQUESTER_NAME));
    assert_eq!(requester_record.grants_hash(), proxy_record.grants_hash());
    assert_eq!(requester_record.profiles(), proxy_record.profiles());
    assert_eq!(
        requester_record.remote_static_public(),
        proxy_record.local_static_public()
    );
    assert_eq!(
        proxy_record.remote_static_public(),
        requester_record.local_static_public()
    );
    (requester_record, proxy_record)
}

fn raw_established_channels() -> (
    refineid_rapp::PairId,
    SecureChannel,
    SecureChannel,
    refineid_rapp::GrantsHash,
) {
    let pair_id = refineid_rapp::PairId::from_array([RAW_PAIR_ID_FILL; PAIR_ID_SIZE]);
    let grants_hash =
        compute_grants_hash(&[ProfileName::CardStatus]).expect("the fixed grant set hashes");
    let requester_keys = generate_pair_key_material().expect("requester key generation succeeds");
    let proxy_keys = generate_pair_key_material().expect("proxy key generation succeeds");
    let mut requester = HandshakeChannel::session(&SessionHandshakeParameters {
        role: HandshakeRole::Initiator,
        local_keys: &requester_keys,
        remote_public_key: proxy_keys.public_key(),
        pair_id,
        grants_hash,
        transport_profile: "local-quic-v1",
    })
    .expect("raw requester KK starts");
    let mut proxy = HandshakeChannel::session(&SessionHandshakeParameters {
        role: HandshakeRole::Responder,
        local_keys: &proxy_keys,
        remote_public_key: requester_keys.public_key(),
        pair_id,
        grants_hash,
        transport_profile: "local-quic-v1",
    })
    .expect("raw proxy KK starts");
    let first = requester.write_message().expect("raw KK message one");
    proxy
        .read_message(&first)
        .expect("raw proxy reads message one");
    let second = proxy.write_message().expect("raw KK message two");
    requester
        .read_message(&second)
        .expect("raw requester reads message two");
    let requester = requester.complete().expect("raw requester KK completes");
    let proxy = proxy.complete().expect("raw proxy KK completes");
    assert_eq!(requester.session_id, proxy.session_id);
    (
        pair_id,
        requester.secure_channel,
        proxy.secure_channel,
        grants_hash,
    )
}

const fn healthy_proxy(
    pair_id: refineid_rapp::PairId,
    channel: SecureChannel,
) -> EstablishedEndpoint {
    EstablishedEndpoint::new(
        pair_id,
        channel,
        RappState {
            role: EndpointRole::Proxy,
            pairing: PairingState::PairedConnected,
            session: SessionState::Healthy,
        },
    )
}

/// Runs the session handshake of a stored pairing; both sides then hold
/// the completed handshake awaiting `session.ready`.
fn authenticating_sessions(
    requester_record: &PairRecord,
    proxy_record: &PairRecord,
) -> (SessionAuthentication, SessionAuthentication) {
    let mut requester = SessionHandshake::begin_requester(
        requester_record,
        TransportProfile::Stream,
        ExplicitUserIntent::record(),
    )
    .expect("explicit requester session starts");
    let mut proxy = SessionHandshake::begin_proxy(proxy_record, TransportProfile::Stream)
        .expect("proxy session starts");

    let first = requester.write_message().expect("KK message one");
    proxy
        .read_message(&first)
        .expect("proxy reads KK message one");
    let second = proxy.write_message().expect("KK message two");
    requester
        .read_message(&second)
        .expect("requester reads KK message two");
    assert!(requester.is_complete());
    assert!(proxy.is_complete());

    let requester = requester
        .into_authentication()
        .expect("requester derives the fresh session");
    let proxy = proxy
        .into_authentication()
        .expect("proxy derives the fresh session");
    assert_eq!(requester.session_id(), proxy.session_id());
    (requester, proxy)
}

/// The requester's `session.hello`, sealed on its raw channel and read by
/// the custodian, as every session starts (RAPP section 7.1 item 6).
fn greet(requester: &mut SecureChannel, proxy: &mut EstablishedEndpoint) {
    let hello = TypedMessage::SessionHello(SessionHelloMessage {
        display_name: name(REQUESTER_NAME),
    });
    let frame = requester
        .seal(
            hello.message_type(),
            hello.to_wire_body().expect("session.hello encodes"),
        )
        .expect("session.hello seals");
    assert!(matches!(
        proxy
            .receive(&frame, SESSION_START_MS)
            .expect("hello opens"),
        ReceiveOutcome::Message(TypedMessage::SessionHello(_))
    ));
}

fn established_runtimes() -> (EstablishedSessionRuntime, EstablishedSessionRuntime) {
    let (pair_id, mut requester, proxy, _) = raw_established_channels();
    let mut proxy = healthy_proxy(pair_id, proxy);
    greet(&mut requester, &mut proxy);
    let requester = EstablishedEndpoint::new(
        pair_id,
        requester,
        RappState {
            role: EndpointRole::Requester,
            pairing: PairingState::PairedConnected,
            session: SessionState::Healthy,
        },
    );
    (
        EstablishedSessionRuntime::new(requester, SESSION_START_MS),
        EstablishedSessionRuntime::new(proxy, SESSION_START_MS),
    )
}
