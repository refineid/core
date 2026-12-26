// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the `Noise_KK_25519_ChaChaPoly_SHA512` session handshake.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

mod rapp_noise_kk_vectors;

use std::collections::BTreeMap;

use refineid_rapp::{
    GRANTS_HASH_SIZE, GrantsHash, HandshakeRole, MANDATORY_SESSION_SUITE, MessageType,
    PAIR_ID_SIZE, PairId, SESSION_ID_SIZE, SessionHandshakeParameters, WIRE_VERSION, WireValue,
    X25519_KEY_SIZE, generate_pair_key_material,
    noise::{KK_HANDSHAKE_MESSAGE_SIZE, KkHandshakeState},
};

const PROLOGUE_GRANTS_HASH_FILL: u8 = 0x77;
const EXPECTED_KK_HANDSHAKE_MESSAGE_SIZE: usize = 48;
const INITIATOR_STATIC_FILL: u8 = 0x11;
const RESPONDER_STATIC_FILL: u8 = 0x22;
const INITIATOR_EPHEMERAL_FILL: u8 = 0x33;
const RESPONDER_EPHEMERAL_FILL: u8 = 0x44;
const KK_SCRATCH_BUFFER_SIZE: usize = 64;
const ROUND_TRIP_GRANTS_HASH_FILL: u8 = 2;
const CHALLENGE_FILL_BYTE: u8 = 0xAA;
const CHALLENGE_SIZE: usize = 32;
const TAMPER_PAIR_ID_FILL: u8 = 3;
const TAMPER_GRANTS_HASH_FILL: u8 = 4;
const SINGLE_BIT_FLIP_MASK: u8 = 0x01;
const SHA512_DIGEST_SIZE: usize = 64;
const SAMPLE_HANDSHAKE_HASH_FILL: u8 = 0x42;

/// The wire version as the prologue carries it.
fn wire_version_value() -> WireValue {
    let (major, minor, patch) = WIRE_VERSION;
    WireValue::Array(vec![
        WireValue::Unsigned(u64::from(major)),
        WireValue::Unsigned(u64::from(minor)),
        WireValue::Unsigned(u64::from(patch)),
    ])
}

/// The session prologue of the fixed transcript (RAPP v26.12.26 section 4.3):
/// the corpus pair identifier, a constant-fill grants hash, and the BLE profile.
fn session_prologue_ble() -> Vec<u8> {
    let pair_id = hex::decode("8ab9b8bcde5c6eec845d9b1ca0d3a7be").expect("valid pair_id hex");
    let grants_hash = [PROLOGUE_GRANTS_HASH_FILL; GRANTS_HASH_SIZE];
    refineid_rapp::encode_deterministic_cbor(&WireValue::Array(vec![
        WireValue::Text("rapp-session".to_string()),
        wire_version_value(),
        WireValue::Text("Noise_KK_25519_ChaChaPoly_SHA512".to_string()),
        WireValue::Bytes(pair_id),
        WireValue::Bytes(grants_hash.to_vec()),
        WireValue::Text("fi.refineid.rapp.ble".to_string()),
    ]))
    .expect("encode prologue")
}

#[test]
fn kk_constants_conform_to_the_specification() {
    assert_eq!(
        KK_HANDSHAKE_MESSAGE_SIZE,
        EXPECTED_KK_HANDSHAKE_MESSAGE_SIZE
    );
    assert_eq!(MANDATORY_SESSION_SUITE, "Noise_KK_25519_ChaChaPoly_SHA512");
}

#[test]
fn native_kk_replays_the_fixed_transcript() {
    let prologue = session_prologue_ble();
    let initiator_static = [INITIATOR_STATIC_FILL; X25519_KEY_SIZE];
    let responder_static = [RESPONDER_STATIC_FILL; X25519_KEY_SIZE];
    let mut initiator = KkHandshakeState::new(
        HandshakeRole::Initiator,
        &initiator_static,
        &refineid_rapp::noise::x25519_public_key(&responder_static),
        &prologue,
    )
    .expect("initiator");
    initiator.set_fixed_ephemeral_for_testing([INITIATOR_EPHEMERAL_FILL; X25519_KEY_SIZE]);
    let mut responder = KkHandshakeState::new(
        HandshakeRole::Responder,
        &responder_static,
        &refineid_rapp::noise::x25519_public_key(&initiator_static),
        &prologue,
    )
    .expect("responder");
    responder.set_fixed_ephemeral_for_testing([RESPONDER_EPHEMERAL_FILL; X25519_KEY_SIZE]);

    let mut message = [0_u8; KK_SCRATCH_BUFFER_SIZE];
    let mut payload = [0_u8; KK_SCRATCH_BUFFER_SIZE];
    let length = initiator
        .write_message(&[], &mut message)
        .expect("message 1");
    assert_eq!(
        hex::encode(&message[..length]),
        "7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14b4aa1e0fe9d0a8e48cdd77440285d184"
    );
    assert_eq!(
        responder
            .read_message(&message[..length], &mut payload)
            .expect("read 1"),
        0
    );
    let length = responder
        .write_message(&[], &mut message)
        .expect("message 2");
    assert_eq!(
        hex::encode(&message[..length]),
        "ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b6d5f6fe19c401af7a0b494ae32d7ad72"
    );
    assert_eq!(
        initiator
            .read_message(&message[..length], &mut payload)
            .expect("read 2"),
        0
    );
    let expected_hash = "9fbc47fea2bfbd9463b79e4f3b7d993281db534cd8270fd39e0c018fb460a00156f29d9fc1c3978f89d22747c416571bbb0abc328d79e6d6dfec47f9d7049ede";
    assert_eq!(hex::encode(initiator.handshake_hash()), expected_hash);
    assert_eq!(hex::encode(responder.handshake_hash()), expected_hash);
    assert_eq!(
        hex::encode(refineid_rapp::derive_session_id(&initiator.handshake_hash()).as_bytes()),
        "e72f8799d646f5a50fb6dc79cafc5393"
    );

    let mut initiator_transport = initiator.into_transport().expect("initiator transport");
    let mut responder_transport = responder.into_transport().expect("responder transport");
    let mut sealed = [0_u8; KK_SCRATCH_BUFFER_SIZE];
    let mut opened = [0_u8; KK_SCRATCH_BUFFER_SIZE];
    let length = initiator_transport
        .write_message(b"RAPP", &mut sealed)
        .expect("seal");
    let length = responder_transport
        .read_message(&sealed[..length], &mut opened)
        .expect("open");
    assert_eq!(&opened[..length], b"RAPP");
}

#[test]
fn kk_handshake_draws_fresh_ephemerals() {
    let prologue = session_prologue_ble();
    let initiator_static = [INITIATOR_STATIC_FILL; X25519_KEY_SIZE];
    let responder_public =
        refineid_rapp::noise::x25519_public_key(&[RESPONDER_STATIC_FILL; X25519_KEY_SIZE]);
    let mut first_message = [0_u8; KK_HANDSHAKE_MESSAGE_SIZE];
    let mut second_message = [0_u8; KK_HANDSHAKE_MESSAGE_SIZE];
    for message in [&mut first_message, &mut second_message] {
        let mut initiator = KkHandshakeState::new(
            HandshakeRole::Initiator,
            &initiator_static,
            &responder_public,
            &prologue,
        )
        .expect("initiator");
        let length = initiator.write_message(&[], message).expect("message 1");
        assert_eq!(length, KK_HANDSHAKE_MESSAGE_SIZE);
    }
    assert!(first_message[..X25519_KEY_SIZE] != second_message[..X25519_KEY_SIZE]);
}

#[test]
fn kk_rejects_a_low_order_ephemeral() {
    let mut responder = KkHandshakeState::new(
        HandshakeRole::Responder,
        &[RESPONDER_STATIC_FILL; X25519_KEY_SIZE],
        &refineid_rapp::noise::x25519_public_key(&[INITIATOR_STATIC_FILL; X25519_KEY_SIZE]),
        &[],
    )
    .expect("responder");
    let mut payload = [0_u8; KK_SCRATCH_BUFFER_SIZE];
    assert!(
        responder
            .read_message(&[0_u8; KK_HANDSHAKE_MESSAGE_SIZE], &mut payload)
            .is_err()
    );
}

#[test]
fn kk_handshake_and_transport_round_trip() {
    let requester_keys = generate_pair_key_material().expect("requester keys");
    let proxy_keys = generate_pair_key_material().expect("proxy keys");
    let pair_id = PairId::from_array([1_u8; PAIR_ID_SIZE]);
    let grants_hash = GrantsHash::from_array([ROUND_TRIP_GRANTS_HASH_FILL; GRANTS_HASH_SIZE]);
    let transport_profile = "relay-websocket-v1";

    let mut requester = refineid_rapp::HandshakeChannel::session(&SessionHandshakeParameters {
        role: HandshakeRole::Initiator,
        local_keys: &requester_keys,
        remote_public_key: proxy_keys.public_key(),
        pair_id,
        grants_hash,
        transport_profile,
    })
    .expect("requester handshake");

    let mut proxy = refineid_rapp::HandshakeChannel::session(&SessionHandshakeParameters {
        role: HandshakeRole::Responder,
        local_keys: &proxy_keys,
        remote_public_key: requester_keys.public_key(),
        pair_id,
        grants_hash,
        transport_profile,
    })
    .expect("proxy handshake");

    // Message 1: Initiator -> Responder
    let msg1 = requester.write_message().expect("write message 1");
    assert_eq!(
        msg1.as_bytes().len(),
        KK_HANDSHAKE_MESSAGE_SIZE,
        "Message 1 must be 48 bytes"
    );
    proxy.read_message(&msg1).expect("read message 1");

    // Message 2: Responder -> Initiator
    let msg2 = proxy.write_message().expect("write message 2");
    assert_eq!(
        msg2.as_bytes().len(),
        KK_HANDSHAKE_MESSAGE_SIZE,
        "Message 2 must be 48 bytes"
    );
    requester.read_message(&msg2).expect("read message 2");

    assert!(requester.is_complete());
    assert!(proxy.is_complete());

    let requester_done = requester.complete().expect("requester complete");
    let proxy_done = proxy.complete().expect("proxy complete");

    // Both endpoints must derive the exact same session ID
    assert_eq!(requester_done.session_id, proxy_done.session_id);

    // Verify remote static key attribution
    assert_eq!(&requester_done.remote_static_key, proxy_keys.public_key());
    assert_eq!(&proxy_done.remote_static_key, requester_keys.public_key());

    // Verify post-handshake transport encryption and sequencing in both directions
    let mut requester_channel = requester_done.secure_channel;
    let mut proxy_channel = proxy_done.secure_channel;

    // Requester -> Proxy
    let mut req_body = BTreeMap::new();
    req_body.insert(
        "challenge".to_owned(),
        WireValue::Bytes(vec![CHALLENGE_FILL_BYTE; CHALLENGE_SIZE]),
    );
    let frame1 = requester_channel
        .seal(MessageType::LivenessPing, req_body.clone())
        .expect("seal frame 1");
    let opened1 = proxy_channel.open(&frame1).expect("open frame 1");
    assert_eq!(opened1.message_type, MessageType::LivenessPing);
    assert_eq!(opened1.sequence, 0);

    // Proxy -> Requester
    let mut resp_body = BTreeMap::new();
    resp_body.insert(
        "challenge".to_owned(),
        WireValue::Bytes(vec![CHALLENGE_FILL_BYTE; CHALLENGE_SIZE]),
    );
    let frame2 = proxy_channel
        .seal(MessageType::LivenessPong, resp_body)
        .expect("seal frame 2");
    let opened2 = requester_channel.open(&frame2).expect("open frame 2");
    assert_eq!(opened2.message_type, MessageType::LivenessPong);
    assert_eq!(opened2.sequence, 0);

    // Next frame advances sequence
    let frame3 = requester_channel
        .seal(MessageType::LivenessPing, req_body)
        .expect("seal frame 3");
    let opened3 = proxy_channel.open(&frame3).expect("open frame 3");
    assert_eq!(opened3.sequence, 1);
}

#[test]
fn kk_rejects_tampered_handshake_frame() {
    let requester_keys = generate_pair_key_material().expect("requester keys");
    let proxy_keys = generate_pair_key_material().expect("proxy keys");
    let pair_id = PairId::from_array([TAMPER_PAIR_ID_FILL; PAIR_ID_SIZE]);
    let grants_hash = GrantsHash::from_array([TAMPER_GRANTS_HASH_FILL; GRANTS_HASH_SIZE]);
    let transport_profile = "relay-websocket-v1";

    let mut requester = refineid_rapp::HandshakeChannel::session(&SessionHandshakeParameters {
        role: HandshakeRole::Initiator,
        local_keys: &requester_keys,
        remote_public_key: proxy_keys.public_key(),
        pair_id,
        grants_hash,
        transport_profile,
    })
    .expect("requester handshake");

    let mut proxy = refineid_rapp::HandshakeChannel::session(&SessionHandshakeParameters {
        role: HandshakeRole::Responder,
        local_keys: &proxy_keys,
        remote_public_key: requester_keys.public_key(),
        pair_id,
        grants_hash,
        transport_profile,
    })
    .expect("proxy handshake");

    let msg1 = requester.write_message().expect("write message 1");
    let mut tampered_bytes = msg1.as_bytes().to_vec();
    // Tamper with the ciphertext body
    let len = tampered_bytes.len();
    tampered_bytes[len - 1] ^= SINGLE_BIT_FLIP_MASK;
    let tampered_frame = refineid_rapp::BinaryFrame::reconstruct(tampered_bytes)
        .expect("reconstruct tampered frame");

    assert!(proxy.read_message(&tampered_frame).is_err());
}

#[test]
fn identifier_derivations_use_sha512_over_64_byte_handshake_hash() {
    let handshake_hash = [SAMPLE_HANDSHAKE_HASH_FILL; SHA512_DIGEST_SIZE];
    let session_id = refineid_rapp::derive_session_id(&handshake_hash);
    let pair_id = refineid_rapp::derive_pair_id(&handshake_hash);

    assert_eq!(session_id.as_bytes().len(), SESSION_ID_SIZE);
    assert_eq!(pair_id.as_bytes().len(), PAIR_ID_SIZE);
    assert!(session_id.as_bytes() != pair_id.as_bytes());
}
