// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use std::net::Ipv4Addr;

pub(super) use std::time::{Duration, Instant};

pub(super) use refineid_rapp::{
    DiscoveryKey, InstanceName, PAIR_ID_SIZE, PairId, RoutingKey, TransportProfile, WithdrawalKey,
    WithdrawnRecord, discovery_epoch, withdrawal_counter,
};

pub(super) use super::{
    DiscoveryMode, HintMatch, MdnsRecords, RoutingPreamble, StreamAccept, StreamError,
    StreamListener, StreamService, dial, parse_mdns_response,
};

mod mdns_bounds;
mod part_1;

const KEY_BYTES: usize = 32;

const DEADLINE: Duration = Duration::from_secs(2);

const DIRECT_BROWSE_TIMEOUT: Duration = Duration::from_millis(600);

const CANDIDATE: &str = "stream-test";

const INSTANCE: &str = "refineid-0b9e44d1";

const LOCAL_PRIVATE: [u8; KEY_BYTES] = [0x11; KEY_BYTES];

const OTHER_PRIVATE: [u8; KEY_BYTES] = [0x33; KEY_BYTES];

// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test pair identifier fixture.
const PAIR_ID: [u8; PAIR_ID_SIZE] = [0x22; PAIR_ID_SIZE];

const PEER_PUBLIC: [u8; KEY_BYTES] = [0x44; KEY_BYTES];

const ROUTING_NONCE_FILL: u8 = 0x5A;

const WITHDRAWAL_FILLER_BYTE: u8 = 0x7E;

const TEST_TTL_SECONDS: u32 = 120;

const TEST_SERVICE_PORT: u16 = 47110;

const TEST_RESPONSE_HEADER: [u8; super::DNS_HEADER_BYTES] = [0, 0, 0x84, 0, 0, 0, 0, 4, 0, 0, 0, 0];

const TEST_HOST_OCTETS: &[u8] = &[192, 0, 2, 10];

const QUERY_BUFFER_BYTES: usize = 512;

const EXPECTED_TWO_SERVICES: usize = 2;

const TEST_SESSION_PAYLOAD: &[u8] = &[0x01, 0x02];

const GARBAGE_PREAMBLE: &[u8] = &[0xFF, 0x00, 0x11];

const TEST_EPOCH_MULTIPLIER: u64 = 1_000;

const TEST_EPOCH_OFFSET_SECONDS: u64 = 7;

const OUT_OF_WINDOW_EPOCHS: u64 = 3;

const TEST_UNIX_SECONDS: u64 = 1_700_000_000;

fn discovery_key(local: [u8; KEY_BYTES]) -> DiscoveryKey {
    DiscoveryKey::from_parts(PairId::from_array(PAIR_ID), &local, &PEER_PUBLIC)
        .expect("discovery key")
}

fn withdrawal_key(local: [u8; KEY_BYTES]) -> WithdrawalKey {
    WithdrawalKey::from_parts(PairId::from_array(PAIR_ID), &local, &PEER_PUBLIC)
        .expect("withdrawal key")
}

fn routing() -> refineid_rapp::SessionRouting {
    RoutingKey::from_parts(PairId::from_array(PAIR_ID), &LOCAL_PRIVATE, &PEER_PUBLIC)
        .expect("routing key")
        .route(TransportProfile::Stream, |nonce| {
            nonce.fill(ROUTING_NONCE_FILL);
            Ok(())
        })
        .expect("session routing")
}

fn name(labels: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for label in labels {
        out.push(u8::try_from(label.len()).expect("label fits u8"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn record(owner: &[&str], rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut out = name(owner);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&TEST_TTL_SECONDS.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(rdata.len())
            .expect("rdata fits u16")
            .to_be_bytes(),
    );
    out.extend_from_slice(rdata);
    out
}

/// A response like a custodian's: PTR, SRV, TXT, and A records.
fn response(instance: &str, txt: &[&str]) -> Vec<u8> {
    let service = ["_refineid-stream", "_tcp", "local"];
    let full = [instance, "_refineid-stream", "_tcp", "local"];
    let host = ["refineid-b3d90e15", "local"];
    let mut srv = vec![0, 0, 0, 0];
    srv.extend_from_slice(&TEST_SERVICE_PORT.to_be_bytes());
    srv.extend_from_slice(&name(&host));
    let mut txt_rdata = Vec::new();
    for entry in txt {
        txt_rdata.push(u8::try_from(entry.len()).expect("txt entry fits u8"));
        txt_rdata.extend_from_slice(entry.as_bytes());
    }
    let mut packet = TEST_RESPONSE_HEADER.to_vec();
    packet.extend(record(&service, super::RR_TYPE_PTR, &name(&full)));
    packet.extend(record(&full, super::RR_TYPE_SRV, &srv));
    packet.extend(record(&full, super::RR_TYPE_TXT, &txt_rdata));
    packet.extend(record(&host, super::RR_TYPE_A, TEST_HOST_OCTETS));
    packet
}

fn service(txt: &[(&str, String)]) -> StreamService {
    StreamService {
        instance: INSTANCE.to_owned(),
        endpoints: vec!["192.0.2.10:47110".to_owned()],
        txt: txt
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn session_service(hints: Option<String>) -> StreamService {
    let mut txt = vec![
        ("v", refineid_rapp::WIRE_VERSION_TEXT.to_owned()),
        ("mode", "session".to_owned()),
    ];
    if let Some(hints) = hints {
        txt.push(("hints", hints));
    }
    service(&txt)
}

#[test]
fn pairing_requires_the_exact_stamp_and_key_set() {
    let expected = refineid_rapp::WIRE_VERSION_TEXT;
    let pairing = |v: &str| [("V", v.to_owned()), ("Mode", "pairing".to_owned())];
    assert!(service(&pairing(expected)).advertises(DiscoveryMode::Pairing));
    for other in ["1", "26.12.28", "26.12.30", "26.12.29 ", "v26.12.29"] {
        assert!(!service(&pairing(other)).advertises(DiscoveryMode::Pairing));
    }
    for key in ["v", "mode", "hints"] {
        let mut entries = pairing(expected).to_vec();
        entries.push((key, expected.to_owned()));
        assert!(!service(&entries).advertises(DiscoveryMode::Pairing));
    }
}
