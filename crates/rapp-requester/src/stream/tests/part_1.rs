// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CANDIDATE, DEADLINE, DIRECT_BROWSE_TIMEOUT, DNS_COUNT_BYTES, DiscoveryMode, Duration,
    EXPECTED_TWO_SERVICES, GARBAGE_PREAMBLE, HintMatch, INSTANCE, InstanceName, Instant, Ipv4Addr,
    LOCAL_PRIVATE, MdnsRecords, OTHER_PRIVATE, OUT_OF_WINDOW_EPOCHS, QUERY_BUFFER_BYTES,
    RoutingPreamble, StreamAccept, StreamError, StreamListener, StreamService,
    TEST_EPOCH_MULTIPLIER, TEST_EPOCH_OFFSET_SECONDS, TEST_SESSION_PAYLOAD, TEST_UNIX_SECONDS,
    TransportProfile, WITHDRAWAL_FILLER_BYTE, WithdrawnRecord, dial, discovery_epoch,
    discovery_key, hex, name, parse_mdns_response, response, routing, service, session_service,
    withdrawal_counter, withdrawal_key,
};
use crate::transport::FrameTransport;

/// A responder on the loopback answers the direct query, as the phone
/// answers one sent to its own address when multicast never arrives.
#[test]
fn a_remembered_responder_is_asked_directly() {
    use std::net::{SocketAddrV4, UdpSocket};

    let responder = UdpSocket::bind("127.0.0.1:0").expect("bind responder");
    let port = responder.local_addr().expect("responder addr").port();
    let answering = std::thread::spawn(move || {
        let mut query = [0u8; QUERY_BUFFER_BYTES];
        let (_, asker) = responder.recv_from(&mut query).expect("recv query");
        responder
            .send_to(
                &response("refineid-0b9e44d1", &["v=1", "mode=session"]),
                asker,
            )
            .expect("send response");
    });
    let services = super::super::browse_responders(
        DIRECT_BROWSE_TIMEOUT,
        &[SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)],
        None,
    );
    answering.join().expect("responder thread");
    // The multicast query reaches the real network too; the loopback
    // responder's instance is counted alone.
    assert_eq!(
        services
            .iter()
            .filter(|service| service.instance == INSTANCE)
            .count(),
        1
    );
    let found = services
        .iter()
        .find(|service| service.instance == INSTANCE)
        .expect("the direct answer names the custodian");
    assert!(found.endpoints.contains(&"192.0.2.10:47110".to_owned()));
    assert!(found.advertises(DiscoveryMode::Session));
}

/// The question names the stream service type, asks for PTR, and sets
/// the unicast-response bit only on the legacy form.
#[test]
fn browse_questions_differ_only_in_the_unicast_response_bit() {
    let mut question = name(&["_refineid-stream", "_tcp", "local"]);
    question.extend_from_slice(&super::super::RR_TYPE_PTR.to_be_bytes());
    for (unicast_response, class) in [
        (false, super::super::DNS_CLASS_IN),
        (
            true,
            super::super::DNS_CLASS_IN | super::super::DNS_UNICAST_RESPONSE,
        ),
    ] {
        let query = super::super::browse_query(unicast_response);
        let (header, body) = query.split_at(super::super::DNS_HEADER_BYTES);
        let mut expected_header = [0u8; super::super::DNS_HEADER_BYTES];
        expected_header[super::super::DNS_QUESTION_COUNT_OFFSET
            ..super::super::DNS_QUESTION_COUNT_OFFSET + DNS_COUNT_BYTES]
            .copy_from_slice(&super::super::BROWSE_QUESTIONS.to_be_bytes());
        assert_eq!(header, expected_header);
        let mut expected_body = question.clone();
        expected_body.extend_from_slice(&class.to_be_bytes());
        assert_eq!(body, expected_body);
    }
}

/// A direct answer on the legacy socket is read while the shared port
/// receives a datagram on every poll.
#[test]
fn browse_reads_direct_answers_under_steady_shared_port_traffic() {
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const DIRECT: &[u8] = b"direct";
    const CHATTER: &[u8] = b"chatter";
    const CHATTER_GAP: Duration = Duration::from_millis(1);
    const RECEIVES: usize = 16;

    let bound = || {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp");
        socket
            .set_read_timeout(Some(super::super::MDNS_POLL))
            .expect("set timeout");
        socket
    };
    let sockets = super::super::BrowseSockets {
        group: Some(bound()),
        legacy: bound(),
        group_turn: core::cell::Cell::new(true),
    };
    let group_address = sockets
        .group
        .as_ref()
        .expect("group socket")
        .local_addr()
        .expect("group addr");
    let stop = Arc::new(AtomicBool::new(false));
    let chatter = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
            while !stop.load(Ordering::Relaxed) {
                sender
                    .send_to(CHATTER, group_address)
                    .expect("send chatter");
                std::thread::sleep(CHATTER_GAP);
            }
        })
    };
    let responder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind responder");
    responder
        .send_to(DIRECT, sockets.legacy.local_addr().expect("legacy addr"))
        .expect("send direct");

    let mut buffer = [0u8; super::super::MDNS_RESPONSE_BYTES];
    let heard = (0..RECEIVES).any(|_| {
        sockets
            .receive(&mut buffer)
            .is_some_and(|(read, _)| &buffer[..read] == DIRECT)
    });
    stop.store(true, Ordering::Relaxed);
    chatter.join().expect("chatter thread");
    assert!(heard, "the direct answer is read despite the chatter");
}

#[test]
fn browse_joins_records_and_reads_the_mode() {
    let mut records = MdnsRecords::default();
    parse_mdns_response(
        &response("refineid-7f2a1c84", &["v=1", "mode=pairing"]),
        None,
        &mut records,
    );
    parse_mdns_response(
        &response("refineid-0b9e44d1", &["v=1", "mode=session"]),
        None,
        &mut records,
    );
    let services = records.into_services();
    assert_eq!(services.len(), EXPECTED_TWO_SERVICES);
    let pairing: Vec<_> = services
        .iter()
        .filter(|service| service.advertises(DiscoveryMode::Pairing))
        .collect();
    assert_eq!(pairing.len(), 1);
    assert_eq!(pairing[0].instance, "refineid-7f2a1c84");
    assert_eq!(pairing[0].endpoints, ["192.0.2.10:47110"]);
    assert!(services[1].advertises(DiscoveryMode::Session));
}

#[test]
fn a_record_without_version_one_is_not_a_custodian() {
    let mut records = MdnsRecords::default();
    parse_mdns_response(
        &response("refineid-7f2a1c84", &["v=2", "mode=pairing"]),
        None,
        &mut records,
    );
    let services = records.into_services();
    assert!(!services[0].advertises(DiscoveryMode::Pairing));
}

#[test]
fn truncated_responses_are_ignored() {
    let mut records = MdnsRecords::default();
    let packet = response("refineid-7f2a1c84", &["v=1", "mode=pairing"]);
    for cut in 0..packet.len() {
        parse_mdns_response(&packet[..cut], None, &mut records);
    }
}

#[test]
fn preambles_round_trip_and_reject_foreign_purposes() {
    let profile = TransportProfile::Stream;
    let pairing = RoutingPreamble::Pairing.encode(profile).expect("encode");
    assert_eq!(
        RoutingPreamble::decode(profile, &pairing).expect("decode"),
        RoutingPreamble::Pairing
    );
    let session = RoutingPreamble::Session(routing())
        .encode(profile)
        .expect("encode session");
    assert_eq!(
        RoutingPreamble::decode(profile, &session).expect("decode session"),
        RoutingPreamble::Session(routing())
    );
    assert!(RoutingPreamble::decode(TransportProfile::Ble, &session).is_err());
    let oversized = vec![0u8; super::super::MAX_ROUTING_PREAMBLE_FRAME + 1];
    assert_eq!(
        RoutingPreamble::decode(profile, &oversized),
        Err(refineid_rapp::PreambleError::Oversized)
    );
}

#[test]
fn custodian_listener_classifies_requester_dials() {
    let listener = StreamListener::bind("127.0.0.1:0", CANDIDATE, DEADLINE).expect("bind");
    let port = listener.local_port().expect("local port");
    let endpoints = vec![format!("127.0.0.1:{port}")];

    let dial_endpoints = endpoints.clone();
    let dialer = std::thread::spawn(move || {
        dial(
            &dial_endpoints,
            CANDIDATE,
            DEADLINE,
            &RoutingPreamble::Pairing,
        )
        .expect("dial pairing")
    });
    let accepted = listener.accept().expect("accept pairing");
    assert!(matches!(accepted, StreamAccept::Pairing(_)));
    drop(dialer.join().expect("dialer thread"));

    let dialer = std::thread::spawn(move || {
        let mut transport = dial(
            &endpoints,
            CANDIDATE,
            DEADLINE,
            &RoutingPreamble::Session(routing()),
        )
        .expect("dial session");
        transport
            .send_frame(TEST_SESSION_PAYLOAD)
            .expect("send frame");
    });
    let accepted = listener.accept().expect("accept session");
    assert!(matches!(accepted, StreamAccept::Session { .. }));
    if let StreamAccept::Session {
        routing: received,
        mut transport,
    } = accepted
    {
        assert_eq!(received, routing());
        assert_eq!(
            transport.receive_frame().expect("receive frame"),
            TEST_SESSION_PAYLOAD.to_vec()
        );
    }
    dialer.join().expect("dialer thread");
}

#[test]
fn garbage_preambles_close_without_classification() {
    let listener = StreamListener::bind("127.0.0.1:0", CANDIDATE, DEADLINE).expect("bind");
    let port = listener.local_port().expect("local port");
    let dialer = std::thread::spawn(move || {
        let socket = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        let mut transport = crate::transport::TcpFrameTransport::new(socket, CANDIDATE, DEADLINE)
            .expect("tcp transport");
        transport
            .send_frame(GARBAGE_PREAMBLE)
            .expect("send garbage");
    });
    assert!(matches!(listener.accept(), Err(StreamError::Malformed)));
    dialer.join().expect("dialer thread");
}

#[test]
fn an_unreachable_custodian_is_reported() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    assert!(matches!(
        dial(
            &[format!("127.0.0.1:{port}")],
            CANDIDATE,
            DEADLINE,
            &RoutingPreamble::Pairing
        ),
        Err(StreamError::Unreachable)
    ));
}

#[test]
fn a_hint_names_its_pairing_within_one_epoch_either_way() {
    let key = discovery_key(LOCAL_PRIVATE);
    let epoch_seconds = refineid_rapp::DISCOVERY_HINT_EPOCH_SECONDS;
    let now = TEST_EPOCH_MULTIPLIER * epoch_seconds + TEST_EPOCH_OFFSET_SECONDS;
    let previous = key.hint(discovery_epoch(now) - 1);
    let other = discovery_key(OTHER_PRIVATE).hint(discovery_epoch(now));
    let named = session_service(Some(format!("{},{}", hex(&other), hex(&previous))));
    assert_eq!(named.hint_match(&key, now), HintMatch::Named);
    assert_eq!(
        named.hint_match(&key, now + OUT_OF_WINDOW_EPOCHS * epoch_seconds),
        HintMatch::Other
    );
    assert_eq!(
        session_service(None).hint_match(&key, now),
        HintMatch::Unhinted
    );
}

#[test]
fn keys_compare_case_insensitively_and_values_exactly() {
    let key = discovery_key(LOCAL_PRIVATE);
    let now = TEST_EPOCH_MULTIPLIER * refineid_rapp::DISCOVERY_HINT_EPOCH_SECONDS;
    let hint = hex(&key.hint(discovery_epoch(now)));
    let mixed = service(&[
        ("V", "1".to_owned()),
        ("Mode", "session".to_owned()),
        ("HINTS", hint.clone()),
    ]);
    assert!(mixed.advertises(DiscoveryMode::Session));
    assert_eq!(mixed.hint_match(&key, now), HintMatch::Named);
    let upper = session_service(Some(hint.to_ascii_uppercase()));
    assert!(!upper.advertises(DiscoveryMode::Session));
    assert_eq!(upper.hint_match(&key, now), HintMatch::Other);
    let repeated = service(&[
        ("v", "1".to_owned()),
        ("mode", "session".to_owned()),
        ("MODE", "session".to_owned()),
    ]);
    assert!(!repeated.advertises(DiscoveryMode::Session));
}

#[test]
fn a_withdrawn_record_names_its_pairing_on_its_instance_only() {
    let key = withdrawal_key(LOCAL_PRIVATE);
    let now = TEST_UNIX_SECONDS;
    let instance = InstanceName::new(INSTANCE).expect("instance");
    let candidate = refineid_rapp::AnnouncementCandidate {
        hint: key.hint(&instance, withdrawal_counter(now)),
        last_used_ms: 1,
    };
    let record = WithdrawnRecord::assemble(&[candidate], |bytes| {
        bytes.fill(WITHDRAWAL_FILLER_BYTE);
        Ok(())
    })
    .expect("assemble record");
    let withdrawn = service(&record.txt_entries());
    assert!(withdrawn.advertises(DiscoveryMode::Withdrawn));
    assert!(withdrawn.withdraws(&key, now));
    assert!(!withdrawn.withdraws(&withdrawal_key(OTHER_PRIVATE), now));
    assert!(!withdrawn.withdraws(
        &key,
        now + OUT_OF_WINDOW_EPOCHS * refineid_rapp::WITHDRAWAL_COUNTER_SECONDS
    ));
    let moved = StreamService {
        instance: "refineid-ffffffff".to_owned(),
        ..withdrawn
    };
    assert!(!moved.withdraws(&key, now));
    assert!(!session_service(None).withdraws(&key, now));
}

#[test]
fn mdns_records_cap_entries_and_evict_expired() {
    use super::super::{MAX_MDNS_ENTRIES, MDNS_ENTRY_TTL, STREAM_SERVICE_TYPE};

    const OVERFLOW_EXTRA: usize = 10;
    const TTL_MARGIN_SECS: u64 = 1;
    const SAMPLE_PORT: u16 = 4444;

    let base = Instant::now();
    let mut records = MdnsRecords::default();
    let total = MAX_MDNS_ENTRIES + OVERFLOW_EXTRA;
    for index in 0..total {
        let t = base + Duration::from_millis(u64::try_from(index).unwrap_or(0));
        let name = format!("inst-{index}.{STREAM_SERVICE_TYPE}");
        records.record_instance(name.clone(), t);
        MdnsRecords::insert_bounded(
            &mut records.services,
            name.clone(),
            (SAMPLE_PORT, format!("host-{index}.local"), None),
            t,
        );
        MdnsRecords::insert_bounded(&mut records.texts, name.clone(), Vec::new(), t);
        MdnsRecords::insert_bounded(
            &mut records.addresses,
            format!("host-{index}.local"),
            Ipv4Addr::LOCALHOST,
            t,
        );
    }
    assert_eq!(records.instances.len(), MAX_MDNS_ENTRIES);
    assert_eq!(records.services.len(), MAX_MDNS_ENTRIES);
    assert_eq!(records.texts.len(), MAX_MDNS_ENTRIES);
    assert_eq!(records.addresses.len(), MAX_MDNS_ENTRIES);

    let after_ttl =
        base + MDNS_ENTRY_TTL + Duration::from_secs(TTL_MARGIN_SECS) + Duration::from_secs(1);
    records.evict_expired(after_ttl);
    assert!(records.instances.is_empty());
    assert!(records.services.is_empty());
    assert!(records.texts.is_empty());
    assert!(records.addresses.is_empty());
}
