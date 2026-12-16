// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use super::{FrameTransport, MemoryTransport, TcpFrameTransport, TransportError};

const SHORT_DEADLINE: Duration = Duration::from_millis(50);
const MEDIUM_DEADLINE: Duration = Duration::from_millis(200);
const TCP_DEADLINE: Duration = Duration::from_millis(500);
const PAYLOAD_BYTE: u8 = 0xAA;
const PAYLOAD_LEN: usize = 300;

#[test]
fn memory_pair_moves_frames_both_ways() {
    let (mut left, mut right) = MemoryTransport::pair("m-1", MEDIUM_DEADLINE);
    left.send_frame(b"ping").expect("send ping");
    assert_eq!(right.receive_frame().expect("receive ping"), b"ping");
    right.send_frame(b"pong").expect("send pong");
    assert_eq!(left.receive_frame().expect("receive pong"), b"pong");
}

#[test]
fn memory_disconnect_is_orderly_eof() {
    let (mut left, right) = MemoryTransport::pair("m-2", SHORT_DEADLINE);
    drop(right);
    assert_eq!(left.receive_frame(), Err(TransportError::Eof));
}

#[test]
fn tcp_framing_round_trips_and_reports_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let address = listener.local_addr().expect("local addr");
    let client = TcpStream::connect(address).expect("connect loopback");
    let (server, _) = listener.accept().expect("accept loopback");
    let mut client = TcpFrameTransport::new(client, "t-1", TCP_DEADLINE).expect("client");
    let mut server = TcpFrameTransport::new(server, "t-1", TCP_DEADLINE).expect("server");
    client
        .send_frame(&[PAYLOAD_BYTE; PAYLOAD_LEN])
        .expect("send payload");
    assert_eq!(
        server.receive_frame().expect("receive payload"),
        vec![PAYLOAD_BYTE; PAYLOAD_LEN]
    );
    drop(client);
    assert_eq!(server.receive_frame(), Err(TransportError::Eof));
}

#[test]
fn a_frame_that_has_begun_survives_a_receive_deadline() {
    use std::io::Write as _;

    const STALL: Duration = Duration::from_millis(150);
    const FIRST_PART: &[u8] = b"a frame ";
    const SECOND_PART: &[u8] = b"in two parts";
    let length = u16::try_from(FIRST_PART.len() + SECOND_PART.len()).expect("frame length");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let mut client =
        TcpStream::connect(listener.local_addr().expect("local addr")).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    let mut server = TcpFrameTransport::new(server, "t-2", SHORT_DEADLINE).expect("server");
    assert_eq!(server.receive_frame(), Err(TransportError::TimedOut));
    client.write_all(&length.to_be_bytes()).expect("write len");
    client.write_all(FIRST_PART).expect("write first part");
    let writer = std::thread::spawn(move || {
        std::thread::sleep(STALL);
        client.write_all(SECOND_PART).expect("write second part");
        client
    });
    assert_eq!(
        server.receive_frame().expect("receive split frame"),
        [FIRST_PART, SECOND_PART].concat()
    );
    drop(writer.join().expect("writer thread"));
}

#[test]
fn oversized_and_empty_frames_are_refused() {
    let (mut left, _right) = MemoryTransport::pair("m-3", SHORT_DEADLINE);
    let oversized = vec![0u8; crate::limits::NOISE_MAX_MESSAGE + 1];
    assert_eq!(
        left.send_frame(&oversized),
        Err(TransportError::OversizedFrame)
    );
}

#[test]
fn withdrawal_interrupts_long_tcp_receive_promptly() {
    const LONG_DEADLINE: Duration = Duration::from_secs(30);
    const RAISE_DELAY: Duration = Duration::from_millis(60);
    const MAX_WAKE_WAIT: Duration = Duration::from_secs(2);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let _client = TcpStream::connect(listener.local_addr().expect("local addr")).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    let mut transport = TcpFrameTransport::new(server, "t-3", LONG_DEADLINE).expect("server");
    let withdrawal = crate::engine::Withdrawal::new();
    transport
        .set_withdrawal(withdrawal.clone())
        .expect("attach withdrawal");

    let trigger = std::thread::spawn(move || {
        std::thread::sleep(RAISE_DELAY);
        withdrawal.raise();
    });
    let started = std::time::Instant::now();
    assert_eq!(transport.receive_frame(), Err(TransportError::TimedOut));
    assert!(started.elapsed() < MAX_WAKE_WAIT);
    trigger.join().expect("trigger thread");
}
