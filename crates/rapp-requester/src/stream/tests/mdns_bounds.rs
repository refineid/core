// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Regression tests for mDNS RDATA bounds, literal dots in DNS-SD labels,
//! expanded DNS wire-name length limit, and total TXT string count limit.

use super::{MdnsRecords, parse_mdns_response};

/// DNS header length in octets (RFC 1035 section 4.1.1).
const HEADER_BYTES: usize = 12;
/// Byte offset of ANCOUNT low byte in the DNS header (RFC 1035 section 4.1.1).
const ANCOUNT_LOW_INDEX: usize = 7;
/// DNS record types (RFC 1035 section 3.2.2, RFC 2782).
const RR_PTR: u16 = 12;
const RR_TXT: u16 = 16;
const RR_IN: u16 = 1;
/// Total TXT strings exceeding the 32-entry limit (RFC 6763 section 6).
const OVERFLOW_TXT_STRINGS: usize = 33;
/// Label length for testing the 255-octet expanded name cap (RFC 1035 section 2.3.4).
const LONG_LABEL_LEN: usize = 63;
/// Four 63-byte labels plus length octets and root exceed 255 octets (`4 * 64 + 1 = 257`).
const LONG_LABEL_COUNT: usize = 4;
/// Byte offset of QDCOUNT low byte in the DNS header.
const QDCOUNT_LOW_INDEX: usize = 5;

fn encode_name(labels: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for label in labels {
        let len = u8::try_from(label.len()).expect("label fits u8");
        out.push(len);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn push_rr_header(packet: &mut Vec<u8>, owner: &[&str], rtype: u16, rdata: &[u8]) {
    packet.extend_from_slice(&encode_name(owner));
    packet.extend_from_slice(&rtype.to_be_bytes());
    packet.extend_from_slice(&RR_IN.to_be_bytes());
    packet.extend_from_slice(&0_u32.to_be_bytes());
    let rdlen = u16::try_from(rdata.len()).expect("rdata fits u16");
    packet.extend_from_slice(&rdlen.to_be_bytes());
    packet.extend_from_slice(rdata);
}

#[test]
fn ptr_rdata_must_consume_exact_name_and_allows_literal_dot_label() {
    // PTR with extra trailing octet inside RDATA is rejected.
    let mut trailing = encode_name(&["reader-a", "_refineid-stream", "_tcp", "local"]);
    trailing.push(0);
    let mut bad_ptr = vec![0_u8; HEADER_BYTES];
    bad_ptr[ANCOUNT_LOW_INDEX] = 1;
    push_rr_header(
        &mut bad_ptr,
        &["_refineid-stream", "_tcp", "local"],
        RR_PTR,
        &trailing,
    );
    let mut records = MdnsRecords::default();
    parse_mdns_response(&bad_ptr, None, &mut records);
    assert!(records.instances.is_empty());

    // Valid DNS-SD label containing a literal dot is preserved escaped.
    let dotted = encode_name(&["Reader 2.0", "_refineid-stream", "_tcp", "local"]);
    let mut good_ptr = vec![0_u8; HEADER_BYTES];
    good_ptr[ANCOUNT_LOW_INDEX] = 1;
    push_rr_header(
        &mut good_ptr,
        &["_refineid-stream", "_tcp", "local"],
        RR_PTR,
        &dotted,
    );
    parse_mdns_response(&good_ptr, None, &mut records);
    assert_eq!(records.instances.len(), 1);
    assert_eq!(
        records.instances[0].0,
        r"reader 2\.0._refineid-stream._tcp.local"
    );
}

#[test]
fn expanded_name_over_255_bytes_and_non_kv_txt_overflow_are_rejected() {
    let long_label = "a".repeat(LONG_LABEL_LEN);
    let mut overlong_q = vec![0_u8; HEADER_BYTES];
    overlong_q[QDCOUNT_LOW_INDEX] = 1;
    overlong_q[ANCOUNT_LOW_INDEX] = 1;
    for _ in 0..LONG_LABEL_COUNT {
        let len = u8::try_from(long_label.len()).expect("fits u8");
        overlong_q.push(len);
        overlong_q.extend_from_slice(long_label.as_bytes());
    }
    overlong_q.push(0);
    // QTYPE PTR + QCLASS IN (4-byte question trailer) followed by a valid PTR answer.
    overlong_q.extend_from_slice(&RR_PTR.to_be_bytes());
    overlong_q.extend_from_slice(&RR_IN.to_be_bytes());
    let valid_ptr = encode_name(&["should-be-withheld", "_refineid-stream", "_tcp", "local"]);
    push_rr_header(
        &mut overlong_q,
        &["_refineid-stream", "_tcp", "local"],
        RR_PTR,
        &valid_ptr,
    );
    let mut records = MdnsRecords::default();
    parse_mdns_response(&overlong_q, None, &mut records);
    assert!(
        records.instances.is_empty(),
        "valid answer after overlong question must be withheld"
    );

    // A valid PTR followed by a truncated second answer must be rejected atomically.
    let mut partial = vec![0_u8; HEADER_BYTES];
    /// Two answers declared so the second truncated RR invalidates the whole packet.
    const TWO_ANSWERS: u8 = 2;
    partial[ANCOUNT_LOW_INDEX] = TWO_ANSWERS;
    push_rr_header(
        &mut partial,
        &["_refineid-stream", "_tcp", "local"],
        RR_PTR,
        &valid_ptr,
    );
    partial.extend_from_slice(&encode_name(&[
        "truncated",
        "_refineid-stream",
        "_tcp",
        "local",
    ]));
    parse_mdns_response(&partial, None, &mut records);
    assert!(
        records.instances.is_empty(),
        "truncated trailing record must roll back earlier records in the same packet"
    );

    // 33 bare strings without `=` must still fail the 32-string TXT bound.
    let mut txt_rdata = Vec::new();
    for _ in 0..OVERFLOW_TXT_STRINGS {
        txt_rdata.push(1);
        txt_rdata.push(b'x');
    }
    let mut txt_pkt = vec![0_u8; HEADER_BYTES];
    txt_pkt[ANCOUNT_LOW_INDEX] = 1;
    push_rr_header(
        &mut txt_pkt,
        &["inst", "_refineid-stream", "_tcp", "local"],
        RR_TXT,
        &txt_rdata,
    );
    parse_mdns_response(&txt_pkt, None, &mut records);
    assert!(records.texts.is_empty());

    // Valid PTR followed by a malformed TXT record in the same packet must abort atomically.
    let mut mixed_pkt = vec![0_u8; HEADER_BYTES];
    mixed_pkt[ANCOUNT_LOW_INDEX] = TWO_ANSWERS;
    push_rr_header(
        &mut mixed_pkt,
        &["_refineid-stream", "_tcp", "local"],
        RR_PTR,
        &valid_ptr,
    );
    push_rr_header(
        &mut mixed_pkt,
        &["inst", "_refineid-stream", "_tcp", "local"],
        RR_TXT,
        &txt_rdata,
    );
    parse_mdns_response(&mixed_pkt, None, &mut records);
    assert!(
        records.instances.is_empty(),
        "malformed TXT record must abort valid PTR from the same packet"
    );
}
