// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Envelope rejection conformance vectors.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

use std::{fs, path::PathBuf};

use refineid_rapp::{Envelope, WireValue, decode_deterministic_cbor};
use serde::Deserialize;

/// Number of rejected-envelope conformance vectors in the pinned corpus.
const EXPECTED_REJECTED_ENVELOPE_COUNT: usize = 14;
const HEX_CHARS_PER_BYTE: usize = 2;
const HEX_RADIX: u32 = 16;

#[derive(Deserialize)]
struct Corpus {
    rejected_envelope: Vec<RejectedEnvelope>,
}

#[derive(Deserialize)]
struct RejectedEnvelope {
    name: String,
    canonical_cbor_hex: String,
    error: String,
}

#[test]
fn malformed_or_unsupported_envelopes_match_the_versioned_corpus() {
    let corpus = load_corpus();
    assert_eq!(
        corpus.rejected_envelope.len(),
        EXPECTED_REJECTED_ENVELOPE_COUNT
    );
    let mut saw_operation = false;
    let mut saw_non_ping_session = false;
    for vector in corpus.rejected_envelope {
        let bytes = decode_hex(&vector.canonical_cbor_hex);
        if let Ok(WireValue::Map(map)) = decode_deterministic_cbor(&bytes)
            && let Some(WireValue::Text(message_type)) = map.get("type")
        {
            if message_type.starts_with("operation.") {
                saw_operation = true;
            } else if message_type.starts_with("session.") {
                saw_non_ping_session = true;
            }
        }
        let actual = match Envelope::decode(&bytes) {
            Ok(_) => "Accepted".to_owned(),
            Err(error) => format!("{error:?}"),
        };
        assert_eq!(actual, vector.error, "{}", vector.name);
    }
    assert!(
        saw_operation,
        "rejected_envelope corpus must cover an operation message"
    );
    assert!(
        saw_non_ping_session,
        "rejected_envelope corpus must cover a session message besides liveness.ping"
    );
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert!(
        value.len().is_multiple_of(HEX_CHARS_PER_BYTE),
        "hex input must have complete bytes"
    );
    let (pairs, _) = value.as_bytes().as_chunks::<HEX_CHARS_PER_BYTE>();
    pairs
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("ASCII hex");
            u8::from_str_radix(digits, HEX_RADIX).expect("valid hex")
        })
        .collect()
}

fn load_corpus() -> Corpus {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../Documentation/protocols/vectors/rapp-v26.12.25.json");
    serde_json::from_slice(&fs::read(path).expect("read RAPP corpus")).expect("decode RAPP corpus")
}
