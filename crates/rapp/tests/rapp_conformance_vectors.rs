// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Verification of the versioned, implementation-independent RAPP corpus.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

use std::{collections::HashSet, fs, path::PathBuf};

use refineid_rapp::{
    ProfileName, WireValue, compute_grants_hash, decode_deterministic_cbor, derive_pair_id,
    derive_session_id, encode_deterministic_cbor,
};
use serde::Deserialize;

const CORPUS_REL_PATH: &str = "../../Documentation/protocols/vectors/rapp-v26.12.26.json";
const EXPECTED_DETERMINISTIC_CBOR_COUNT: usize = 15;
const EXPECTED_IDENTIFIER_DERIVATION_COUNT: usize = 2;
const EXPECTED_GRANTS_HASH_COUNT: usize = 3;
const EXPECTED_REJECTED_CBOR_COUNT: usize = 8;
const HEX_CHARS_PER_BYTE: usize = 2;
const HEX_RADIX: u32 = 16;

#[derive(Debug, Deserialize)]
struct Corpus {
    format: String,
    protocol_document_version: String,
    deterministic_cbor: Vec<CborVector>,
    identifier_derivation: Vec<IdentifierVector>,
    grants_hash: Vec<GrantsVector>,
    rejected_cbor: Vec<RejectedCborVector>,
}

#[derive(Debug, Deserialize)]
struct CborVector {
    name: String,
    value: CorpusValue,
    encoded_hex: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CorpusValue {
    Unsigned { value: u64 },
    Negative { value: i64 },
    Bytes { hex: String },
    Text { value: String },
    Array { items: Vec<Self> },
    Map { entries: Vec<CorpusMapEntry> },
    Bool { value: bool },
    Null,
}

#[derive(Clone, Debug, Deserialize)]
struct CorpusMapEntry {
    key: String,
    value: CorpusValue,
}

#[derive(Debug, Deserialize)]
struct IdentifierVector {
    name: String,
    handshake_hash_hex: String,
    pair_id_hex: String,
    session_id_hex: String,
}

#[derive(Debug, Deserialize)]
struct GrantsVector {
    name: String,
    profiles: Vec<String>,
    canonical_cbor_hex: String,
    sha256_hex: String,
}

#[derive(Debug, Deserialize)]
struct RejectedCborVector {
    name: String,
    encoded_hex: String,
    error: String,
}

#[test]
fn corpus_metadata_and_names_are_stable() {
    let corpus = corpus();
    assert_eq!(corpus.format, "fi.refineid.rapp.conformance");
    assert_eq!(corpus.protocol_document_version, "26.12.26");
    assert_eq!(
        corpus.deterministic_cbor.len(),
        EXPECTED_DETERMINISTIC_CBOR_COUNT
    );
    assert_eq!(
        corpus.identifier_derivation.len(),
        EXPECTED_IDENTIFIER_DERIVATION_COUNT
    );
    assert_eq!(corpus.grants_hash.len(), EXPECTED_GRANTS_HASH_COUNT);
    assert_eq!(corpus.rejected_cbor.len(), EXPECTED_REJECTED_CBOR_COUNT);

    let names = corpus
        .deterministic_cbor
        .iter()
        .map(|vector| vector.name.as_str())
        .chain(
            corpus
                .identifier_derivation
                .iter()
                .map(|vector| vector.name.as_str()),
        )
        .chain(corpus.grants_hash.iter().map(|vector| vector.name.as_str()))
        .chain(
            corpus
                .rejected_cbor
                .iter()
                .map(|vector| vector.name.as_str()),
        );
    let mut unique = HashSet::new();
    for name in names {
        assert!(unique.insert(name), "duplicate corpus vector name {name}");
    }
}

#[test]
fn deterministic_cbor_matches_golden_bytes_and_round_trips() {
    for vector in corpus().deterministic_cbor {
        let value = to_wire_value(vector.value);
        let expected = decode_hex(&vector.encoded_hex);
        let encoded = encode_deterministic_cbor(&value).expect("corpus value must encode");
        assert_eq!(encoded, expected, "{} encoded bytes", vector.name);
        let decoded = decode_deterministic_cbor(&expected).expect("golden CBOR must decode");
        assert_eq!(decoded, value, "{} decoded value", vector.name);
        assert_eq!(
            encode_deterministic_cbor(&decoded).expect("decoded value must re-encode"),
            expected,
            "{} canonical re-encoding",
            vector.name
        );
    }
}

#[test]
fn derived_identifiers_match_golden_values() {
    for vector in corpus().identifier_derivation {
        let handshake_hash = decode_hex(&vector.handshake_hash_hex);
        assert_eq!(
            derive_pair_id(&handshake_hash).as_bytes().as_slice(),
            decode_hex(&vector.pair_id_hex),
            "{} pair id",
            vector.name
        );
        assert_eq!(
            derive_session_id(&handshake_hash).as_bytes().as_slice(),
            decode_hex(&vector.session_id_hex),
            "{} session id",
            vector.name
        );
    }
}

#[test]
fn grants_hash_normalizes_profile_order_and_matches_golden_values() {
    for vector in corpus().grants_hash {
        let profiles = vector
            .profiles
            .iter()
            .map(|name| ProfileName::parse(name).expect("registered profile"))
            .collect::<Vec<_>>();
        let actual = compute_grants_hash(&profiles).expect("grants hash must compute");
        assert_eq!(
            actual.as_bytes().as_slice(),
            decode_hex(&vector.sha256_hex),
            "{} digest",
            vector.name
        );

        let mut canonical_names = vector.profiles.clone();
        canonical_names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        let preimage = WireValue::Array(canonical_names.into_iter().map(WireValue::Text).collect());
        assert_eq!(
            encode_deterministic_cbor(&preimage).expect("grants preimage must encode"),
            decode_hex(&vector.canonical_cbor_hex),
            "{} canonical preimage",
            vector.name
        );
    }
}

#[test]
fn forbidden_and_noncanonical_cbor_is_rejected_by_class() {
    for vector in corpus().rejected_cbor {
        let error = decode_deterministic_cbor(&decode_hex(&vector.encoded_hex))
            .expect_err("negative corpus value must be rejected");
        assert_eq!(format!("{error:?}"), vector.error, "{} error", vector.name);
    }
}

fn corpus() -> Corpus {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CORPUS_REL_PATH);
    let raw = fs::read_to_string(path).expect("read the checked-in RAPP corpus");
    serde_json::from_str(&raw).expect("the checked-in RAPP corpus must be valid JSON")
}

fn to_wire_value(value: CorpusValue) -> WireValue {
    match value {
        CorpusValue::Unsigned { value } => WireValue::Unsigned(value),
        CorpusValue::Negative { value } => WireValue::Negative(value),
        CorpusValue::Bytes { hex } => WireValue::Bytes(decode_hex(&hex)),
        CorpusValue::Text { value } => WireValue::Text(value),
        CorpusValue::Array { items } => {
            WireValue::Array(items.into_iter().map(to_wire_value).collect())
        }
        CorpusValue::Map { entries } => WireValue::Map(
            entries
                .into_iter()
                .map(|entry| (entry.key, to_wire_value(entry.value)))
                .collect(),
        ),
        CorpusValue::Bool { value } => WireValue::Bool(value),
        CorpusValue::Null => WireValue::Null,
    }
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert!(
        value.len().is_multiple_of(HEX_CHARS_PER_BYTE),
        "hex must have an even length"
    );
    let (pairs, _) = value.as_bytes().as_chunks::<HEX_CHARS_PER_BYTE>();
    pairs
        .iter()
        .map(|pair| {
            let pair = core::str::from_utf8(pair).expect("hex must be ASCII");
            u8::from_str_radix(pair, HEX_RADIX).expect("hex must contain only hexadecimal digits")
        })
        .collect()
}
