// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Byte-exact replay of the RAPP v26.12.25 §5.3 BLE SAR corpus, generated
//! independently of this crate.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

use std::{fs, path::PathBuf};

use refineid_rapp::ble_sar::{BleSarError, BleSarReassembler, payload_capacity, segment};
use serde::Deserialize;

const CORPUS_REL_PATH: &str = "../../Documentation/protocols/vectors/rapp-ble-sar-v26.12.25.json";

#[derive(Deserialize)]
struct Corpus {
    format: String,
    protocol_document_version: String,
    header_size: usize,
    reassembly_timeout_ms: u64,
    capacity: Vec<CapacityVector>,
    segmentation: Vec<SegmentationVector>,
    receive: Vec<ReceiveVector>,
}

#[derive(Deserialize)]
struct CapacityVector {
    negotiated_att_mtu: usize,
    platform_value_limit: Option<usize>,
    capacity: Option<usize>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct SegmentationVector {
    name: String,
    capacity: usize,
    message_hex: String,
    fragments_hex: Vec<String>,
}

#[derive(Deserialize)]
struct Fragment {
    hex: String,
    at_ms: u64,
}

#[derive(Deserialize)]
struct ReceiveVector {
    name: String,
    capacity: usize,
    fragments: Vec<Fragment>,
    messages_hex: Vec<String>,
    error: Option<String>,
    at_fragment: Option<usize>,
}

fn corpus() -> Corpus {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CORPUS_REL_PATH);
    let raw = fs::read_to_string(path).expect("read the checked-in SAR corpus");
    serde_json::from_str(&raw).expect("the checked-in SAR corpus must be valid JSON")
}

/// The corpus's snake-case name for a receive rule.
fn error_name(error: BleSarError) -> &'static str {
    match error {
        BleSarError::AttMtuTooSmall => "att_mtu_too_small",
        BleSarError::EmptyFragment => "empty_fragment",
        BleSarError::FirstFragmentNotShorterThanTotal => "first_fragment_not_shorter_than_total",
        BleSarError::FirstFragmentTooShort => "first_fragment_too_short",
        BleSarError::FragmentOverCapacity => "fragment_over_capacity",
        BleSarError::HeaderTruncated => "header_truncated",
        BleSarError::IllegalFlags => "illegal_flags",
        BleSarError::IllegalTransition => "illegal_transition",
        BleSarError::IncompleteAtLast => "incomplete_at_last",
        BleSarError::InvalidCapacity => "invalid_capacity",
        BleSarError::InvalidMessageLength => "invalid_message_length",
        BleSarError::NonFinalFragmentTooShort => "non_final_fragment_too_short",
        BleSarError::Overflow => "overflow",
        BleSarError::ReassemblyTimeout => "reassembly_timeout",
        BleSarError::ReservedBitsSet => "reserved_bits_set",
        BleSarError::SequenceMismatch => "sequence_mismatch",
        BleSarError::SequenceOutOfBounds => "sequence_out_of_bounds",
        BleSarError::SingleLengthMismatch => "single_length_mismatch",
        BleSarError::TotalLengthChanged => "total_length_changed",
        BleSarError::UnexpectedInitialFragment => "unexpected_initial_fragment",
        BleSarError::ZeroTotalLength => "zero_total_length",
    }
}

#[test]
fn corpus_names_this_profile() {
    let corpus = corpus();
    assert_eq!(corpus.format, "fi.refineid.rapp.ble-sar-vectors");
    assert_eq!(corpus.protocol_document_version, "26.12.25");
    assert_eq!(
        corpus.header_size,
        refineid_rapp::ble_sar::BLE_SAR_HEADER_SIZE
    );
    assert_eq!(
        corpus.reassembly_timeout_ms,
        refineid_rapp::ble_sar::BLE_SAR_REASSEMBLY_TIMEOUT_MS
    );
}

#[test]
fn capacities_follow_the_formula() {
    for vector in corpus().capacity {
        let actual = payload_capacity(vector.negotiated_att_mtu, vector.platform_value_limit);
        assert!(
            vector.capacity.is_some() != vector.error.is_some(),
            "capacity vector must name either a capacity or an error"
        );
        if let Some(expected) = vector.capacity {
            assert_eq!(actual, Ok(expected));
        } else if let Some(name) = vector.error.as_deref() {
            assert_eq!(actual.map_err(error_name), Err(name));
        }
    }
}

#[test]
fn segmentation_is_byte_exact() {
    for vector in corpus().segmentation {
        let message = hex::decode(&vector.message_hex).expect("valid hex");
        let fragments: Vec<String> = segment(&message, vector.capacity)
            .expect("segmentation vector succeeds")
            .iter()
            .map(hex::encode)
            .collect();
        assert_eq!(fragments, vector.fragments_hex, "{}", vector.name);
    }
}

#[test]
fn receive_rules_match_every_vector() {
    for vector in corpus().receive {
        let mut reassembler = BleSarReassembler::new();
        let mut delivered = Vec::new();
        let mut failure = None;
        for (index, fragment) in vector.fragments.iter().enumerate() {
            let bytes = hex::decode(&fragment.hex).expect("valid hex");
            match reassembler.receive(&bytes, vector.capacity, fragment.at_ms) {
                Ok(Some(message)) => delivered.push(hex::encode(message)),
                Ok(None) => {}
                Err(error) => {
                    failure = Some((index, error_name(error)));
                    break;
                }
            }
        }
        assert_eq!(delivered, vector.messages_hex, "{} messages", vector.name);
        assert_eq!(
            failure,
            vector.error.as_deref().map(|name| (
                vector.at_fragment.expect("an error names its fragment"),
                name
            )),
            "{} error",
            vector.name
        );
        if failure.is_some() {
            assert!(reassembler.is_idle(), "{} leaves state behind", vector.name);
        }
    }
}
