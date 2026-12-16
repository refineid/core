// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BLE_MINIMUM_ATT_MTU, BleSarError, BleSarReassembler, FragmentFlags, FragmentHeader,
    FragmentSequence, MessageLength, payload_capacity, segment,
};

const BLE_5_MAXIMUM_ATT_MTU: usize = 517;
const MULTI_FRAGMENT_MESSAGE_LEN: u16 = 1_500;
const INITIAL_CLOCK_MS: u64 = 0;
const SAMPLE_SINGLE_BYTE_LEN: usize = 1;
const SAMPLE_PAYLOAD_BYTE: u8 = 0x09;

#[test]
fn segmenting_then_reassembling_returns_the_message() {
    let capacity = payload_capacity(BLE_5_MAXIMUM_ATT_MTU, None).expect("capacity");
    let message: Vec<u8> = (0..MULTI_FRAGMENT_MESSAGE_LEN)
        .map(|value| value.to_le_bytes()[0])
        .collect();
    let mut reassembler = BleSarReassembler::new();
    let mut delivered = None;
    for fragment in segment(&message, capacity).expect("segment") {
        delivered = reassembler
            .receive(&fragment, capacity, INITIAL_CLOCK_MS)
            .expect("fragment accepted");
    }
    assert_eq!(delivered, Some(message));
    assert!(reassembler.is_idle());
}

#[test]
fn a_refused_fragment_leaves_the_machine_idle() {
    let capacity = payload_capacity(BLE_MINIMUM_ATT_MTU, None).expect("capacity");
    let unexpected_cont = FragmentHeader {
        total: MessageLength::try_from_len(SAMPLE_SINGLE_BYTE_LEN).expect("non-zero length"),
        sequence: FragmentSequence::INITIAL,
        flags: FragmentFlags::Cont,
    }
    .encode(&[SAMPLE_PAYLOAD_BYTE]);
    let mut reassembler = BleSarReassembler::new();
    assert_eq!(
        reassembler.receive(&unexpected_cont, capacity, INITIAL_CLOCK_MS),
        Err(BleSarError::UnexpectedInitialFragment)
    );
    assert!(reassembler.is_idle());
}
