// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! RAPP wire border fuzz target: exercises deterministic CBOR decoding,
//! envelope + typed message decoding, unauthenticated bootstrap/offer
//! answers, routing preambles, CPace KC2 frame decoders, and BLE SAR
//! reassembly on arbitrary attacker-controlled bytes.

#![no_main]

use refineid_rapp::{
    BinaryFrame, BootstrapAnswer, Envelope, PairingOffer, RoutingPreamble, TransportProfile,
    TypedMessage, ble_sar::BleSarReassembler, decode_deterministic_cbor, decode_kc2_step1_frame,
    decode_kc2_step2_frame, decode_kc2_step3_frame, encode_deterministic_cbor,
};

/// Typical BLE ATT payload capacity used during fuzzing.
const BLE_FUZZ_CAPACITY: usize = 244;

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    if let Ok(value) = decode_deterministic_cbor(bytes) {
        let encoded = encode_deterministic_cbor(&value).expect("every decoded value re-encodes");
        assert_eq!(encoded, bytes, "accepted CBOR is already canonical");
    }
    if let Ok(envelope) = Envelope::decode(bytes) {
        let _ = TypedMessage::from_envelope(envelope, 0);
    }
    let _ = BootstrapAnswer::from_bootstrap(bytes, TransportProfile::Stream);
    let _ = BootstrapAnswer::from_bootstrap(bytes, TransportProfile::Ble);
    let _ = PairingOffer::from_cbor(bytes);
    let _ = RoutingPreamble::decode(TransportProfile::Stream, bytes);
    let _ = RoutingPreamble::decode(TransportProfile::Ble, bytes);
    if let Ok(frame) = BinaryFrame::reconstruct(bytes.to_vec()) {
        let _ = decode_kc2_step1_frame(&frame);
        let _ = decode_kc2_step2_frame(&frame);
        let _ = decode_kc2_step3_frame(&frame);
    }
    let mut reassembler = BleSarReassembler::new();
    for chunk in bytes.chunks(BLE_FUZZ_CAPACITY) {
        let _ = reassembler.receive(chunk, BLE_FUZZ_CAPACITY, 0);
    }
});
