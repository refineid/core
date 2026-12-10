// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! RAPP wire border: arbitrary authenticated plaintext presented to the
//! restricted deterministic-CBOR decoder and to the envelope decoder;
//! every accepted CBOR value re-encodes byte for byte, and both decoders
//! return a value or a typed error.

#![no_main]

use refineid_rapp::{Envelope, decode_deterministic_cbor, encode_deterministic_cbor};

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    if let Ok(value) = decode_deterministic_cbor(bytes) {
        let encoded = encode_deterministic_cbor(&value).expect("every decoded value re-encodes");
        assert_eq!(encoded, bytes, "accepted CBOR is already canonical");
    }
    let _ = Envelope::decode(bytes);
});
