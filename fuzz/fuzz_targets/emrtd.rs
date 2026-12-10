// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! eMRTD borders: EF.COM, DG1 and DG2 contents and the outer-length
//! header decoder accept arbitrary bytes without panicking, and the
//! header decoder agrees with the BER decoder wherever both accept.

#![no_main]

use refineid_ber::BerTlvAny;
use refineid_emrtd::reader::MAX_EMRTD_FILE_BYTES;
use refineid_emrtd::{
    DataGroupInventory, ParsedMrzTd1, decode_outer_total_length, parse_card_face_image,
};

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    let _ = DataGroupInventory::parse(bytes);
    let _ = ParsedMrzTd1::parse(bytes);
    if let Some(image) = parse_card_face_image(bytes) {
        assert!(image.image_bytes().len() <= bytes.len());
    }
    let total = decode_outer_total_length(bytes);
    if let Some(total) = total {
        assert!(total <= MAX_EMRTD_FILE_BYTES);
    }
    if let (Some(total), Ok(record)) = (total, BerTlvAny::parse(bytes)) {
        assert_eq!(total, record.size());
    }
});
