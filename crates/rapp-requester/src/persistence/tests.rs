// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{ProfileName, encode_pair_record};

use super::{
    PAIRING_BLOB_MAGIC, PairingCodecError, WIRE_VERSION_BYTES, decode_pairing_record,
    encode_pairing_record, is_superseded,
};
use crate::ids::PairId;
use crate::store::PairingRecord;
use crate::store::fixtures::{PHONE_PLATFORM, pair_record};

/// A synthetic pair identifier.
const PAIR_ID: [u8; refineid_rapp::PAIR_ID_SIZE] = *b"synthetic-pair-7";
/// A synthetic authentication certificate.
const CERTIFICATE: &[u8] = b"synthetic authentication certificate";
/// A byte appended past the record's end.
const TRAILING: &[u8] = b"!";

fn sample() -> PairingRecord {
    PairingRecord::new(
        pair_record(
            PairId::from_array(PAIR_ID),
            vec![ProfileName::Authentication, ProfileName::DocumentSigning],
        ),
        PHONE_PLATFORM.to_owned(),
    )
    .expect("test fixture")
}

fn assert_same(left: &PairingRecord, right: &PairingRecord) {
    assert_eq!(left.pair_id(), right.pair_id());
    assert_eq!(left.state(), right.state());
    assert_eq!(
        encode_pair_record(left.pairing())
            .expect("test fixture")
            .as_bytes(),
        encode_pair_record(right.pairing())
            .expect("test fixture")
            .as_bytes()
    );
    assert_eq!(
        left.pairing().remote_static_public(),
        right.pairing().remote_static_public()
    );
    assert_eq!(left.pairing().profiles(), right.pairing().profiles());
    assert_eq!(left.pairing().grants_hash(), right.pairing().grants_hash());
    assert_eq!(left.peer_display_name(), right.peer_display_name());
    assert_eq!(left.peer_platform(), right.peer_platform());
}

#[test]
fn the_encoder_sizes_its_buffer_once() {
    let bare = PairingRecord::new(
        pair_record(PairId::from_array(PAIR_ID), vec![ProfileName::CardStatus]),
        PHONE_PLATFORM.to_owned(),
    )
    .expect("test fixture");
    for record in [sample(), bare] {
        let encoded = encode_pairing_record(&record).expect("test fixture");
        assert_eq!(encoded.capacity(), encoded.len());
    }
}

#[test]
fn round_trips_every_field() {
    let record = sample();
    let decoded = decode_pairing_record(&encode_pairing_record(&record).expect("test fixture"))
        .expect("test fixture");
    assert_same(&record, &decoded);
}

#[test]
fn rejects_a_foreign_blob() {
    assert!(matches!(
        decode_pairing_record(b"not a pairing record at all"),
        Err(PairingCodecError::BadMagic)
    ));
}

#[test]
fn rejects_a_truncated_blob() {
    let blob = encode_pairing_record(&sample()).expect("test fixture");
    let cut = blob
        .get(..blob.len().saturating_sub(TRAILING.len()))
        .expect("test fixture");
    assert!(matches!(
        decode_pairing_record(cut),
        Err(PairingCodecError::Truncated)
    ));
}

#[test]
fn rejects_trailing_bytes() {
    let mut blob = encode_pairing_record(&sample())
        .expect("test fixture")
        .to_vec();
    blob.extend_from_slice(TRAILING);
    assert!(matches!(
        decode_pairing_record(&blob),
        Err(PairingCodecError::TrailingBytes)
    ));
}

#[test]
fn no_blob_this_build_writes_holds_a_certificate() {
    let blob = encode_pairing_record(&sample()).expect("test fixture");
    assert!(!blob.windows(CERTIFICATE.len()).any(|w| w == CERTIFICATE));
}

#[test]
fn rejects_other_rapp_stamps_and_supersedes_only_earlier_ones() {
    let blob = encode_pairing_record(&sample()).expect("test fixture");
    let header = PAIRING_BLOB_MAGIC.len();
    let end = header + WIRE_VERSION_BYTES.len();
    assert_eq!(&blob[header..end], &WIRE_VERSION_BYTES);
    assert!(!is_superseded(&blob));
    assert!(!is_superseded(&blob[..end - 1]));
    assert!(matches!(
        decode_pairing_record(&blob[..end - 1]),
        Err(PairingCodecError::Truncated)
    ));
    let [year, month, day] = WIRE_VERSION_BYTES;
    for stamp in [[year, month, day - 1], [year, month, day + 1]] {
        let mut other = blob.clone();
        other[header..end].copy_from_slice(&stamp);
        assert!(matches!(
            decode_pairing_record(&other),
            Err(PairingCodecError::UnsupportedVersion { found }) if found == stamp
        ));
        assert_eq!(is_superseded(&other), stamp < WIRE_VERSION_BYTES);
    }
}
