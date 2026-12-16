// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{ProfileName, encode_pair_record};

use super::{
    PAIRING_BLOB_MAGIC, PAIRING_BLOB_VERSION, PairingCodecError, decode_pairing_record,
    encode_pairing_record, is_superseded,
};
use crate::ids::PairId;
use crate::store::PairingRecord;
use crate::store::fixtures::{PHONE_PLATFORM, pair_record};

/// A synthetic pair identifier.
const PAIR_ID: [u8; refineid_rapp::PAIR_ID_SIZE] = *b"synthetic-pair-7";
/// A synthetic authentication certificate.
const CERTIFICATE: &[u8] = b"synthetic authentication certificate";
/// The first encoding revision.
const FIRST_REVISION: u8 = 1;
/// A revision past the one this build reads.
const LATER_REVISION: u8 = PAIRING_BLOB_VERSION + 1;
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

/// `blob` with its revision replaced by `revision`.
fn at_revision(blob: &[u8], revision: u8) -> Vec<u8> {
    let mut rewritten = PAIRING_BLOB_MAGIC.to_vec();
    rewritten.push(revision);
    rewritten.extend_from_slice(blob.get(rewritten.len()..).expect("test fixture"));
    rewritten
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
fn rejects_a_later_revision_and_supersedes_only_earlier_ones() {
    let blob = encode_pairing_record(&sample()).expect("test fixture");
    let later = at_revision(&blob, LATER_REVISION);
    assert!(matches!(
        decode_pairing_record(&later),
        Err(PairingCodecError::UnsupportedVersion { found }) if found == LATER_REVISION
    ));
    assert!(!is_superseded(&later));
    assert!(!is_superseded(&blob));
    for earlier in FIRST_REVISION..PAIRING_BLOB_VERSION {
        let earlier_blob = at_revision(&blob, earlier);
        assert!(matches!(
            decode_pairing_record(&earlier_blob),
            Err(PairingCodecError::UnsupportedVersion { found }) if found == earlier
        ));
        assert!(is_superseded(&earlier_blob));
    }
}
