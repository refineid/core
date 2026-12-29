// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DisplayName, EncodedPairRecord, EndpointRole, GrantsHash, PairId, PairRecord, ProfileName,
    RecordStoreError, decode_pair_record, encode_pair_record,
};
use crate::{GRANTS_HASH_SIZE, PAIR_ID_SIZE, X25519_KEY_SIZE};
use core::convert::Infallible;

const CREATED_AT_MS: u64 = 1_700_000_000_000;
const TEST_RECORD_ID_BYTE: u8 = 0x42;
const LOCAL_PRIVATE_OFFSET: u8 = 2;
const LOCAL_PUBLIC_OFFSET: u8 = 3;
const REMOTE_PUBLIC_OFFSET: u8 = 4;
const GRANTS_HASH_OFFSET: u8 = 5;

fn test_record(id_byte: u8) -> PairRecord {
    PairRecord::new(
        PairId::from_array([id_byte; PAIR_ID_SIZE]),
        EndpointRole::Proxy,
        [id_byte.wrapping_add(LOCAL_PRIVATE_OFFSET); X25519_KEY_SIZE],
        [id_byte.wrapping_add(LOCAL_PUBLIC_OFFSET); X25519_KEY_SIZE],
        [id_byte.wrapping_add(REMOTE_PUBLIC_OFFSET); X25519_KEY_SIZE],
        GrantsHash::from_array([id_byte.wrapping_add(GRANTS_HASH_OFFSET); GRANTS_HASH_SIZE]),
        vec![ProfileName::Authentication, ProfileName::CardStatus],
        name(PEER_NAME),
        CREATED_AT_MS,
    )
    .expect("valid pair record")
}

const PEER_NAME: &str = "macOS - example-host";
const RENAMED_PEER: &str = "macOS - renamed-host";

fn name(text: &str) -> DisplayName {
    DisplayName::parse(text.to_owned()).expect("a valid name")
}

#[test]
fn the_peer_name_round_trips_with_the_record() {
    let decoded =
        decode_pair_record(&encode_pair_record(&test_record(TEST_RECORD_ID_BYTE)).expect("encode"))
            .expect("decode");
    assert_eq!(decoded.peer_display_name(), &name(PEER_NAME));
}

#[test]
fn an_equal_name_stores_nothing() {
    let mut record = test_record(TEST_RECORD_ID_BYTE);
    let mut called = false;
    assert_eq!(
        record.record_peer_display_name(&name(PEER_NAME), |_| -> Result<(), Infallible> {
            called = true;
            Ok(())
        }),
        Ok(false)
    );
    assert!(!called, "an equal name stores nothing");
}

#[test]
fn a_new_name_is_stored_before_it_replaces_the_old_one() {
    let mut record = test_record(TEST_RECORD_ID_BYTE);
    let mut stored = None;
    assert_eq!(
        record.record_peer_display_name(&name(RENAMED_PEER), |encoded| {
            stored = Some(encoded.as_bytes().to_vec());
            Ok::<(), Infallible>(())
        }),
        Ok(true)
    );
    assert_eq!(record.peer_display_name(), &name(RENAMED_PEER));
    let stored = decode_pair_record(&EncodedPairRecord::from_stored(
        stored.expect("the new name is stored"),
    ))
    .expect("decode");
    assert_eq!(stored.peer_display_name(), &name(RENAMED_PEER));
}

#[test]
fn a_refused_store_keeps_the_old_name() {
    let mut record = test_record(TEST_RECORD_ID_BYTE);
    assert_eq!(
        record.record_peer_display_name(&name(RENAMED_PEER), |_| Err("store unavailable")),
        Err(RecordStoreError::Store("store unavailable"))
    );
    assert_eq!(record.peer_display_name(), &name(PEER_NAME));
}

#[test]
fn single_pair_record_round_trips() {
    let original = test_record(TEST_RECORD_ID_BYTE);
    let encoded = encode_pair_record(&original).expect("encode succeeds");
    let decoded = decode_pair_record(&encoded).expect("decode succeeds");

    assert_eq!(original.pair_id(), decoded.pair_id());
    assert_eq!(original.role(), decoded.role());
    assert_eq!(
        original.local_static_private(),
        decoded.local_static_private()
    );
    assert_eq!(
        original.local_static_public(),
        decoded.local_static_public()
    );
    assert_eq!(
        original.remote_static_public(),
        decoded.remote_static_public()
    );
    assert_eq!(original.grants_hash(), decoded.grants_hash());
    assert_eq!(original.profiles(), decoded.profiles());
    assert_eq!(original.created_at_ms(), decoded.created_at_ms());
    assert!(decoded.is_storage_confirmed());
}

#[test]
fn an_unconfirmed_record_round_trips_unconfirmed() {
    let original = test_record(TEST_RECORD_ID_BYTE).awaiting_storage_confirmation();
    assert!(!original.is_storage_confirmed());
    let encoded = encode_pair_record(&original).expect("encode succeeds");
    let decoded = decode_pair_record(&encoded).expect("decode succeeds");
    assert!(!decoded.is_storage_confirmed());
    assert!(decoded.storage_confirmed().is_storage_confirmed());
}

#[test]
fn the_codec_keeps_the_stored_form_in_custody() {
    let encoded: EncodedPairRecord =
        encode_pair_record(&test_record(TEST_RECORD_ID_BYTE)).expect("encode succeeds");
    assert_eq!(format!("{encoded:?}"), "EncodedPairRecord([redacted])");
    let reread = EncodedPairRecord::from_stored(encoded.as_bytes().to_vec());
    let decoded = decode_pair_record(&reread).expect("decode succeeds");
    assert_eq!(
        decoded.pair_id(),
        test_record(TEST_RECORD_ID_BYTE).pair_id()
    );
}

#[test]
fn a_pairing_for_another_rapp_stamp_is_refused() {
    let encoded = encode_pair_record(&test_record(TEST_RECORD_ID_BYTE)).expect("encode succeeds");
    let mut map = match crate::decode_deterministic_cbor(encoded.as_bytes()).expect("decodes") {
        crate::WireValue::Map(map) => Some(map),
        _ => None,
    }
    .expect("a pair record is a map");
    let (year, month, day) = crate::WIRE_VERSION;
    let stamp = crate::WireValue::Array(vec![
        crate::WireValue::Unsigned(u64::from(year)),
        crate::WireValue::Unsigned(u64::from(month)),
        crate::WireValue::Unsigned(u64::from(day)),
    ]);
    assert_eq!(map.get("format_version"), Some(&stamp));
    map.insert(
        "format_version".to_owned(),
        crate::WireValue::Array(vec![
            crate::WireValue::Unsigned(u64::from(year)),
            crate::WireValue::Unsigned(u64::from(month)),
            crate::WireValue::Unsigned(u64::from(day.saturating_add(1))),
        ]),
    );
    let other = crate::encode_deterministic_cbor(&crate::WireValue::Map(map)).expect("encodes");
    assert_eq!(
        decode_pair_record(&EncodedPairRecord::from_stored(other)).err(),
        Some(super::PairRecordCodecError::UnsupportedVersion)
    );
}

#[test]
fn a_private_key_of_the_wrong_length_is_refused() {
    let encoded = encode_pair_record(&test_record(TEST_RECORD_ID_BYTE)).expect("encode succeeds");
    let mut map = match crate::decode_deterministic_cbor(encoded.as_bytes()).expect("decodes") {
        crate::WireValue::Map(map) => Some(map),
        _ => None,
    }
    .expect("a pair record is a map");
    map.insert(
        super::LOCAL_STATIC_PRIVATE_KEY.to_owned(),
        crate::WireValue::Bytes(vec![TEST_RECORD_ID_BYTE; super::X25519_KEY_SIZE - 1]),
    );
    let short = crate::encode_deterministic_cbor(&crate::WireValue::Map(map)).expect("encodes");
    assert_eq!(
        decode_pair_record(&EncodedPairRecord::from_stored(short)).err(),
        Some(super::PairRecordCodecError::InvalidInput)
    );
}
