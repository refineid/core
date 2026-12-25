// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{PinRetries, PinStatus, StatusWord, der_integer, der_octet_string};

const SHA384_DIGEST_LEN_U8: u8 = 48;
const SHORT_DER_HEADER_RESERVE: usize = 2;
const DER_TLV_HEADER_RESERVE: usize = 4;

pub(super) fn read_test_cert(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("test-certs")
        .join(name);
    std::fs::read(&path).expect("read test certificate fixture")
}

/// A reader that names itself after a pairing: local, and so never
/// routed to the remote sign path.
pub(super) fn impersonating_local_kind() -> super::super::SlotKind {
    super::super::SlotKind::Local {
        reader: refineid_pcsc::ReaderId::new("rapp:0123456789abcdef".to_owned()),
    }
}

pub(super) fn pair_id() -> super::super::RemoteSlotId {
    super::super::RemoteSlotId::parse(&"a5".repeat(crate::slot_kind::PAIR_ID_SIZE))
        .expect("valid pair id")
}

pub(super) fn context() -> refineid_remote::DisplayText {
    refineid_remote::DisplayText::new("alpha-desk".to_owned()).expect("bounded text")
}

/// A SHA-384 digest that is not a degenerate sentinel.
pub(super) fn sha384_digest() -> Vec<u8> {
    (1_u8..=SHA384_DIGEST_LEN_U8).collect()
}

/// Retry count of a pristine FINEID PIN.
pub(super) const RETRIES_PRISTINE: u8 = 5;

/// Retry count after one refused presentation.
pub(super) const RETRIES_ONE_SPENT: u8 = 4;

/// Lowest retry count at which an attempt is served with the last try spared.
pub(super) const RETRIES_FLOOR: u8 = 2;

/// Highest retry count refused by the retry floor (the last try).
pub(super) const RETRIES_BELOW_FLOOR: u8 = 1;

/// Lowest non-zero retry count refused by the retry floor.
pub(super) const RETRIES_LOCKDOWN_IMMINENT: u8 = 1;

pub(super) const DECIMAL_DIGIT_RADIX: u8 = 10;

/// Universal DER SEQUENCE tag (constructed, X.690 s8.9).
pub(super) const DER_TAG_SEQUENCE: u8 = 0x30;

/// Chunk size requested by `read_binary_der_object` for `EF.TokenInfo`.
pub(super) const TOKEN_INFO_READ_CHUNK: u8 = 0xDF;

/// Repeated signature checkouts exercised after a settled login.
pub(super) const REPEATED_SIGN_USES: usize = 3;

/// A synthetic card serial for the login settlement tests.
pub(super) const LOGIN_CARD_SERIAL: &str = "CARD-LOGIN-FULL-SERIAL";

pub(super) fn login_cache() -> super::super::PinSafetyCache {
    super::super::PinSafetyCache::new().expect("operating system random source is available")
}

pub(super) fn held_login_cache() -> super::super::PinSafetyCache {
    let mut cache = login_cache();
    cache
        .store_pin1(
            login_serial(),
            LOGIN_READER_EVENTS,
            refineid_auth::PinReferenceScheme::Citizen,
            random_pin(),
        )
        .expect("fresh random PIN1 is accepted into the cache");
    cache
}

/// The reader's card-event count across a login and its use.
pub(super) const LOGIN_READER_EVENTS: u32 = 0;

pub(super) fn login_serial() -> super::super::ChipSerial {
    super::super::ChipSerial::new(LOGIN_CARD_SERIAL.to_owned())
}

pub(super) fn random_digits() -> Vec<u8> {
    let mut digits = vec![0_u8; crate::pin::PinBytes::MAX_LENGTH];
    getrandom::fill(&mut digits).expect("operating system random source is available");
    for digit in &mut digits {
        *digit = b'0' + (*digit % DECIMAL_DIGIT_RADIX);
    }
    digits
}

pub(super) fn pin_from(digits: &[u8]) -> crate::pin::PinBytes {
    crate::pin::PinBytes::new(digits.to_vec()).expect("random digits satisfy the PIN policy")
}

pub(super) fn random_pin() -> crate::pin::PinBytes {
    pin_from(&random_digits())
}

pub(super) fn retries(count: u8) -> PinRetries {
    PinRetries::from_nibble(count).expect("test retry count fits the status-word nibble")
}

pub(super) fn remaining(count: u8) -> PinStatus {
    PinStatus::Remaining(retries(count))
}

/// Take the settled value out for one accepted VERIFY and one
/// completed operation, as a signature does.
pub(super) fn use_once(cache: &mut super::super::PinSafetyCache) {
    let checkout = cache
        .checkout_pin1(
            &login_serial(),
            LOGIN_READER_EVENTS,
            refineid_auth::PinReferenceScheme::Citizen,
            remaining(RETRIES_PRISTINE),
        )
        .expect("the settled value is checked out");
    let accepted: Result<super::super::VerifyOutcome, refineid_auth::AuthError<String>> =
        Ok(super::super::VerifyOutcome::Ok);
    let accepted = checkout
        .settle_verify(cache, &accepted)
        .expect("an accepted VERIFY leads to the operation");
    accepted.settle_operation::<String>(cache, None);
}

pub(super) fn apdu_response(body: &[u8], sw: StatusWord) -> refineid_apdu::ResponseApdu {
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    refineid_apdu::ResponseApdu {
        body: body.to_vec(),
        sw1,
        sw2,
    }
}

pub(super) fn select_pkcs15_wire() -> Vec<u8> {
    let aid = refineid_apdu::Aid::from_slice(refineid_pkcs15::PKCS15_AID)
        .expect("published PKCS#15 AID length is valid");
    refineid_apdu::iso7816::SelectByAidNoFci { aid }
        .into_apdu()
        .as_bytes()
        .to_vec()
}

pub(super) fn select_token_info_wire() -> Vec<u8> {
    refineid_apdu::iso7816::SelectEfNoFci {
        fid: refineid_pkcs15::EF_TOKEN_INFO_FID,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

pub(super) fn read_token_info_wire() -> Vec<u8> {
    let offset = refineid_apdu::iso7816::DirectOffset15::try_new(0)
        .expect("zero offset fits DirectOffset15");
    refineid_apdu::iso7816::ReadBinary {
        class: refineid_apdu::ApduClass::Plain,
        offset: refineid_apdu::iso7816::ReadBinaryOffset::Direct(offset),
        le: TOKEN_INFO_READ_CHUNK,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

pub(super) fn pin1_probe_wire() -> Vec<u8> {
    refineid_apdu::CommandApdu::case_1(refineid_apdu::CommandHeader {
        class: refineid_apdu::ApduClass::Plain,
        instruction: refineid_auth::verify::VERIFY_INS,
        p1: refineid_auth::verify::VERIFY_P1,
        p2: refineid_auth::PIN1_REFERENCE,
    })
    .as_bytes()
    .to_vec()
}

pub(super) fn token_info_der_fixture() -> Vec<u8> {
    token_info_for_serial(LOGIN_CARD_SERIAL)
}

pub(super) fn token_info_for_serial(serial: &str) -> Vec<u8> {
    let version = der_integer(&[1]);
    let serial = der_octet_string(serial.as_bytes());
    let content_len = version.len().saturating_add(serial.len());
    let mut out = Vec::with_capacity(content_len.saturating_add(SHORT_DER_HEADER_RESERVE));
    out.push(DER_TAG_SEQUENCE);
    super::super::push_der_len(&mut out, content_len);
    out.extend_from_slice(&version);
    out.extend_from_slice(&serial);
    out
}

pub(super) fn probe_only_steps(
    probe_reply: Result<refineid_apdu::ResponseApdu, String>,
) -> Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)> {
    vec![
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (pin1_probe_wire(), probe_reply),
    ]
}

pub(super) fn pre_verify_steps_with_probe(
    probe_reply: Result<refineid_apdu::ResponseApdu, String>,
) -> Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)> {
    let token_info = token_info_der_fixture();
    vec![
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (pin1_probe_wire(), probe_reply),
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            select_token_info_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_token_info_wire(),
            Ok(apdu_response(&token_info, StatusWord::Success)),
        ),
    ]
}

pub(super) fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_add(DER_TLV_HEADER_RESERVE));
    out.push(tag);
    super::super::push_der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}
