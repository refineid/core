// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_ber::BerTag;

use super::{
    BerEncoder, CertificateSpec, DateTime, Integer, OctetString, Pin1, Pin2, Puk, ResponseApdu,
    Sequence, StatusWord, TestCurve, TestKey, TransportOutcome, UnvalidatedSecret, ZeroizeOnDrop,
    certificate,
};

/// Valid FINEID v4.2 citizen ATR (Thales IDPrime MD 940 / FINEID S1 v4.2).
pub(super) const FINEID_CITIZEN_ATR: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x05, 0x00, 0x11, 0x12, 0x24,
    0x60, 0x82, 0x90, 0x00,
];

/// Generic non-citizen ATR for organizational/Estonian tests.
pub(super) const GENERIC_T0_ATR: &[u8] = &[0x3B, 0x00];

/// GET DATA odd instruction (FINEID S1 v4.2 section 3.15.2).
pub(super) const GET_DATA_ODD_INS: u8 = 0xCB;

/// PIN container template tag (A0).
pub(super) const CONTAINER_TAG: u8 = 0xA0;

/// PIN reference tag inside GET DATA request (83).
pub(super) const REF_TAG: u8 = 0x83;

/// PIN changed tag high byte (DF).
pub(super) const PIN_CHANGED_HI: u8 = 0xDF;

/// PIN changed tag low byte (2F).
pub(super) const PIN_CHANGED_LO: u8 = 0x2F;

/// Offset of INS byte in an APDU. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
pub(super) const INS_OFFSET: usize = 1;

/// Offset of P1 byte in an APDU. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
pub(super) const P1_OFFSET: usize = 2;

/// Offset of P2 byte in an APDU. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
pub(super) const P2_OFFSET: usize = 3;

/// Offset of the reference byte in the GET DATA request payload.
pub(super) const GET_DATA_REF_OFFSET: usize = 9;

/// ISO 7816-4 instruction-not-supported status word.
pub(super) const SW_INS_NOT_SUPPORTED: u16 = 0x6D00;

/// TLV header length (tag + 1-byte length).
pub(super) const TLV_HEADER_LEN: usize = 2;

/// PKCS#15 `TokenInfo.version`.
pub(super) const TOKEN_VERSION: u8 = 0;

/// Initial card event count.
pub(super) const INITIAL_EVENTS: u32 = 0;

/// Serial number byte for test certificates.
pub(super) const CERT_SERIAL: u8 = 9;

/// Post-cutover validity year (2026-02-01, after 2026-01-13 cutover).
pub(super) const POST_CUTOVER_YEAR: u16 = 2026;

/// Post-cutover month (February).
pub(super) const POST_CUTOVER_MONTH: u8 = 2;

/// Pre-cutover validity year (2025-06-01, before 2026-01-13 cutover).
pub(super) const PRE_CUTOVER_YEAR: u16 = 2025;

/// Pre-cutover month (June).
pub(super) const PRE_CUTOVER_MONTH: u8 = 6;

/// End year for test certificates.
pub(super) const CERT_END_YEAR: u16 = 2030;

/// Day of month for test certificates.
pub(super) const CERT_DAY: u8 = 1;

/// Five tries left (pristine FINEID counter).
pub(super) const FIVE_RETRIES: u8 = 5;

/// Three tries left (pristine EstEID counter).
pub(super) const THREE_RETRIES: u8 = 3;

/// One try left (retry floor).
pub(super) const ONE_RETRY: u8 = 1;

/// Zero tries left.
pub(super) const ZERO_RETRIES: u8 = 0;

/// Exact digit count for preset activation PIN.
pub(super) const SEVEN_DIGITS: usize = 7;

/// Exact digit count for PUK activation code.
pub(super) const EIGHT_DIGITS: usize = 8;

pub(super) fn status_sw(sw: StatusWord) -> TransportOutcome {
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    TransportOutcome::Response(ResponseApdu {
        body: Vec::new(),
        sw1,
        sw2,
    })
}

pub(super) fn ok_body(body: Vec<u8>) -> TransportOutcome {
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
}

pub(super) fn encode_token_info(serial: &[u8]) -> Vec<u8> {
    let mut inner = BerEncoder::default();
    let int_tag = u8::try_from(Integer::TAG).expect("int tag");
    let oct_tag = u8::try_from(OctetString::TAG).expect("oct tag");
    let seq_tag = u8::try_from(Sequence::TAG).expect("seq tag");
    inner.push_tlv(int_tag, &[TOKEN_VERSION]).expect("version");
    inner.push_tlv(oct_tag, serial).expect("serial");
    refineid_ber::tlv(seq_tag, &inner.finish()).expect("seq")
}

pub(super) fn test_auth_cert(year: u16, month: u8) -> Vec<u8> {
    let key = TestKey::derive(TestCurve::P384, b"card-ops-auth-key");
    let issuer = TestKey::derive(TestCurve::P384, b"card-ops-auth-issuer");
    let spec = CertificateSpec {
        serial: CERT_SERIAL,
        subject: "Matti Meikalainen",
        issuer: "Test FINEID CA",
        not_before: DateTime::new(year, month, CERT_DAY, 0, 0, 0).expect("valid start"),
        not_after: DateTime::new(CERT_END_YEAR, month, CERT_DAY, 0, 0, 0).expect("valid end"),
        extensions: Vec::new(),
    };
    certificate(&spec, &key, &issuer)
}

pub(super) fn pin_container_body(reference: u8, changed: Option<bool>) -> Vec<u8> {
    let mut inner = vec![REF_TAG, 1, reference];
    if let Some(flag) = changed {
        inner.extend_from_slice(&[PIN_CHANGED_HI, PIN_CHANGED_LO, 1, u8::from(flag)]);
    }
    let mut out = Vec::with_capacity(inner.len() + TLV_HEADER_LEN);
    out.push(CONTAINER_TAG);
    out.push(u8::try_from(inner.len()).expect("short len"));
    out.extend_from_slice(&inner);
    out
}

pub(super) fn pin1(digits: &[u8]) -> Pin1 {
    Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec())).expect("pin1")
}

pub(super) fn pin2(digits: &[u8]) -> Pin2 {
    Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec())).expect("pin2")
}

pub(super) fn puk(digits: &[u8]) -> Puk {
    Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec())).expect("puk")
}

pub(super) fn require_zeroize_on_drop<T: ZeroizeOnDrop>() {}

pub(super) fn entry(
    digits: &[u8],
) -> Result<refineid_auth::ActivationInput, refineid_auth::CredentialInputError> {
    refineid_auth::ActivationInput::reconstruct(refineid_auth::UnvalidatedSecret::from_owned_bytes(
        digits.to_vec(),
    ))
}
