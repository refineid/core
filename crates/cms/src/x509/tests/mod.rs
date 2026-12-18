// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{Certificate, DateTime, X509Error, parse_path_basic_constraints};

mod part_1;

mod part_2;

mod part_3;

/// DER universal SEQUENCE tag octet -- X.690 sec.8.9.1:
/// constructed, tag number 16.
const TAG_SEQUENCE: u8 = 0x30;

/// DER universal SET tag octet (constructed, tag number 17)
/// -- the RDN `SET OF` wrapper (X.690 sec.8.12).
const TAG_SET: u8 = 0x31;

/// DER universal INTEGER tag octet (X.690 sec.8.3).
const TAG_INTEGER: u8 = 0x02;

/// DER universal UTF8String tag octet (tag number 12).
const TAG_UTF8_STRING: u8 = 0x0C;

/// DER UTCTime tag octet (tag number 23, X.690 sec.8.25).
const TAG_UTC_TIME: u8 = 0x17;

/// The TBS `[3] EXPLICIT` extensions-wrapper tag octet:
/// context-specific, constructed, number 3 (RFC 5280
/// sec.4.1.2.9).
const TAG_CONTEXT_EXPLICIT_3: u8 = 0xA3;

/// `[0] EXPLICIT { INTEGER 2 }` -- the TBS `version` field
/// naming X.509 v3 (RFC 5280 sec.4.1.2.1 encodes v3 as 2).
const VERSION_V3_EXPLICIT: &[u8] = &[0xA0, 0x03, 0x02, 0x01, 0x02];

/// DER `AlgorithmIdentifier` for sha256WithRSAEncryption
/// (OID 1.2.840.113549.1.1.11, RFC 8017) with NULL params.
const SIG_ALG_SHA256_WITH_RSA_DER: &[u8] = &[
    0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
];

/// `AttributeType` TLV for id-at-commonName (OID 2.5.4.3,
/// X.520 / RFC 5280 sec.4.1.2.4).
const ATTR_TYPE_COMMON_NAME_TLV: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];

/// Fixture TLV input for DER test builders.
#[derive(Clone, Copy)]
struct TlvFixture<'a> {
    /// ASN.1 tag octet.
    tag: u8,
    /// TLV value bytes.
    value: &'a [u8],
}

/// Fixture certificate parts for the parser tests.
#[derive(Clone, Copy)]
struct CertFixture<'a> {
    /// Optional explicit version TLV.
    version_explicit: Option<&'a [u8]>,
    /// Serial INTEGER value bytes.
    serial: &'a [u8],
    /// Issuer Name DER.
    issuer: &'a [u8],
    /// notBefore Time TLV.
    not_before: &'a [u8],
    /// notAfter Time TLV.
    not_after: &'a [u8],
    /// Subject Name DER.
    subject: &'a [u8],
    /// Optional extensions list bytes.
    extensions: Option<&'a [u8]>,
}

/// Build the smallest possible self-signed-looking certificate
/// DER from constituent pieces. The signature bytes are pure
/// padding -- this module doesn't verify them.
fn build_cert(fixture: CertFixture<'_>) -> Vec<u8> {
    /// BIT STRING TLV (zero unused bits) holding four opaque
    /// key bytes standing in for `subjectPublicKey` -- the
    /// parser never interprets the key material.
    const SPKI_KEY_BIT_STRING: &[u8] = &[0x03, 0x05, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
    /// BIT STRING TLV (zero unused bits) with four padding
    /// signature bytes -- this module doesn't verify them.
    const SIGNATURE_BIT_STRING: &[u8] = &[0x03, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];

    // Algorithm identifier: SEQUENCE { OID 1.2.840.113549.1.1.11 sha256WithRSAEncryption, NULL }
    let sig_alg = SIG_ALG_SHA256_WITH_RSA_DER;
    // SubjectPublicKeyInfo: SEQUENCE { sig_alg, BIT STRING (4 bytes) }
    let spki = {
        let mut v = Vec::new();
        v.push(TAG_SEQUENCE);
        let body: Vec<u8> = {
            let mut b = sig_alg.to_vec();
            b.extend_from_slice(SPKI_KEY_BIT_STRING);
            b
        };
        push_len(&mut v, body.len());
        v.extend_from_slice(&body);
        v
    };
    // validity: SEQUENCE { notBefore, notAfter }
    let validity = {
        let mut body = Vec::new();
        body.extend_from_slice(fixture.not_before);
        body.extend_from_slice(fixture.not_after);
        wrap(TlvFixture {
            tag: TAG_SEQUENCE,
            value: &body,
        })
    };
    // tbsCertificate body
    let mut tbs_body = Vec::new();
    if let Some(v) = fixture.version_explicit {
        tbs_body.extend_from_slice(v);
    }
    // fixture.serialNumber INTEGER
    tbs_body.extend_from_slice(&wrap(TlvFixture {
        tag: TAG_INTEGER,
        value: fixture.serial,
    }));
    tbs_body.extend_from_slice(sig_alg);
    tbs_body.extend_from_slice(fixture.issuer);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(fixture.subject);
    tbs_body.extend_from_slice(&spki);
    if let Some(ext_list_bytes) = fixture.extensions {
        // Extensions ::= SEQUENCE OF Extension -- wrap the
        // caller-supplied Extension list bytes in their outer
        // SEQUENCE, then in the [3] EXPLICIT TBSCertificate
        // wrapper.
        let ext_seq = wrap(TlvFixture {
            tag: TAG_SEQUENCE,
            value: ext_list_bytes,
        });
        let ext_wrap = wrap(TlvFixture {
            tag: TAG_CONTEXT_EXPLICIT_3,
            value: &ext_seq,
        });
        tbs_body.extend_from_slice(&ext_wrap);
    }
    let tbs = wrap(TlvFixture {
        tag: TAG_SEQUENCE,
        value: &tbs_body,
    });
    let mut outer_body = Vec::new();
    outer_body.extend_from_slice(&tbs);
    outer_body.extend_from_slice(sig_alg);
    outer_body.extend_from_slice(SIGNATURE_BIT_STRING);
    wrap(TlvFixture {
        tag: TAG_SEQUENCE,
        value: &outer_body,
    })
}

const DER_SHORT_FORM_CEILING: u8 = 0x80;

fn push_len(out: &mut Vec<u8>, n: usize) {
    /// X.690 sec.8.1.3.5 long-form length prefix: one
    /// length octet follows.
    const LONG_FORM_ONE_LENGTH_OCTET: u8 = 0x81;
    /// X.690 sec.8.1.3.5 long-form length prefix: two
    /// length octets follow.
    const LONG_FORM_TWO_LENGTH_OCTETS: u8 = 0x82;
    match u8::try_from(n) {
        Ok(short) if short < DER_SHORT_FORM_CEILING => out.push(short),
        Ok(short) => {
            out.push(LONG_FORM_ONE_LENGTH_OCTET);
            out.push(short);
        }
        Err(_) => {
            let long = u16::try_from(n).expect("test TLV lengths fit in u16");
            let [high_byte, low_byte] = long.to_be_bytes();
            out.push(LONG_FORM_TWO_LENGTH_OCTETS);
            out.push(high_byte);
            out.push(low_byte);
        }
    }
}

fn wrap(tlv: TlvFixture<'_>) -> Vec<u8> {
    /// Capacity headroom for a fixture TLV header: the tag
    /// octet plus at most three length octets from
    /// `push_len` (short or one/two-octet long form).
    const TLV_HEADER_CAPACITY: usize = 4;
    let mut v = Vec::with_capacity(tlv.value.len() + TLV_HEADER_CAPACITY);
    v.push(tlv.tag);
    push_len(&mut v, tlv.value.len());
    v.extend_from_slice(tlv.value);
    v
}

/// `CN=Hello`.
fn name_cn_hello() -> Vec<u8> {
    // ATV: SEQUENCE { OID 2.5.4.3, UTF8String "Hello" }
    let atv_body = {
        let mut b = ATTR_TYPE_COMMON_NAME_TLV.to_vec();
        b.extend_from_slice(&wrap(TlvFixture {
            tag: TAG_UTF8_STRING,
            value: b"Hello",
        }));
        b
    };
    let atv = wrap(TlvFixture {
        tag: TAG_SEQUENCE,
        value: &atv_body,
    });
    let rdn = wrap(TlvFixture {
        tag: TAG_SET,
        value: &atv,
    });
    wrap(TlvFixture {
        tag: TAG_SEQUENCE,
        value: &rdn,
    })
}

/// `CN=Sample Subject`.
fn name_cn_sample() -> Vec<u8> {
    let atv_body = {
        let mut b = ATTR_TYPE_COMMON_NAME_TLV.to_vec();
        b.extend_from_slice(&wrap(TlvFixture {
            tag: TAG_UTF8_STRING,
            value: b"Sample Subject",
        }));
        b
    };
    let atv = wrap(TlvFixture {
        tag: TAG_SEQUENCE,
        value: &atv_body,
    });
    let rdn = wrap(TlvFixture {
        tag: TAG_SET,
        value: &atv,
    });
    wrap(TlvFixture {
        tag: TAG_SEQUENCE,
        value: &rdn,
    })
}

/// A valid civil [`DateTime`] for time fixtures.
fn dt(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> DateTime {
    DateTime::new(year, month, day, hour, minute, second).expect("valid fixture date")
}

/// The `UTCTime` TLV for a fixture instant, encoded by der
/// (`YYMMDDHHMMSSZ`). Requires `dt` in the 1950..=2049 window.
fn utc_time(dt: DateTime) -> Vec<u8> {
    use spki::der::Encode as _;
    use spki::der::asn1::UtcTime;
    UtcTime::from_date_time(dt)
        .expect("fixture date in the UTCTime window")
        .to_der()
        .expect("UTCTime encodes")
}

/// The `GeneralizedTime` TLV for a fixture instant, encoded by
/// der (`YYYYMMDDHHMMSSZ`).
fn gen_time(dt: DateTime) -> Vec<u8> {
    use spki::der::Encode as _;
    use spki::der::asn1::GeneralizedTime;
    GeneralizedTime::from_date_time(dt)
        .to_der()
        .expect("GeneralizedTime encodes")
}

/// The kit key, the spec and the TBS of the strictness fixtures.
fn strictness_fixture() -> (crate::testkit::TestKey, Vec<u8>) {
    use crate::testkit::{self, CertificateSpec, TestCurve, TestKey};

    /// Serial of the fixture certificate.
    const SERIAL: u8 = 5;
    /// First validity day.
    const FIRST_DAY: u8 = 1;
    /// Last validity day.
    const LAST_DAY: u8 = 28;

    let key = TestKey::derive(TestCurve::P256, b"x509 strictness");
    let spec = CertificateSpec {
        serial: SERIAL,
        subject: "Strictness Test",
        issuer: "Strictness Test",
        not_before: testkit::day(FIRST_DAY),
        not_after: testkit::day(LAST_DAY),
        extensions: Vec::new(),
    };
    let tbs = testkit::tbs_certificate(&spec, &key, &key);
    (key, tbs)
}

/// `SEQUENCE { tbs, signatureAlgorithm, signature }` with the
/// signature value carried in a TLV of `tag` behind `unused_bits`.
fn certificate_with_signature_encoding(
    key: &crate::testkit::TestKey,
    tbs: &[u8],
    tag: u8,
    unused_bits: u8,
) -> Vec<u8> {
    use crate::testkit;

    let mut value = vec![unused_bits];
    value.extend_from_slice(&key.sign(tbs));
    let mut body = tbs.to_vec();
    body.extend_from_slice(&key.algorithm_identifier());
    body.extend_from_slice(&testkit::tlv(tag, &value));
    testkit::tlv(testkit::SEQUENCE, &body)
}
