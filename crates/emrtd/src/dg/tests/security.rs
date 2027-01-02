// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::{
    Dg14Bytes, Dg14SecurityInfo, Dg15Bytes, parse_dg14, parse_dg15_spki, pick_ca_ecdh_aes256_inputs,
};

/// BER `[APPLICATION 14]` wrapper tag for `EF.DG14` (ICAO Doc 9303 Part 10, data group tags).
pub(super) const DG14_TAG: u8 = 0x6E;
/// BER `[APPLICATION 15]` wrapper tag for `EF.DG15` (ICAO Doc 9303 Part 10, data group tags).
const DG15_TAG: u8 = 0x6F;
/// Universal constructed `SET` identifier octet (ITU-T X.690 section 8.11).
pub(super) const TAG_SET: u8 = 0x31;
/// Universal constructed `SEQUENCE` identifier octet (ITU-T X.690 section 8.9).
const TAG_SEQUENCE: u8 = 0x30;
/// Universal primitive `OBJECT IDENTIFIER` identifier octet (ITU-T X.690 section 8.19).
const TAG_OID: u8 = 0x06;
/// Universal primitive `INTEGER` identifier octet (ITU-T X.690 section 8.3).
const TAG_INTEGER: u8 = 0x02;
/// Universal primitive `BIT STRING` identifier octet (ITU-T X.690 section 8.6).
pub(super) const TAG_BIT_STRING: u8 = 0x03;
/// Universal primitive `OCTET STRING` identifier octet (ITU-T X.690 section 8.7).
const TAG_OCTET_STRING: u8 = 0x04;
/// Universal primitive `NULL` identifier octet (ITU-T X.690 section 8.8).
pub(super) const TAG_NULL: u8 = 0x05;
/// `id-ecPublicKey` OID content bytes (1.2.840.10045.2.1; RFC 5480 section 2.1.1).
const ID_EC_PUBLIC_KEY_OID: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// Chip Authentication v1 protocol version bytes (BSI TR-03110-3 section A.1.1.2).
pub(super) const CA_VERSION_1_BYTES: &[u8] = &[0x01];
/// Chip Authentication v2 protocol version bytes (BSI TR-03110-3 section A.1.1.2).
const CA_VERSION_2_BYTES: &[u8] = &[0x02];
/// Explicit `ECParameters.version` value `ecpVer1` (ANSI X9.62 / SEC 1 section C.2).
const ECP_VERSION_1_VALUE: &[u8] = &[0x01];
/// Invalid explicit `ECParameters.version` value (must be `1` per SEC 1 section C.2).
const ECP_VERSION_2_VALUE: &[u8] = &[0x02];
/// Minimal synthetic non-empty field/curve parameter octet for structural tests.
const SYNTHETIC_PARAM_OCTET: &[u8] = b"p";
/// Zero unused-bits octet for DER `BIT STRING` (ITU-T X.690 section 8.6.2.2).
pub(super) const BIT_STRING_ZERO_UNUSED: u8 = 0x00;
/// Non-zero unused-bits octet rejected by `ChipAuthPublicKey` (X.690 section 8.6.2.2).
const BIT_STRING_NONZERO_UNUSED: u8 = 0x01;
/// SEC 1 uncompressed EC point prefix octet (SEC 1 section 2.3.3).
const SEC1_UNCOMPRESSED_PREFIX: u8 = 0x04;
/// Expected valid DG14 entries in the explicit-`ECParameters` regression test.
const EXPECTED_EXPLICIT_EC_DG14_ENTRIES: usize = 2;
/// `id-PK-DH` OID content bytes (BSI TR-03110-3 section A.1).
const ID_PK_DH_OID: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x01];
/// `id-PK-ECDH` OID content bytes (BSI TR-03110-3 section A.1).
pub(super) const ID_PK_ECDH_OID: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x02];
/// `id-CA-ECDH-AES-CBC-CMAC-256` OID content bytes (BSI TR-03110-3 section A.1).
pub(super) const ID_CA_ECDH_AES256_OID: &[u8] =
    &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x04];
/// `id-CA-ECDH-AES-CBC-CMAC-256` with an extra trailing subidentifier octet (invalid).
const ID_CA_ECDH_AES256_EXTRA_OID: &[u8] = &[
    0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x04, 0x01,
];
/// `id-CA` followed by a single two-byte base-128 subidentifier (X.690 section 8.19.2).
const ID_CA_TWO_BYTE_ARC_OID: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x81, 0x04];
/// Number of `DG14` entries expected after skipping missing/malformed `id-PK-ECDH` SPKIs.
const EXPECTED_DG14_ENTRIES: usize = 5;

pub(super) fn oid_tlv(oid: &[u8]) -> Vec<u8> {
    refineid_ber::tlv(TAG_OID, oid).expect("oid tlv")
}

pub(super) fn int_tlv(val: &[u8]) -> Vec<u8> {
    refineid_ber::tlv(TAG_INTEGER, val).expect("int tlv")
}

pub(super) fn seq_tlv(parts: &[Vec<u8>]) -> Vec<u8> {
    refineid_ber::tlv(TAG_SEQUENCE, &parts.concat()).expect("seq")
}

#[test]
fn dg14_and_dg15_validate_oids_and_spki() {
    use refineid_cms::testkit::{TestCurve, TestKey};

    let dh_spki = TestKey::derive(TestCurve::P256, b"dg14-dh-decoy").spki();
    let ecdh_spki = TestKey::derive(TestCurve::P384, b"dg14-ecdh-key").spki();

    let empty_seq = refineid_ber::tlv(TAG_SEQUENCE, &[]).expect("empty seq");
    let pk_missing_spki = refineid_ber::tlv(TAG_SEQUENCE, &oid_tlv(ID_PK_ECDH_OID)).expect("seq");
    let pk_malformed_spki = seq_tlv(&[oid_tlv(ID_PK_ECDH_OID), empty_seq.clone()]);
    let ca_extended =
        refineid_ber::tlv(TAG_SEQUENCE, &oid_tlv(ID_CA_ECDH_AES256_EXTRA_OID)).expect("seq");
    let ca_two_byte_arc =
        refineid_ber::tlv(TAG_SEQUENCE, &oid_tlv(ID_CA_TWO_BYTE_ARC_OID)).expect("seq");
    let ca_valid = seq_tlv(&[oid_tlv(ID_CA_ECDH_AES256_OID), int_tlv(CA_VERSION_1_BYTES)]);
    let pk_dh = seq_tlv(&[oid_tlv(ID_PK_DH_OID), dh_spki]);
    let pk_ecdh = seq_tlv(&[oid_tlv(ID_PK_ECDH_OID), ecdh_spki.clone()]);
    let set_body = [
        pk_missing_spki,
        pk_malformed_spki,
        ca_extended,
        ca_two_byte_arc,
        ca_valid,
        pk_dh,
        pk_ecdh,
    ]
    .concat();
    let set = refineid_ber::tlv(TAG_SET, &set_body).expect("set tlv");
    let dg14_bytes = refineid_ber::tlv(DG14_TAG, &set).expect("dg14 tlv");
    let dg14 = Dg14Bytes::try_from(dg14_bytes.as_slice()).expect("dg14 parses");
    let entries = parse_dg14(dg14);
    assert_eq!(entries.len(), EXPECTED_DG14_ENTRIES);
    assert!(matches!(
        entries.first(),
        Some(Dg14SecurityInfo::Other { oid }) if oid.as_bytes() == ID_CA_ECDH_AES256_EXTRA_OID
    ));
    assert!(matches!(
        entries.get(1),
        Some(Dg14SecurityInfo::Other { oid }) if oid.as_bytes() == ID_CA_TWO_BYTE_ARC_OID
    ));
    let inputs =
        pick_ca_ecdh_aes256_inputs(&entries).expect("selects CA-ECDH-AES256 with id-PK-ECDH");
    assert_eq!(inputs.protocol_oid.as_bytes(), ID_CA_ECDH_AES256_OID);
    assert_eq!(inputs.protocol_label, "id-CA-ECDH-AES-CBC-CMAC-256");
    assert_eq!(inputs.key_id, None);
    let expected_point = refineid_cms::x509::SpkiDer::try_from(ecdh_spki.as_slice())
        .expect("valid test spki")
        .subject_public_key_bits()
        .to_vec();
    assert_eq!(inputs.public_key_point, expected_point);

    let bad_dg15_bytes = refineid_ber::tlv(DG15_TAG, &empty_seq).expect("dg15 tlv");
    let bad_dg15 = Dg15Bytes::try_from(bad_dg15_bytes.as_slice()).expect("dg15 envelope parses");
    assert!(parse_dg15_spki(bad_dg15).is_err());

    let good_dg15_bytes = refineid_ber::tlv(DG15_TAG, &ecdh_spki).expect("dg15 tlv");
    let good_dg15 = Dg15Bytes::try_from(good_dg15_bytes.as_slice()).expect("dg15 envelope parses");
    let parsed_spki = parse_dg15_spki(good_dg15).expect("valid dg15 spki");
    assert_eq!(parsed_spki.to_der(), ecdh_spki.as_slice());
}

#[test]
fn dg14_accepts_explicit_ec_parameters_and_rejects_malformed_ca_keys() {
    let oct_tlv = |val: &[u8]| refineid_ber::tlv(TAG_OCTET_STRING, val).expect("oct tlv");

    let build_explicit_ec_spki = |version: &[u8], unused_bits: u8, extra_param: bool| {
        let mut ec_params_parts = vec![
            int_tlv(version),
            seq_tlv(&[
                oid_tlv(ID_EC_PUBLIC_KEY_OID),
                int_tlv(SYNTHETIC_PARAM_OCTET),
            ]),
            seq_tlv(&[
                oct_tlv(SYNTHETIC_PARAM_OCTET),
                oct_tlv(SYNTHETIC_PARAM_OCTET),
            ]),
            oct_tlv(b"base"),
            int_tlv(b"ord"),
            int_tlv(ECP_VERSION_1_VALUE),
        ];
        if extra_param {
            ec_params_parts.push(int_tlv(ECP_VERSION_1_VALUE));
        }
        let alg_id = seq_tlv(&[oid_tlv(ID_EC_PUBLIC_KEY_OID), seq_tlv(&ec_params_parts)]);
        let mut bit_string_body = vec![unused_bits, SEC1_UNCOMPRESSED_PREFIX];
        bit_string_body.extend_from_slice(b"point");
        let key_bits = refineid_ber::tlv(TAG_BIT_STRING, &bit_string_body).expect("bit string");
        seq_tlv(&[alg_id, key_bits])
    };

    let ca_valid = seq_tlv(&[oid_tlv(ID_CA_ECDH_AES256_OID), int_tlv(CA_VERSION_1_BYTES)]);
    let pk_explicit_ok = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        build_explicit_ec_spki(ECP_VERSION_1_VALUE, BIT_STRING_ZERO_UNUSED, false),
    ]);
    let pk_bad_version = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        build_explicit_ec_spki(ECP_VERSION_2_VALUE, BIT_STRING_ZERO_UNUSED, false),
    ]);
    let pk_nonzero_unused = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        build_explicit_ec_spki(ECP_VERSION_1_VALUE, BIT_STRING_NONZERO_UNUSED, false),
    ]);
    let pk_extra_ec_field = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        build_explicit_ec_spki(ECP_VERSION_1_VALUE, BIT_STRING_ZERO_UNUSED, true),
    ]);
    let pk_missing_ec_params = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        seq_tlv(&[
            seq_tlv(&[oid_tlv(ID_EC_PUBLIC_KEY_OID)]),
            refineid_ber::tlv(
                TAG_BIT_STRING,
                &[BIT_STRING_ZERO_UNUSED, SEC1_UNCOMPRESSED_PREFIX],
            )
            .expect("bit string"),
        ]),
    ]);

    let set_body = [
        pk_bad_version,
        pk_nonzero_unused,
        pk_extra_ec_field,
        pk_missing_ec_params,
        ca_valid,
        pk_explicit_ok,
    ]
    .concat();
    let set = refineid_ber::tlv(TAG_SET, &set_body).expect("set tlv");
    let dg14_bytes = refineid_ber::tlv(DG14_TAG, &set).expect("dg14 tlv");
    let dg14 = Dg14Bytes::try_from(dg14_bytes.as_slice()).expect("dg14 parses");
    let entries = parse_dg14(dg14);
    assert_eq!(entries.len(), EXPECTED_EXPLICIT_EC_DG14_ENTRIES);

    let inputs =
        pick_ca_ecdh_aes256_inputs(&entries).expect("selects CA-ECDH-AES256 with explicit EC SPKI");
    assert_eq!(inputs.protocol_oid.as_bytes(), ID_CA_ECDH_AES256_OID);
    assert_eq!(inputs.protocol_label, "id-CA-ECDH-AES-CBC-CMAC-256");
    assert_eq!(inputs.key_id, None);
    let mut expected_point = vec![SEC1_UNCOMPRESSED_PREFIX];
    expected_point.extend_from_slice(b"point");
    assert_eq!(inputs.public_key_point, expected_point);
}

#[test]
fn dg14_pairs_ca_protocol_and_public_key_by_key_id() {
    use refineid_cms::testkit::{TestCurve, TestKey};

    /// `id-CA-ECDH-3DES-CBC-CBC` OID content bytes (BSI TR-03110-3 section A.1).
    const ID_CA_ECDH_3DES_OID: &[u8] =
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x01];
    /// Synthetic `keyId` for the decoy 3DES / P-256 entry.
    const DECOY_KEY_ID_BYTES: &[u8] = &[0x01];
    /// Synthetic `keyId` for the target AES-256 / P-384 entry.
    const TARGET_KEY_ID_BYTES: &[u8] = &[0x02];
    const TARGET_KEY_ID: u32 = 2;

    let key_1_spki = TestKey::derive(TestCurve::P256, b"dg14-ca-key-1").spki();
    let key_2_spki = TestKey::derive(TestCurve::P384, b"dg14-ca-key-2").spki();

    let pk_1 = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        key_1_spki,
        int_tlv(DECOY_KEY_ID_BYTES),
    ]);
    let pk_2 = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        key_2_spki.clone(),
        int_tlv(TARGET_KEY_ID_BYTES),
    ]);
    let ca_3des = seq_tlv(&[
        oid_tlv(ID_CA_ECDH_3DES_OID),
        int_tlv(CA_VERSION_1_BYTES),
        int_tlv(DECOY_KEY_ID_BYTES),
    ]);
    let ca_aes256 = seq_tlv(&[
        oid_tlv(ID_CA_ECDH_AES256_OID),
        int_tlv(CA_VERSION_1_BYTES),
        int_tlv(TARGET_KEY_ID_BYTES),
    ]);

    let set = refineid_ber::tlv(TAG_SET, &[pk_1, pk_2, ca_3des, ca_aes256].concat()).expect("set");
    let dg14_bytes = refineid_ber::tlv(DG14_TAG, &set).expect("dg14");
    let dg14 = Dg14Bytes::try_from(dg14_bytes.as_slice()).expect("dg14 parses");
    let entries = parse_dg14(dg14);

    let inputs = pick_ca_ecdh_aes256_inputs(&entries).expect("pairs AES-256 with keyId=2");
    assert_eq!(inputs.protocol_oid.as_bytes(), ID_CA_ECDH_AES256_OID);
    assert_eq!(inputs.key_id, Some(TARGET_KEY_ID));
    let expected_point = refineid_cms::x509::SpkiDer::try_from(key_2_spki.as_slice())
        .expect("valid key 2 spki")
        .subject_public_key_bits()
        .to_vec();
    assert_eq!(inputs.public_key_point, expected_point);
}

#[test]
fn dg14_rejects_malformed_overflowing_version_and_key_id_integers() {
    use refineid_cms::testkit::{TestCurve, TestKey};

    /// Two's-complement `-1` (negative, must not alias `255`).
    const NEGATIVE_ONE: &[u8] = &[0xFF];
    /// Non-minimal leading zero for `1` (X.690 section 8.3.2).
    const NON_MINIMAL_ONE: &[u8] = &[0x00, 0x01];
    /// `2^32` (overflows `u32`, must not wrap to `0`).
    const OVERFLOW_TWO_POW_32: &[u8] = &[0x01, 0x00, 0x00, 0x00, 0x00];
    /// `2^32 + 255` (overflows `u32`, must not wrap to `255`).
    const OVERFLOW_TWO_POW_32_PLUS_255: &[u8] = &[0x01, 0x00, 0x00, 0x00, 0xFF];
    /// Canonical DER encoding of `u32::MAX` (five-octet sign-padded magnitude).
    const CANONICAL_U32_MAX: &[u8] = &[0x00, 0xFF, 0xFF, 0xFF, 0xFF];
    /// Canonical DER encoding of `0`.
    const CANONICAL_ZERO: &[u8] = &[0x00];
    /// Canonical DER encoding of `255`.
    const CANONICAL_255: &[u8] = &[0x00, 0xFF];
    /// Expected number of accepted entries in the separate `u32::MAX` pair fixture.
    const EXPECTED_VALID_PAIR_ENTRIES: usize = 2;
    /// Expected surviving valid entries (`pk_zero`, `pk_255`, `ca_v2`) after dropping malformed ones.
    const EXPECTED_SURVIVING_ENTRIES: usize = 3;

    let spki = TestKey::derive(TestCurve::P384, b"dg14-int-validation").spki();
    let null_tlv = refineid_ber::tlv(TAG_NULL, &[]).expect("null");

    let malformed_entries = [
        // Missing mandatory version.
        seq_tlv(&[oid_tlv(ID_CA_ECDH_AES256_OID)]),
        // Non-minimal / negative / empty / overflowing versions.
        seq_tlv(&[oid_tlv(ID_CA_ECDH_AES256_OID), int_tlv(&[])]),
        seq_tlv(&[oid_tlv(ID_CA_ECDH_AES256_OID), int_tlv(NEGATIVE_ONE)]),
        seq_tlv(&[oid_tlv(ID_CA_ECDH_AES256_OID), int_tlv(NON_MINIMAL_ONE)]),
        seq_tlv(&[oid_tlv(ID_CA_ECDH_AES256_OID), int_tlv(OVERFLOW_TWO_POW_32)]),
        // Valid version with malformed / overflowing / non-INTEGER keyId or trailing TLV.
        seq_tlv(&[
            oid_tlv(ID_CA_ECDH_AES256_OID),
            int_tlv(CA_VERSION_1_BYTES),
            int_tlv(&[]),
        ]),
        seq_tlv(&[
            oid_tlv(ID_CA_ECDH_AES256_OID),
            int_tlv(CA_VERSION_1_BYTES),
            int_tlv(NEGATIVE_ONE),
        ]),
        seq_tlv(&[
            oid_tlv(ID_CA_ECDH_AES256_OID),
            int_tlv(CA_VERSION_1_BYTES),
            int_tlv(OVERFLOW_TWO_POW_32),
        ]),
        seq_tlv(&[
            oid_tlv(ID_CA_ECDH_AES256_OID),
            int_tlv(CA_VERSION_1_BYTES),
            int_tlv(OVERFLOW_TWO_POW_32_PLUS_255),
        ]),
        seq_tlv(&[
            oid_tlv(ID_CA_ECDH_AES256_OID),
            int_tlv(CA_VERSION_1_BYTES),
            null_tlv.clone(),
        ]),
        seq_tlv(&[
            oid_tlv(ID_CA_ECDH_AES256_OID),
            int_tlv(CA_VERSION_1_BYTES),
            int_tlv(CANONICAL_ZERO),
            null_tlv.clone(),
        ]),
        // Malformed PK keyId / trailing field.
        seq_tlv(&[oid_tlv(ID_PK_ECDH_OID), spki.clone(), int_tlv(NEGATIVE_ONE)]),
        seq_tlv(&[
            oid_tlv(ID_PK_ECDH_OID),
            spki.clone(),
            int_tlv(OVERFLOW_TWO_POW_32),
        ]),
        seq_tlv(&[
            oid_tlv(ID_PK_ECDH_OID),
            spki.clone(),
            int_tlv(CANONICAL_255),
            null_tlv,
        ]),
    ];

    let pk_zero = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        spki.clone(),
        int_tlv(CANONICAL_ZERO),
    ]);
    let pk_255 = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        spki.clone(),
        int_tlv(CANONICAL_255),
    ]);
    let ca_v2 = seq_tlv(&[
        oid_tlv(ID_CA_ECDH_AES256_OID),
        int_tlv(CA_VERSION_2_BYTES),
        int_tlv(CANONICAL_ZERO),
    ]);

    let mut set_parts = malformed_entries.to_vec();
    set_parts.extend([pk_zero, pk_255, ca_v2]);
    let set = refineid_ber::tlv(TAG_SET, &set_parts.concat()).expect("set");
    let dg14_bytes = refineid_ber::tlv(DG14_TAG, &set).expect("dg14");
    let entries = parse_dg14(Dg14Bytes::try_from(dg14_bytes.as_slice()).expect("dg14 parses"));
    assert_eq!(entries.len(), EXPECTED_SURVIVING_ENTRIES);
    assert_eq!(pick_ca_ecdh_aes256_inputs(&entries), None);

    // Canonical `u32::MAX` is accepted and pairs cleanly.
    let ca_max = seq_tlv(&[
        oid_tlv(ID_CA_ECDH_AES256_OID),
        int_tlv(CA_VERSION_1_BYTES),
        int_tlv(CANONICAL_U32_MAX),
    ]);
    let pk_max = seq_tlv(&[oid_tlv(ID_PK_ECDH_OID), spki, int_tlv(CANONICAL_U32_MAX)]);
    let max_set = refineid_ber::tlv(TAG_SET, &[ca_max, pk_max].concat()).expect("set");
    let max_dg14 = refineid_ber::tlv(DG14_TAG, &max_set).expect("dg14");
    let max_entries = parse_dg14(Dg14Bytes::try_from(max_dg14.as_slice()).expect("dg14 parses"));
    assert_eq!(max_entries.len(), EXPECTED_VALID_PAIR_ENTRIES);
    let inputs = pick_ca_ecdh_aes256_inputs(&max_entries).expect("u32::MAX keyId pairs");
    assert_eq!(inputs.key_id, Some(u32::MAX));
}
