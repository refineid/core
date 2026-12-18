// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_cms::identity::{FirstName, SecondName, Surname};

use super::{
    Dg11FullName, Dg14Bytes, Dg14SecurityInfo, Dg15Bytes, EmrtdConsistencyInputs, ParsedMrz,
    TypedMrzError, parse_dg14, parse_dg15_spki, pick_ca_ecdh_aes256_inputs,
    verify_emrtd_consistency,
};
use crate::iso8601::{DateOfBirth, YYYYMMDD_LEN};

/// BER `[APPLICATION 14]` wrapper tag for `EF.DG14` (ICAO Doc 9303 Part 10, data group tags).
const DG14_TAG: u8 = 0x6E;
/// BER `[APPLICATION 15]` wrapper tag for `EF.DG15` (ICAO Doc 9303 Part 10, data group tags).
const DG15_TAG: u8 = 0x6F;
/// Universal constructed `SET` identifier octet (ITU-T X.690 section 8.11).
const TAG_SET: u8 = 0x31;
/// Universal constructed `SEQUENCE` identifier octet (ITU-T X.690 section 8.9).
const TAG_SEQUENCE: u8 = 0x30;
/// Universal primitive `OBJECT IDENTIFIER` identifier octet (ITU-T X.690 section 8.19).
const TAG_OID: u8 = 0x06;
/// `id-PK-DH` OID content bytes (BSI TR-03110-3 section A.1).
const ID_PK_DH_OID: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x01];
/// `id-PK-ECDH` OID content bytes (BSI TR-03110-3 section A.1).
const ID_PK_ECDH_OID: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x02];
/// `id-CA-ECDH-AES-CBC-CMAC-256` OID content bytes (BSI TR-03110-3 section A.1).
const ID_CA_ECDH_AES256_OID: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x04];
/// `id-CA-ECDH-AES-CBC-CMAC-256` with an extra trailing subidentifier octet (invalid).
const ID_CA_ECDH_AES256_EXTRA_OID: &[u8] = &[
    0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x04, 0x01,
];
/// `id-CA` followed by a single two-byte base-128 subidentifier (X.690 section 8.19.2).
const ID_CA_TWO_BYTE_ARC_OID: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x81, 0x04];
/// Number of `DG14` entries expected after skipping missing/malformed `id-PK-ECDH` SPKIs.
const EXPECTED_DG14_ENTRIES: usize = 5;

const SAMPLE_TD1: &str = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";

/// Holder date of birth matching `SAMPLE_TD1`, in DG11 `YYYYMMDD` wire format.
const SAMPLE_DG11_DOB_WIRE: [u8; YYYYMMDD_LEN] = *b"19850714";

#[test]
fn td1_mrz_rejects_bad_check_digits() {
    let bad_doc = "\
IDFIN1234567890<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
    assert_eq!(
        ParsedMrz::parse_td1(bad_doc),
        Err(TypedMrzError::CheckDigit("document_number"))
    );

    let bad_dob = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507140<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
    assert_eq!(
        ParsedMrz::parse_td1(bad_dob),
        Err(TypedMrzError::CheckDigit("date_of_birth"))
    );

    let bad_exp = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102287FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
    assert_eq!(
        ParsedMrz::parse_td1(bad_exp),
        Err(TypedMrzError::CheckDigit("date_of_expiry"))
    );

    let bad_composite = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<2\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
    assert_eq!(
        ParsedMrz::parse_td1(bad_composite),
        Err(TypedMrzError::CheckDigit("composite"))
    );
}

#[test]
fn td1_mrz_and_consistency_check_match_finnish_transliteration() {
    let mrz = ParsedMrz::parse_td1(SAMPLE_TD1).expect("TD1 parse");
    assert_eq!(mrz.issuing_country.as_str(), "FIN");
    assert_eq!(mrz.primary_identifier.as_str(), "MAEKI");
    assert_eq!(mrz.secondary_identifier.as_str(), "MATTI<JOHANNES");

    let cert_sn = Surname::new("Mäki".to_owned()).expect("surname");
    let cert_first = FirstName::new("Matti".to_owned()).expect("first");
    let cert_second = SecondName::new("Johannes".to_owned()).expect("second");
    let dg11_name = Dg11FullName::new("Mäki<<Matti<Johannes".to_owned()).expect("dg11 name");
    let dg11_dob = DateOfBirth::from_yyyymmdd(SAMPLE_DG11_DOB_WIRE).expect("dob");

    let verdict = verify_emrtd_consistency(EmrtdConsistencyInputs {
        cert_surname: Some(&cert_sn),
        cert_first: Some(&cert_first),
        cert_second: Some(&cert_second),
        cert_additional: &[],
        dg11_full_name: Some(&dg11_name),
        dg11_dob: Some(&dg11_dob),
        mrz_primary: Some(&mrz.primary_identifier),
        mrz_secondary: Some(&mrz.secondary_identifier),
        mrz_dob: Some(&mrz.date_of_birth),
    });
    assert_eq!(verdict.cert_matches_dg11_surname, Some(true));
    assert_eq!(verdict.cert_matches_dg11_given, Some(true));
    assert_eq!(verdict.cert_transliterates_to_mrz_surname, Some(true));
    assert_eq!(verdict.cert_transliterates_to_mrz_given, Some(true));
    assert_eq!(verdict.mrz_dob_matches_dg11_dob, Some(true));
}

#[test]
fn dg14_and_dg15_validate_oids_and_spki() {
    use refineid_cms::testkit::{TestCurve, TestKey};

    let oid_tlv = |oid: &[u8]| refineid_ber::tlv(TAG_OID, oid).expect("oid tlv");
    let dh_spki = TestKey::derive(TestCurve::P256, b"dg14-dh-decoy").spki();
    let ecdh_spki = TestKey::derive(TestCurve::P384, b"dg14-ecdh-key").spki();

    // Missing or malformed SPKI on id-PK-ECDH is skipped; extended id-CA OID and
    // single two-byte arc under id-CA fall into Other; pick_ca_ecdh_aes256_inputs
    // skips id-PK-DH and picks id-PK-ECDH.
    let empty_seq = refineid_ber::tlv(TAG_SEQUENCE, &[]).expect("empty seq");
    let pk_missing_spki = refineid_ber::tlv(TAG_SEQUENCE, &oid_tlv(ID_PK_ECDH_OID)).expect("seq");
    let pk_malformed_spki = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[oid_tlv(ID_PK_ECDH_OID), empty_seq.clone()].concat(),
    )
    .expect("seq");
    let ca_extended =
        refineid_ber::tlv(TAG_SEQUENCE, &oid_tlv(ID_CA_ECDH_AES256_EXTRA_OID)).expect("seq");
    let ca_two_byte_arc =
        refineid_ber::tlv(TAG_SEQUENCE, &oid_tlv(ID_CA_TWO_BYTE_ARC_OID)).expect("seq");
    let ca_valid = refineid_ber::tlv(TAG_SEQUENCE, &oid_tlv(ID_CA_ECDH_AES256_OID)).expect("seq");
    let pk_dh =
        refineid_ber::tlv(TAG_SEQUENCE, &[oid_tlv(ID_PK_DH_OID), dh_spki].concat()).expect("seq");
    let pk_ecdh = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[oid_tlv(ID_PK_ECDH_OID), ecdh_spki.clone()].concat(),
    )
    .expect("seq");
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
    let (proto_oid, proto_label, point_bytes) =
        pick_ca_ecdh_aes256_inputs(&entries).expect("selects CA-ECDH-AES256 with id-PK-ECDH");
    assert_eq!(proto_oid.as_bytes(), ID_CA_ECDH_AES256_OID);
    assert_eq!(proto_label, "id-CA-ECDH-AES-CBC-CMAC-256");
    let expected_point = refineid_cms::x509::SpkiDer::try_from(ecdh_spki.as_slice())
        .expect("valid test spki")
        .subject_public_key_bits()
        .to_vec();
    assert_eq!(point_bytes, expected_point);

    let bad_dg15_bytes = refineid_ber::tlv(DG15_TAG, &empty_seq).expect("dg15 tlv");
    let bad_dg15 = Dg15Bytes::try_from(bad_dg15_bytes.as_slice()).expect("dg15 envelope parses");
    assert!(parse_dg15_spki(bad_dg15).is_err());

    let good_dg15_bytes = refineid_ber::tlv(DG15_TAG, &ecdh_spki).expect("dg15 tlv");
    let good_dg15 = Dg15Bytes::try_from(good_dg15_bytes.as_slice()).expect("dg15 envelope parses");
    let parsed_spki = parse_dg15_spki(good_dg15).expect("valid dg15 spki");
    assert_eq!(parsed_spki.as_der(), ecdh_spki.as_slice());
}
