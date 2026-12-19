// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_cms::oid::known;
use refineid_cms::signed_data::HashAlgorithm;

use super::{DataGroupNumber, EfSod, LdsSecurityObject};

const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_APP_23: u8 = 0x77;
const TAG_EXPLICIT_0: u8 = 0xA0;
const DG1_NUM: u8 = 1;
const DG14_NUM: u8 = 14;
const SAMPLE_HASH_BYTE: u8 = 0xAB;
const SAMPLE_HASH_LEN: usize = 32;
const CMS_SIGNED_DATA_V3: u8 = 3;
/// `id-ldsSecurityObject` OID content bytes (`2.23.136.1.1.1`; ICAO Doc
/// 9303-10 section 4.6.2).
const ID_LDS_SECURITY_OBJECT: &[u8] = &[0x67, 0x81, 0x08, 0x01, 0x01, 0x01];
const EXPECTED_DG_COUNT: usize = 2;
/// Context-specific `[0]` constructed tag for `SignedData.certificates` (RFC 5652 section 5.1).
const TAG_CERTIFICATES: u8 = 0xA0;

#[test]
fn parses_application_23_wrapped_sod_and_lds_inventory() {
    let dg1 = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[DG1_NUM]).expect("dg1 num"),
            refineid_ber::tlv(TAG_OCTET_STRING, &[SAMPLE_HASH_BYTE; SAMPLE_HASH_LEN])
                .expect("dg1 hash"),
        ]
        .concat(),
    )
    .expect("dg1");
    let dg14 = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[DG14_NUM]).expect("dg14 num"),
            refineid_ber::tlv(TAG_OCTET_STRING, &[SAMPLE_HASH_BYTE; SAMPLE_HASH_LEN])
                .expect("dg14 hash"),
        ]
        .concat(),
    )
    .expect("dg14");
    let lds = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[0_u8]).expect("lds ver"),
            refineid_ber::tlv(
                TAG_SEQUENCE,
                &refineid_ber::tlv(TAG_OID, known::SHA256.as_bytes()).expect("sha256 oid"),
            )
            .expect("hash alg"),
            refineid_ber::tlv(TAG_SEQUENCE, &[dg1, dg14].concat()).expect("dgh seq"),
        ]
        .concat(),
    )
    .expect("lds");

    let eci = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_OID, ID_LDS_SECURITY_OBJECT).expect("econtent oid"),
            refineid_ber::tlv(
                TAG_EXPLICIT_0,
                &refineid_ber::tlv(TAG_OCTET_STRING, &lds).expect("econtent octets"),
            )
            .expect("econtent wrap"),
        ]
        .concat(),
    )
    .expect("eci");
    let sd = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[CMS_SIGNED_DATA_V3]).expect("sd ver"),
            refineid_ber::tlv(TAG_SET, &[]).expect("digest algs"),
            eci,
            refineid_ber::tlv(TAG_SET, &[]).expect("signer infos"),
        ]
        .concat(),
    )
    .expect("sd");
    let ci = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_OID, known::SIGNED_DATA.as_bytes()).expect("sd oid"),
            refineid_ber::tlv(TAG_EXPLICIT_0, &sd).expect("ci wrap"),
        ]
        .concat(),
    )
    .expect("ci");
    let sod_der = refineid_ber::tlv(TAG_APP_23, &ci).expect("sod wrap");

    let sod = EfSod::parse(&sod_der).expect("parse EF.SOD");
    let parsed_lds =
        LdsSecurityObject::parse(sod.econtent_der.expect("eContent present")).expect("LDS");
    assert_eq!(parsed_lds.hash_algorithm, HashAlgorithm::Sha256);
    assert_eq!(parsed_lds.data_group_hashes.len(), EXPECTED_DG_COUNT);
    assert_eq!(parsed_lds.data_group_hashes[0].0.as_u8(), DG1_NUM);
    assert_eq!(parsed_lds.data_group_hashes[1].0.as_u8(), DG14_NUM);
}

fn make_dg_entry(num_bytes: &[u8]) -> Vec<u8> {
    refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, num_bytes).expect("dg num"),
            refineid_ber::tlv(TAG_OCTET_STRING, &[SAMPLE_HASH_BYTE; SAMPLE_HASH_LEN])
                .expect("dg hash"),
        ]
        .concat(),
    )
    .expect("dg entry")
}

fn make_lds(dgh_body: Vec<u8>) -> Vec<u8> {
    refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[0_u8]).expect("lds ver"),
            refineid_ber::tlv(
                TAG_SEQUENCE,
                &refineid_ber::tlv(TAG_OID, known::SHA256.as_bytes()).expect("sha256 oid"),
            )
            .expect("hash alg"),
            refineid_ber::tlv(TAG_SEQUENCE, &dgh_body).expect("dgh seq"),
        ]
        .concat(),
    )
    .expect("lds")
}

const TRAILING_GARBAGE_BYTE: u8 = 0x00;
const OUT_OF_RANGE_DG_HIGH: u8 = 17;
const ALIASING_DG1_BYTES: &[u8] = &[0x01, 0x00, 0x00, 0x00, DG1_NUM];

#[test]
fn lds_rejects_trailing_bytes_duplicates_and_aliasing_dg_numbers() {
    let dg1 = make_dg_entry(&[DG1_NUM]);

    // Trailing byte after LDSSecurityObject SEQUENCE.
    let mut with_trailing = make_lds(dg1.clone());
    with_trailing.push(TRAILING_GARBAGE_BYTE);
    assert!(LdsSecurityObject::parse(&with_trailing).is_err());

    // Duplicate DG1 entry.
    let dup_lds = make_lds([dg1.clone(), dg1].concat());
    assert!(LdsSecurityObject::parse(&dup_lds).is_err());

    // Multi-byte DG integer that would alias DG1 under wrapping_shl.
    let aliasing = make_lds(make_dg_entry(ALIASING_DG1_BYTES));
    assert!(LdsSecurityObject::parse(&aliasing).is_err());

    // Out-of-range DG number (0 and 17).
    assert!(LdsSecurityObject::parse(&make_lds(make_dg_entry(&[0]))).is_err());
    assert!(LdsSecurityObject::parse(&make_lds(make_dg_entry(&[OUT_OF_RANGE_DG_HIGH]))).is_err());

    // Non-SEQUENCE element inside dataGroupHashValues is rejected rather than skipped.
    let bogus = make_lds(refineid_ber::tlv(TAG_OCTET_STRING, &[0_u8]).expect("bogus"));
    assert!(LdsSecurityObject::parse(&bogus).is_err());

    // Wrong DG hash length for SHA-256 is rejected.
    let short_hash = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[DG1_NUM]).expect("dg num"),
            refineid_ber::tlv(TAG_OCTET_STRING, &[SAMPLE_HASH_BYTE]).expect("short hash"),
        ]
        .concat(),
    )
    .expect("short dg");
    assert!(LdsSecurityObject::parse(&make_lds(short_hash)).is_err());
}

#[test]
fn sod_rejects_wrong_econtent_type_and_non_sequence_certificate() {
    let wrong_eci = refineid_ber::tlv(
        TAG_SEQUENCE,
        &refineid_ber::tlv(TAG_OID, known::SHA256.as_bytes()).expect("wrong oid"),
    )
    .expect("wrong eci");
    let sd_wrong_oid = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[CMS_SIGNED_DATA_V3]).expect("ver"),
            refineid_ber::tlv(TAG_SET, &[]).expect("algs"),
            wrong_eci,
            refineid_ber::tlv(TAG_SET, &[]).expect("si"),
        ]
        .concat(),
    )
    .expect("sd");
    assert!(EfSod::parse(&sd_wrong_oid).is_err());

    let lds_eci = refineid_ber::tlv(
        TAG_SEQUENCE,
        &refineid_ber::tlv(TAG_OID, ID_LDS_SECURITY_OBJECT).expect("lds oid"),
    )
    .expect("eci");
    let bad_certs = refineid_ber::tlv(
        TAG_CERTIFICATES,
        &refineid_ber::tlv(TAG_OCTET_STRING, b"bad").expect("bad cert"),
    )
    .expect("certs");
    let sd_bad_cert = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[CMS_SIGNED_DATA_V3]).expect("ver"),
            refineid_ber::tlv(TAG_SET, &[]).expect("algs"),
            lds_eci,
            bad_certs,
            refineid_ber::tlv(TAG_SET, &[]).expect("si"),
        ]
        .concat(),
    )
    .expect("sd");
    assert!(EfSod::parse(&sd_bad_cert).is_err());
}

#[test]
fn sod_rejects_trailing_bytes_and_duplicate_signed_data_fields() {
    let eci = refineid_ber::tlv(
        TAG_SEQUENCE,
        &refineid_ber::tlv(TAG_OID, ID_LDS_SECURITY_OBJECT).expect("oid"),
    )
    .expect("eci");
    let sd_with_dup_signer_infos = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[CMS_SIGNED_DATA_V3]).expect("ver"),
            refineid_ber::tlv(TAG_SET, &[]).expect("algs"),
            eci.clone(),
            refineid_ber::tlv(TAG_SET, &[]).expect("si1"),
            refineid_ber::tlv(TAG_SET, &[]).expect("si2"),
        ]
        .concat(),
    )
    .expect("sd");
    assert!(EfSod::parse(&sd_with_dup_signer_infos).is_err());

    let mut sd_with_trailing = refineid_ber::tlv(
        TAG_SEQUENCE,
        &[
            refineid_ber::tlv(TAG_INTEGER, &[CMS_SIGNED_DATA_V3]).expect("ver"),
            refineid_ber::tlv(TAG_SET, &[]).expect("algs"),
            eci,
            refineid_ber::tlv(TAG_SET, &[]).expect("si"),
        ]
        .concat(),
    )
    .expect("sd");
    sd_with_trailing.push(TRAILING_GARBAGE_BYTE);
    assert!(EfSod::parse(&sd_with_trailing).is_err());
}

#[test]
fn data_group_number_round_trips_exact_icao_domain() {
    /// Minimum ICAO Doc 9303-10 section 4.7 data group number (`DG1`).
    const MIN_DG: u8 = 1;
    /// Maximum ICAO Doc 9303-10 section 4.7 data group number (`DG16`).
    const MAX_DG: u8 = 16;
    /// Zero is outside `DataGroupNumber ::= INTEGER (1..16)`.
    const BELOW_MIN_DG: u8 = 0;

    assert!(DataGroupNumber::from_u8(BELOW_MIN_DG).is_none());
    assert!(DataGroupNumber::from_u8(OUT_OF_RANGE_DG_HIGH).is_none());
    for num in MIN_DG..=MAX_DG {
        let dg = DataGroupNumber::from_u8(num).expect("valid ICAO DG number");
        assert_eq!(dg.as_u8(), num);
    }
}
