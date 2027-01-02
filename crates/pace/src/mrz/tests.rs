// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{MrzKey, MrzKeyError, UnvalidatedMrzKey, compute_check_digit};
use crate::crypto::symmetric::{KdfParam, kdf_aes256};
use refineid_digest::Sha1;

const ICAO_WORKED_DOC_PADDED: &[u8] = b"L898902C<";
const ICAO_WORKED_DOB: &str = "690806";
const ICAO_WORKED_EXPIRY: &str = "940623";
const SYNTHETIC_DOB: &str = "800101";
const SYNTHETIC_SHORT_DOB: &str = "80010";
const SYNTHETIC_EXPIRY: &str = "300101";

/// ICAO Doc 9303 Part 11 Appendix D worked example (`L898902C<369080619406236`).
#[test]
fn icao_worked_example_matches_expected_seed_and_kpi() {
    assert_eq!(compute_check_digit(ICAO_WORKED_DOC_PADDED), Some(b'3'));
    assert_eq!(compute_check_digit(ICAO_WORKED_DOB.as_bytes()), Some(b'1'));
    assert_eq!(
        compute_check_digit(ICAO_WORKED_EXPIRY.as_bytes()),
        Some(b'6')
    );

    let expected_seed = Sha1::of(b"L898902C<369080619406236").into_bytes();
    let expected_kpi = kdf_aes256(&expected_seed, KdfParam::Password);

    // Short doc number without trailing '<' is right-padded automatically.
    let key = MrzKey::reconstruct(UnvalidatedMrzKey::from_fields(
        "l898902c".to_owned(),
        ICAO_WORKED_DOB.to_owned(),
        ICAO_WORKED_EXPIRY.to_owned(),
    ))
    .expect("valid ICAO worked example");
    assert_eq!(key.secret().0, expected_seed);
    assert_eq!(
        key.secret().pace_password_key().as_bytes(),
        expected_kpi.as_bytes()
    );
}

#[test]
fn rejects_invalid_fields_and_redacts_debug() {
    let raw = UnvalidatedMrzKey::from_fields(
        "AB1234567".to_owned(),
        SYNTHETIC_DOB.to_owned(),
        SYNTHETIC_EXPIRY.to_owned(),
    );
    assert_eq!(format!("{raw:?}"), "UnvalidatedMrzKey([redacted])");
    let key = MrzKey::reconstruct(raw).expect("valid MRZ key");
    assert_eq!(format!("{key:?}"), "MrzKey([redacted])");

    assert!(matches!(
        MrzKey::reconstruct(UnvalidatedMrzKey::from_fields(
            String::new(),
            SYNTHETIC_DOB.to_owned(),
            SYNTHETIC_EXPIRY.to_owned(),
        )),
        Err(MrzKeyError::InvalidDocumentNumber)
    ));
    assert!(matches!(
        MrzKey::reconstruct(UnvalidatedMrzKey::from_fields(
            "<<<<<<<<<".to_owned(),
            SYNTHETIC_DOB.to_owned(),
            SYNTHETIC_EXPIRY.to_owned(),
        )),
        Err(MrzKeyError::InvalidDocumentNumber)
    ));
    assert!(matches!(
        MrzKey::reconstruct(UnvalidatedMrzKey::from_fields(
            "AB1234567".to_owned(),
            SYNTHETIC_SHORT_DOB.to_owned(),
            SYNTHETIC_EXPIRY.to_owned(),
        )),
        Err(MrzKeyError::InvalidDateOfBirth)
    ));
    assert!(matches!(
        MrzKey::reconstruct(UnvalidatedMrzKey::from_fields(
            "AB1234567".to_owned(),
            SYNTHETIC_DOB.to_owned(),
            "30010X".to_owned(),
        )),
        Err(MrzKeyError::InvalidDateOfExpiry)
    ));
    // Expiry date remains strict digits (ICAO Doc 9303 Part 3 section 4.8).
    assert!(matches!(
        MrzKey::reconstruct(UnvalidatedMrzKey::from_fields(
            "AB1234567".to_owned(),
            SYNTHETIC_DOB.to_owned(),
            "30<<<<".to_owned(),
        )),
        Err(MrzKeyError::InvalidDateOfExpiry)
    ));
}

#[test]
fn accepts_partly_or_fully_unknown_date_of_birth_with_fillers() {
    for (dob, expected_mrz_info) in [
        ("75<<<<", b"L898902C<375<<<<49406236".as_slice()),
        ("<<<<<<", b"L898902C<3<<<<<<09406236".as_slice()),
    ] {
        let key = MrzKey::reconstruct(UnvalidatedMrzKey::from_fields(
            "L898902C".to_owned(),
            dob.to_owned(),
            ICAO_WORKED_EXPIRY.to_owned(),
        ))
        .expect("unknown DOB with '<' fillers is valid per ICAO 9303-3 §4.8");
        let expected_seed = Sha1::of(expected_mrz_info).into_bytes();
        assert_eq!(key.secret().0, expected_seed);
    }
}
