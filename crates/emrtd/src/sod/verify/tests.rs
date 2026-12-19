// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DataGroupHashStatus, verify_sod_hashes};
use crate::sod::{DataGroupNumber, LdsSecurityObject};
use refineid_cms::signed_data::HashAlgorithm;
use refineid_digest::Sha256;

#[test]
fn verifies_matching_and_detects_tampered_data_groups() {
    let dg1 = b"DG1-SYNTHETIC-PAYLOAD";
    let dg2 = b"DG2-SYNTHETIC-PORTRAIT";
    let dg1_hash = Sha256::of(dg1);
    let dg2_hash = Sha256::of(dg2);
    let dg3_hash = Sha256::of(b"DG3-UNREAD-FINGERPRINT");

    let lds = LdsSecurityObject {
        hash_algorithm: HashAlgorithm::Sha256,
        data_group_hashes: vec![
            (DataGroupNumber::Dg2, dg2_hash.as_bytes()),
            (DataGroupNumber::Dg1, dg1_hash.as_bytes()),
            (DataGroupNumber::Dg3, dg3_hash.as_bytes()),
        ],
    };

    let ok = verify_sod_hashes(
        &lds,
        &[(DataGroupNumber::Dg1, dg1), (DataGroupNumber::Dg2, dg2)],
    );
    const EXPECTED_BOTH_MATCHED: usize = 2;
    assert!(ok.all_read_matched());
    assert_eq!(ok.matched_count(), EXPECTED_BOTH_MATCHED);
    assert_eq!(ok.mismatched_count(), 0);
    assert_eq!(
        ok.entries,
        vec![
            (DataGroupNumber::Dg1, DataGroupHashStatus::Matched),
            (DataGroupNumber::Dg2, DataGroupHashStatus::Matched),
            (DataGroupNumber::Dg3, DataGroupHashStatus::NotRead),
        ]
    );

    let tampered = b"DG1-TAMPERED-PAYLOAD!";
    let bad = verify_sod_hashes(
        &lds,
        &[
            (DataGroupNumber::Dg1, tampered),
            (DataGroupNumber::Dg2, dg2),
        ],
    );
    assert!(!bad.all_read_matched());
    assert_eq!(bad.matched_count(), 1);
    assert_eq!(bad.mismatched_count(), 1);
}
