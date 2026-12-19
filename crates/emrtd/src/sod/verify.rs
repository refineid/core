// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `EF.SOD` data-group hash verification (ICAO Doc 9303 Part 11 section 5.2).
//!
//! Computes the declared SHA-2 digest over every read eMRTD data group and
//! compares it in constant time against the hash recorded in `EF.SOD`'s
//! `LDSSecurityObject`.

use refineid_cms::signed_data::HashAlgorithm;
use refineid_digest::{Sha256, Sha384, Sha512};

use super::{DataGroupNumber, LdsSecurityObject};

/// Outcome of checking one `EF.SOD` data-group entry against the bytes read
/// from the chip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataGroupHashStatus {
    /// Read data-group digest matched `EF.SOD`.
    Matched,
    /// Read data-group digest did not match `EF.SOD` (tampered or corrupted).
    Mismatched,
    /// Listed in `EF.SOD` but not read in this session (e.g. EAC-protected `DG3`).
    NotRead,
}

/// Summary of checking all `EF.SOD` data-group hashes against read DG files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SodHashVerification {
    /// Hash algorithm declared by `LDSSecurityObject`.
    pub hash_algorithm: HashAlgorithm,
    /// Per-data-group verification entries in sorted DG-number order.
    pub entries: Vec<(DataGroupNumber, DataGroupHashStatus)>,
}

impl SodHashVerification {
    /// Returns `true` when at least one DG was verified and zero DGs mismatched.
    #[must_use]
    pub fn all_read_matched(&self) -> bool {
        let mut saw_matched = false;
        for &(_, status) in &self.entries {
            match status {
                DataGroupHashStatus::Mismatched => return false,
                DataGroupHashStatus::Matched => saw_matched = true,
                DataGroupHashStatus::NotRead => {}
            }
        }
        saw_matched
    }

    /// Number of data groups whose digest matched `EF.SOD`.
    #[must_use]
    pub fn matched_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|(_, status)| *status == DataGroupHashStatus::Matched)
            .count()
    }

    /// Number of data groups whose digest mismatched `EF.SOD`.
    #[must_use]
    pub fn mismatched_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|(_, status)| *status == DataGroupHashStatus::Mismatched)
            .count()
    }
}

fn digest_matches(algorithm: HashAlgorithm, data: &[u8], expected: &[u8]) -> bool {
    match algorithm {
        HashAlgorithm::Sha256 => constant_time_eq(Sha256::of(data).as_bytes(), expected),
        HashAlgorithm::Sha384 => constant_time_eq(Sha384::of(data).as_bytes(), expected),
        HashAlgorithm::Sha512 => constant_time_eq(Sha512::of(data).as_bytes(), expected),
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&lhs, &rhs) in left.iter().zip(right.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

/// Verify every data-group hash listed in `lds` against the raw DG files read
/// from the chip (`read_groups`).
#[must_use]
pub fn verify_sod_hashes(
    lds: &LdsSecurityObject<'_>,
    read_groups: &[(DataGroupNumber, &[u8])],
) -> SodHashVerification {
    let mut entries: Vec<(DataGroupNumber, DataGroupHashStatus)> = lds
        .data_group_hashes
        .iter()
        .map(|&(number, expected_hash)| {
            let status = match read_groups.iter().find(|&&(dg, _)| dg == number) {
                Some(&(_, bytes)) => {
                    if digest_matches(lds.hash_algorithm, bytes, expected_hash) {
                        DataGroupHashStatus::Matched
                    } else {
                        DataGroupHashStatus::Mismatched
                    }
                }
                None => DataGroupHashStatus::NotRead,
            };
            (number, status)
        })
        .collect();
    entries.sort_unstable_by_key(|(dg, _)| dg.as_u8());
    SodHashVerification {
        hash_algorithm: lds.hash_algorithm,
        entries,
    }
}

#[cfg(test)]
mod tests;
