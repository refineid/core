// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Announced service withdrawal (RAPP v26.12.29 §4.5).
//!
//! A custodian that deliberately stops serving replaces its stream discovery
//! record with a `mode=withdrawn` record. Each of its eight entries is either
//! the withdrawal hint of one stored pairing or a random filler. A hint is
//! keyed by the pairing's static X25519 agreement, which never crosses the
//! wire, and is bound to the advertised service instance name and a 60-second
//! counter. Record parsing and matching live here so that no platform parses
//! the record itself.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use super::txt::{
    AnnouncementCandidate, MODE_KEY, VERSION, VERSION_KEY, decode_list, encode_list,
    most_recently_used, values,
};
use super::{PAIR_KEY_SIZE, PairId, PairRecord, X25519_KEY_SIZE};

/// Byte length of one withdrawal hint.
pub const WITHDRAWAL_HINT_SIZE: usize = super::txt::HINT_SIZE;

/// Seconds per withdrawal counter step.
pub const WITHDRAWAL_COUNTER_SECONDS: u64 = 60;

/// Entries in every `withdrawn=` value, hints and fillers together.
pub const WITHDRAWN_RECORD_ENTRIES: usize = 8;

/// Longest instance portion of a service instance name, in octets.
pub const MAX_INSTANCE_NAME_SIZE: usize = 63;

/// HKDF-Expand info naming the withdrawal key.
const WITHDRAWAL_KEY_INFO: &[u8] = b"rapp-withdrawal";

/// TXT value naming the withdrawn mode.
const TXT_MODE_WITHDRAWN: &str = "withdrawn";

/// TXT key carrying the hint list.
const TXT_WITHDRAWN_KEY: &str = "withdrawn";

/// Suffixes that show a full service name was passed where only the
/// instance portion belongs.
const SERVICE_NAME_SUFFIXES: &[&str] = &["._tcp", "._udp", ".local", ".local."];

/// Why a withdrawal value could not be formed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WithdrawalError {
    /// The static agreement is the identity point.
    DegenerateAgreement,
    /// The peer never confirmed that it stored the pairing, so it is not
    /// announced (RAPP v26.12.29 section 4.3 item 4).
    StorageUnconfirmed,
    /// The service instance name is empty, longer than 63 octets, or a
    /// full service name rather than its instance portion.
    InvalidInstanceName,
    /// The platform random source failed.
    RandomUnavailable,
}

impl fmt::Display for WithdrawalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DegenerateAgreement => "static agreement is the identity point",
            Self::StorageUnconfirmed => "the peer never confirmed storing the pairing",
            Self::InvalidInstanceName => "not the instance portion of a service instance name",
            Self::RandomUnavailable => "random source unavailable",
        })
    }
}

impl core::error::Error for WithdrawalError {}

/// The instance portion of the advertised DNS-SD service instance name
/// (RFC 6763 §4.1), the part a hint is bound to: the name exactly as
/// published, without the service type and domain, as UTF-8 octets. It may
/// contain dots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstanceName(String);

impl InstanceName {
    /// Validates an instance portion of 1 to 63 UTF-8 octets that does not
    /// end in a service type or domain suffix.
    ///
    /// # Errors
    /// [`WithdrawalError::InvalidInstanceName`] otherwise.
    pub fn new(name: &str) -> Result<Self, WithdrawalError> {
        let looks_like_service_name = SERVICE_NAME_SUFFIXES.iter().any(|suffix| {
            name.len() >= suffix.len()
                && name
                    .get(name.len() - suffix.len()..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
        });
        if name.is_empty() || name.len() > MAX_INSTANCE_NAME_SIZE || looks_like_service_name {
            return Err(WithdrawalError::InvalidInstanceName);
        }
        Ok(Self(name.to_owned()))
    }

    /// The name's UTF-8 octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// The withdrawal counter for a Unix time: `floor(unix_time / 60)`.
#[must_use]
pub const fn withdrawal_counter(unix_time_seconds: u64) -> u64 {
    unix_time_seconds / WITHDRAWAL_COUNTER_SECONDS
}

/// One pairing's withdrawal key `K_wd`, equal on both endpoints.
pub struct WithdrawalKey(Zeroizing<[u8; PAIR_KEY_SIZE]>);

impl fmt::Debug for WithdrawalKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WithdrawalKey([redacted])")
    }
}

impl WithdrawalKey {
    /// Derives the key of a stored pairing.
    ///
    /// # Errors
    /// [`WithdrawalError::StorageUnconfirmed`] for a record the peer never
    /// confirmed, and [`WithdrawalError::DegenerateAgreement`] when the
    /// static agreement is the identity point.
    pub fn derive(record: &PairRecord) -> Result<Self, WithdrawalError> {
        if !record.is_storage_confirmed() {
            return Err(WithdrawalError::StorageUnconfirmed);
        }
        Self::from_parts(
            record.pair_id(),
            record.local_static_private(),
            record.remote_static_public(),
        )
    }

    /// Derives `K_wd = HKDF-SHA-256(salt = pair_id, IKM = X25519(local
    /// static private, peer static public), info = "rapp-withdrawal",
    /// L = 32)`.
    ///
    /// # Errors
    /// [`WithdrawalError::DegenerateAgreement`] when the agreement is the
    /// identity point.
    pub fn from_parts(
        pair_id: PairId,
        local_static_private: &[u8; X25519_KEY_SIZE],
        remote_static_public: &[u8; X25519_KEY_SIZE],
    ) -> Result<Self, WithdrawalError> {
        let key = super::derive_pair_key(
            pair_id,
            local_static_private,
            remote_static_public,
            WITHDRAWAL_KEY_INFO,
        )
        .map_err(|_| WithdrawalError::DegenerateAgreement)?;
        Ok(Self(key))
    }

    /// First 8 bytes of `HMAC-SHA-256(K_wd, len(instance) || instance ||
    /// counter_be64)`, `len` one octet.
    #[must_use]
    pub fn hint(&self, instance: &InstanceName, counter: u64) -> [u8; WITHDRAWAL_HINT_SIZE] {
        let name = instance.as_bytes();
        #[expect(
            clippy::expect_used,
            reason = "InstanceName enforces length <= 63 octets at construction, which fits in u8"
        )]
        let length = u8::try_from(name.len()).expect("an instance portion is at most 63 octets");
        let digest = super::pair_key_mac(&self.0, &[&[length], name, &counter.to_be_bytes()]);
        let mut hint = [0_u8; WITHDRAWAL_HINT_SIZE];
        hint.copy_from_slice(&digest[..WITHDRAWAL_HINT_SIZE]);
        hint
    }

    /// Whether `record` carries this pairing's hint for `instance` at
    /// `counter` or an adjacent counter, compared in constant time.
    #[must_use]
    pub fn matches(&self, record: &WithdrawnRecord, instance: &InstanceName, counter: u64) -> bool {
        let mut matched = Choice::from(0);
        for candidate in [
            counter.checked_sub(1),
            Some(counter),
            counter.checked_add(1),
        ]
        .into_iter()
        .flatten()
        {
            let expected = self.hint(instance, candidate);
            for entry in &record.entries {
                matched |= expected.ct_eq(entry);
            }
        }
        bool::from(matched)
    }
}

/// A well-formed `mode=withdrawn` record: exactly eight entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WithdrawnRecord {
    entries: [[u8; WITHDRAWAL_HINT_SIZE]; WITHDRAWN_RECORD_ENTRIES],
}

/// Why a TXT record is not a well-formed withdrawn record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WithdrawnRecordError {
    /// A key other than `v`, `mode` and `withdrawn`, or a repeated key;
    /// keys compare case-insensitively.
    UnexpectedKey,
    /// `v`, `mode` or `withdrawn` is missing or has another value.
    WrongHeader,
    /// The hint list is not eight lowercase 16-digit hexadecimal entries.
    MalformedEntries,
}

/// The withdrawn announcement contains exactly the version, mode and
/// withdrawn list keys in publication order.
const WITHDRAWN_TXT_KEYS: [&str; WITHDRAWN_TXT_FIELDS] = [VERSION_KEY, MODE_KEY, TXT_WITHDRAWN_KEY];
const WITHDRAWN_TXT_FIELDS: usize = 3;

impl WithdrawnRecord {
    /// Assembles a record announcing the eight most recently used of the
    /// custodian's pairings, filling the remaining entries with random
    /// values and shuffling all eight with `random`. Pairings beyond the
    /// eighth are not announced.
    ///
    /// # Errors
    /// [`WithdrawalError::RandomUnavailable`] when `random` fails.
    pub fn assemble(
        candidates: &[AnnouncementCandidate],
        mut random: impl FnMut(&mut [u8]) -> Result<(), WithdrawalError>,
    ) -> Result<Self, WithdrawalError> {
        let hints = most_recently_used(candidates, WITHDRAWN_RECORD_ENTRIES);
        let mut keyed = [([0_u8; WITHDRAWAL_HINT_SIZE], [0_u8; WITHDRAWAL_HINT_SIZE]);
            WITHDRAWN_RECORD_ENTRIES];
        for (index, (order, entry)) in keyed.iter_mut().enumerate() {
            random(order)?;
            match hints.get(index) {
                Some(hint) => *entry = *hint,
                None => random(entry)?,
            }
        }
        keyed.sort_unstable_by_key(|(order, _)| *order);
        Ok(Self {
            entries: keyed.map(|(_, entry)| entry),
        })
    }

    /// Parses the TXT key/value pairs of a discovered record.
    ///
    /// # Errors
    /// [`WithdrawnRecordError`] for anything but exactly `v=26.12.29`,
    /// `mode=withdrawn` and eight lowercase entries in `withdrawn=`.
    pub fn parse(entries: &[(&str, &str)]) -> Result<Self, WithdrawnRecordError> {
        let [version, mode, list] =
            values(entries, WITHDRAWN_TXT_KEYS).ok_or(WithdrawnRecordError::UnexpectedKey)?;
        if version != Some(VERSION) || mode != Some(TXT_MODE_WITHDRAWN) {
            return Err(WithdrawnRecordError::WrongHeader);
        }
        let list = list.ok_or(WithdrawnRecordError::WrongHeader)?;
        let parsed = decode_list(list, WITHDRAWN_RECORD_ENTRIES)
            .and_then(|entries| <[_; WITHDRAWN_RECORD_ENTRIES]>::try_from(entries).ok())
            .ok_or(WithdrawnRecordError::MalformedEntries)?;
        Ok(Self { entries: parsed })
    }

    /// The record's TXT key/value pairs, in publication order.
    #[must_use]
    pub fn txt_entries(&self) -> [(&'static str, String); WITHDRAWN_TXT_FIELDS] {
        [
            (VERSION_KEY, VERSION.to_owned()),
            (MODE_KEY, TXT_MODE_WITHDRAWN.to_owned()),
            (TXT_WITHDRAWN_KEY, encode_list(&self.entries)),
        ]
    }

    /// The eight entries in publication order.
    #[must_use]
    pub const fn entries(&self) -> &[[u8; WITHDRAWAL_HINT_SIZE]; WITHDRAWN_RECORD_ENTRIES] {
        &self.entries
    }
}

#[cfg(test)]
mod tests;
