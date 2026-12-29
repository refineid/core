// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Stream service discovery records, TXT matching, and hint/withdrawal checks.

use refineid_rapp::{
    DiscoveryKey, DiscoveryRecord, InstanceName, WithdrawalKey, WithdrawnRecord, discovery_epoch,
    withdrawal_counter,
};

/// The DNS-SD service type of the stream tier.
pub const STREAM_SERVICE_TYPE: &str = "_refineid-stream._tcp.local";

/// TXT key naming the discovery mode.
const MODE_KEY: &str = "mode";
/// TXT key naming the RAPP stamp.
const VERSION_KEY: &str = "v";

/// The `mode` value of a pairing ceremony.
const MODE_PAIRING: &str = "pairing";

/// The custodian discovery modes of hierarchy section 4.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryMode {
    /// An explicit pairing ceremony is open on the custodian.
    Pairing,
    /// The custodian serves sessions for stored pairings.
    Session,
    /// The custodian announced that it stopped serving.
    Withdrawn,
}

/// One advertised custodian: its instance, endpoints, and TXT entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamService {
    /// The advertised instance portion of the service name (random; carries
    /// no identity).
    pub instance: String,
    /// `ip:port` endpoints that answered for this instance.
    pub endpoints: Vec<String>,
    /// The TXT `key=value` entries as published, in order.
    pub txt: Vec<(String, String)>,
}

impl StreamService {
    fn entries(&self) -> Vec<(&str, &str)> {
        self.txt
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect()
    }

    /// The value of `key`, compared case-insensitively (RFC 6763 section
    /// 6.4); `None` when it is absent or repeated.
    fn value(&self, key: &str) -> Option<&str> {
        let mut found = self
            .txt
            .iter()
            .filter(|(candidate, _)| candidate.eq_ignore_ascii_case(key));
        let (_, value) = found.next()?;
        found.next().is_none().then_some(value.as_str())
    }

    /// Whether the TXT record is a well-formed record of `mode`.
    #[must_use]
    pub fn advertises(&self, mode: DiscoveryMode) -> bool {
        match mode {
            DiscoveryMode::Pairing => {
                const PAIRING_FIELDS: usize = 2;
                self.txt.len() == PAIRING_FIELDS
                    && self.value(VERSION_KEY) == Some(refineid_rapp::WIRE_VERSION_TEXT)
                    && self.value(MODE_KEY) == Some(MODE_PAIRING)
            }
            DiscoveryMode::Session => DiscoveryRecord::parse(&self.entries()).is_ok(),
            DiscoveryMode::Withdrawn => WithdrawnRecord::parse(&self.entries()).is_ok(),
        }
    }

    /// How this session record relates to the pairing keyed by `key` at
    /// `unix_seconds`: a published hint names it within one epoch either
    /// way, the record publishes no hints, or its hints name other pairings
    /// or the record is not a well-formed session record.
    #[must_use]
    pub fn hint_match(&self, key: &DiscoveryKey, unix_seconds: u64) -> HintMatch {
        let Ok(record) = DiscoveryRecord::parse(&self.entries()) else {
            return HintMatch::Other;
        };
        if record.hints().is_empty() {
            HintMatch::Unhinted
        } else if key.matches_record(&record, discovery_epoch(unix_seconds)) {
            HintMatch::Named
        } else {
            HintMatch::Other
        }
    }

    /// Whether this is a withdrawn record that announces the pairing keyed
    /// by `key` at `unix_seconds` on this instance.
    #[must_use]
    pub fn withdraws(&self, key: &WithdrawalKey, unix_seconds: u64) -> bool {
        let (Ok(record), Ok(instance)) = (
            WithdrawnRecord::parse(&self.entries()),
            InstanceName::new(&self.instance),
        ) else {
            return false;
        };
        key.matches(&record, &instance, withdrawal_counter(unix_seconds))
    }
}

/// How a session record's hints relate to one stored pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintMatch {
    /// A hint names the pairing; dial this custodian first.
    Named,
    /// The record publishes no hints; it may serve the pairing.
    Unhinted,
    /// Every hint names another pairing; do not dial.
    Other,
}
