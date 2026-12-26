// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex, MutexGuard};

use crate::bindings::RappBindingError;

/// The custodian's re-announcement once a card is back after it closed
/// sessions with `card_unavailable` (RAPP v26.12.25 section 8.4 item 5; the
/// `card_available_again` event of `custodian_service`).
#[allow(
    missing_debug_implementations,
    reason = "generated object; its one flag is read through its methods"
)]
#[derive(uniffi::Object)]
pub struct RappCardAnnouncement {
    state: Mutex<crate::CardAnnouncement>,
}

#[uniffi::export]
impl RappCardAnnouncement {
    /// Nothing owed yet.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(crate::CardAnnouncement::new()),
        })
    }

    /// The custodian closed a session with `card_unavailable`.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] when the lock is poisoned.
    pub fn closed_with_card_unavailable(&self) -> Result<(), RappBindingError> {
        self.lock()?.closed_with_card_unavailable();
        Ok(())
    }

    /// The custodian registered a fresh instance for another reason:
    /// remote access turned on, a launch, or the operating system restoring
    /// the listener. Nothing is owed then.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] when the lock is poisoned.
    pub fn registered_fresh_instance(&self) -> Result<(), RappBindingError> {
        self.lock()?.registered_fresh_instance();
        Ok(())
    }

    /// A card the custodian can serve is back; `serving` says whether the
    /// custodian serves (remote access on and not limited by the operating
    /// system). `true` when it announces itself again now: register the
    /// stream service under
    /// [`rapp_fresh_instance_name`](crate::bindings::rapp_fresh_instance_name)
    /// in place of the current one, with the `mode=session` record, and
    /// restart the BLE advertisement, so every requester sees it appear (§8.3)
    /// and dials; then call [`Self::registered_fresh_instance`]. Until that
    /// call the announcement stays owed, so one that failed is made again.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] when the lock is poisoned.
    pub fn card_available(&self, serving: bool) -> Result<bool, RappBindingError> {
        Ok(self.lock()?.card_available(serving))
    }
}

impl RappCardAnnouncement {
    fn lock(&self) -> Result<MutexGuard<'_, crate::CardAnnouncement>, RappBindingError> {
        self.state
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)
    }
}

/// One DNS-SD TXT attribute, key and value.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct RappTxtEntry {
    /// Attribute key.
    pub key: String,
    /// Attribute value.
    pub value: String,
}

/// One stored pairing a custodian could announce: its hint for the record
/// being published and the time of its most recent established session, or
/// of its creation when it has had none.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct RappAnnouncementCandidate {
    /// The pairing's discovery or withdrawal hint.
    pub hint: Vec<u8>,
    /// Milliseconds since the Unix epoch of the pairing's last use.
    pub last_used_ms: u64,
}

fn announcement_candidates(
    candidates: &[RappAnnouncementCandidate],
) -> Result<Vec<crate::AnnouncementCandidate>, RappBindingError> {
    candidates
        .iter()
        .map(|candidate| {
            Ok(crate::AnnouncementCandidate {
                hint: <[u8; crate::DISCOVERY_HINT_SIZE]>::try_from(candidate.hint.as_slice())
                    .map_err(|_| RappBindingError::InvalidInput)?,
                last_used_ms: candidate.last_used_ms,
            })
        })
        .collect()
}

fn txt_entries(entries: impl IntoIterator<Item = (&'static str, String)>) -> Vec<RappTxtEntry> {
    entries
        .into_iter()
        .map(|(key, value)| RappTxtEntry {
            key: key.to_owned(),
            value,
        })
        .collect()
}

/// The TXT attributes of a `mode=session` record announcing the discovery
/// hints of the four most recently used `candidates` (hierarchy
/// specification section 4.3). No candidates give the minimal record.
///
/// # Errors
/// [`RappBindingError::InvalidInput`] for a hint of the wrong size.
#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
pub fn rapp_session_record(
    candidates: Vec<RappAnnouncementCandidate>,
) -> Result<Vec<RappTxtEntry>, RappBindingError> {
    let candidates = announcement_candidates(&candidates)?;
    Ok(txt_entries(
        crate::DiscoveryRecord::assemble(&candidates).txt_entries(),
    ))
}

/// The TXT attributes of a `mode=withdrawn` record announcing the
/// withdrawal hints of the eight most recently used `candidates`, padded to
/// eight entries with random fillers and shuffled (RAPP section 4.5).
///
/// # Errors
/// [`RappBindingError::InvalidInput`] for a hint of the wrong size, and
/// [`RappBindingError::LocalStateFailure`] when the random source fails.
#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
pub fn rapp_withdrawn_record(
    candidates: Vec<RappAnnouncementCandidate>,
) -> Result<Vec<RappTxtEntry>, RappBindingError> {
    let candidates = announcement_candidates(&candidates)?;
    let record = crate::WithdrawnRecord::assemble(&candidates, |bytes| {
        getrandom::fill(bytes).map_err(|_| crate::WithdrawalError::RandomUnavailable)
    })
    .map_err(|_| RappBindingError::LocalStateFailure)?;
    Ok(txt_entries(record.txt_entries()))
}
