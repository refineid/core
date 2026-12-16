// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// The custodian's re-announcement once a card is back after it closed
/// sessions with `card_unavailable` (RAPP v26.11.8 section 8.4 item 5; the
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
    /// stream service under [`rapp_fresh_instance_name`] in place of the
    /// current one, with the `mode=session` record, and restart the BLE
    /// advertisement, so every requester sees it appear (§8.3) and dials;
    /// then call [`Self::registered_fresh_instance`]. Until that call the
    /// announcement stays owed, so one that failed is made again.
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

/// Where a custodian sends one received routing preamble.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappRoute {
    /// Serve the active pairing offer.
    Pairing,
    /// Open a session for the stored pairing at `index` in the list given.
    Session {
        /// Position of the matching pair record.
        index: u32,
    },
    /// Close the connection without answering and change no stored state.
    Refuse,
}

/// Maximum burst of unauthenticated preambles accepted before silent
/// rate-limit refusal.
pub(super) const ROUTER_PREAUTH_BURST: u64 = 32;
/// Refill interval per pre-authentication token (milliseconds): allows 16
/// preambles per second sustained with O(1) memory and no per-attacker state.
const ROUTER_PREAUTH_REFILL_MS: u64 = 62;

/// Constant-memory token bucket gating unauthenticated routing preambles.
#[derive(Debug)]
struct PreAuthTokenBucket {
    tokens: u64,
    last_refill: std::time::Instant,
}

impl Default for PreAuthTokenBucket {
    fn default() -> Self {
        Self {
            tokens: ROUTER_PREAUTH_BURST,
            last_refill: std::time::Instant::now(),
        }
    }
}

impl PreAuthTokenBucket {
    fn try_take(&mut self, now: std::time::Instant) -> bool {
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.last_refill).as_millis())
            .unwrap_or(u64::MAX);
        let refilled = elapsed_ms / ROUTER_PREAUTH_REFILL_MS;
        if refilled > 0 {
            self.tokens = self
                .tokens
                .saturating_add(refilled)
                .min(ROUTER_PREAUTH_BURST);
            let consumed_ms = refilled.saturating_mul(ROUTER_PREAUTH_REFILL_MS);
            self.last_refill = self
                .last_refill
                .checked_add(std::time::Duration::from_millis(consumed_ms))
                .unwrap_or(now);
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

#[derive(Debug, Default)]
struct RouterState {
    replay: crate::RoutingReplayCache,
    rate_limit: PreAuthTokenBucket,
}

/// A custodian's router for received routing preambles (RAPP section
/// 2.2.1). It remembers the nonces of recently routed sessions and rate-limits
/// unauthenticated preambles, so one router serves every connection the
/// custodian accepts.
#[derive(Debug, Default, uniffi::Object)]
pub struct RappSessionRouter {
    state: Mutex<RouterState>,
}

#[uniffi::export]
impl RappSessionRouter {
    /// A router that has routed nothing yet.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Routes the preamble `preamble` received on the transport profile
    /// `profile_name` against the custodian's non-revoked pair records.
    ///
    /// A malformed preamble, a routing value no record keyed, a replayed
    /// nonce, a rate-limited burst, and an unregistered profile name are all
    /// [`RappRoute::Refuse`].
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] when the replay memory is
    /// unavailable.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn route(
        &self,
        profile_name: String,
        preamble: Vec<u8>,
        records: Vec<Arc<RappPairRecord>>,
    ) -> Result<RappRoute, RappBindingError> {
        let admitted = self
            .state
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .rate_limit
            .try_take(std::time::Instant::now());
        if !admitted {
            return Ok(RappRoute::Refuse);
        }
        let Ok(profile) = transport_profile(&profile_name) else {
            return Ok(RappRoute::Refuse);
        };
        let routing = match RoutingPreamble::decode(profile, &preamble) {
            Ok(RoutingPreamble::Pairing) => return Ok(RappRoute::Pairing),
            Ok(RoutingPreamble::Session(routing)) => routing,
            Err(_) => return Ok(RappRoute::Refuse),
        };
        // A record the peer never confirmed routes nothing (§4.3 item 4);
        // it is left out, and the answer indexes the caller's list.
        // Every confirmed record caches its static-agreement RoutingKey on
        // first use so unauthenticated preambles perform only symmetric HMAC
        // checks rather than X25519 + HKDF per attempt, and every confirmed
        // record is checked without short-circuiting.
        let mut matched: Option<usize> = None;
        for (index, record) in records.iter().enumerate() {
            match record.matches_routing(profile, &routing) {
                Ok(true) => {
                    if matched.is_none() {
                        matched = Some(index);
                    }
                }
                Ok(false) | Err(RappBindingError::StorageUnconfirmed) => {}
                Err(error) => return Err(error),
            }
        }
        let Some(index) = matched else {
            return Ok(RappRoute::Refuse);
        };
        let fresh = self
            .state
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .replay
            .admit(routing.nonce());
        if !fresh {
            return Ok(RappRoute::Refuse);
        }
        Ok(RappRoute::Session {
            index: u32::try_from(index).map_err(|_| RappBindingError::InvalidInput)?,
        })
    }
}

impl RappPairRecord {
    /// Run `serve` while this record stays active, holding the record so a
    /// revoke cannot land in the middle; `None`, without running `serve`, once
    /// the record is revoked, since such a pairing serves nothing (RAPP §4.6).
    pub(crate) fn serve_while_active<T>(
        &self,
        serve: impl FnOnce() -> Result<T, RappBindingError>,
    ) -> Result<Option<T>, RappBindingError> {
        let guard = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let served = if guard.is_some() {
            serve().map(Some)
        } else {
            Ok(None)
        };
        drop(guard);
        served
    }

    /// Keep `display_name` as the peer's name through `vault` (RAPP §4.3
    /// item 4); see [`Self::update_peer_display_name`].
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the record lock covers the vault write so the record in memory changes only with the stored one"
    )]
    pub(crate) fn record_peer_display_name(
        &self,
        vault: &dyn RappPairVault,
        display_name: &DisplayName,
    ) -> Result<bool, RappBindingError> {
        let mut guard = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let record = guard.as_mut().ok_or(RappBindingError::WrongPhase)?;
        let pair_id = record.pair_id().as_bytes().to_vec();
        let rewritten = record
            .record_peer_display_name(display_name, |encoded| {
                vault.replace_device_only(pair_id, encoded.as_bytes().to_vec())
            })
            .map_err(|error| store_error(&error))?;
        drop(guard);
        Ok(rewritten)
    }

    /// The name the record stores for the peer.
    pub(crate) fn peer_display_name(&self) -> Result<String, RappBindingError> {
        self.with_record(|record| Ok(record.peer_display_name().as_str().to_owned()))
    }

    pub(super) fn with_record<T>(
        &self,
        use_record: impl FnOnce(&PairRecord) -> Result<T, RappBindingError>,
    ) -> Result<T, RappBindingError> {
        let guard = self
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let record = guard.as_ref().ok_or(RappBindingError::WrongPhase)?;
        let value = use_record(record);
        drop(guard);
        value
    }

    fn matches_routing(
        &self,
        profile: TransportProfile,
        routing: &crate::SessionRouting,
    ) -> Result<bool, RappBindingError> {
        let mut cached = self
            .cached_routing_key
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        if let Some(key) = cached.as_ref() {
            // Confirm the record has not been revoked.
            let active = self
                .record
                .lock()
                .map_err(|_| RappBindingError::LocalStateFailure)?
                .is_some();
            if !active {
                cached.take();
                return Err(RappBindingError::WrongPhase);
            }
            return Ok(bool::from(key.admits(profile, routing)));
        }
        let derived = self.routing_key()?;
        let matched = bool::from(derived.admits(profile, routing));
        *cached = Some(derived);
        Ok(matched)
    }

    pub(super) fn routing_key(&self) -> Result<crate::RoutingKey, RappBindingError> {
        self.with_record(|record| {
            crate::RoutingKey::derive(record).map_err(|error| match error {
                crate::RecordKeyError::StorageUnconfirmed => RappBindingError::StorageUnconfirmed,
                crate::RecordKeyError::DegenerateAgreement(_) => RappBindingError::InvalidInput,
            })
        })
    }

    pub(super) fn discovery_key(&self) -> Result<crate::DiscoveryKey, RappBindingError> {
        self.with_record(|record| {
            crate::DiscoveryKey::derive(record).map_err(|error| match error {
                crate::RecordKeyError::StorageUnconfirmed => RappBindingError::StorageUnconfirmed,
                crate::RecordKeyError::DegenerateAgreement(_) => RappBindingError::InvalidInput,
            })
        })
    }

    pub(super) fn withdrawal_key(&self) -> Result<crate::WithdrawalKey, RappBindingError> {
        self.with_record(|record| {
            crate::WithdrawalKey::derive(record).map_err(|error| match error {
                crate::WithdrawalError::StorageUnconfirmed => RappBindingError::StorageUnconfirmed,
                _ => RappBindingError::InvalidInput,
            })
        })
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

pub(super) fn encode_pair_record(
    record: &PairRecord,
) -> Result<EncodedPairRecord, RappBindingError> {
    crate::encode_pair_record(record).map_err(|_| RappBindingError::ProtocolFailure)
}

pub(super) fn decode_pair_record(
    encoded: &EncodedPairRecord,
) -> Result<PairRecord, RappBindingError> {
    crate::decode_pair_record(encoded).map_err(|_| RappBindingError::InvalidInput)
}

/// The BLE segmentation and reassembly receiver for one connection and one
/// direction (RAPP v26.11.8 §5.3).
///
/// Any refused fragment zeroizes the partial frame; the caller then drops
/// the connection.
#[derive(Debug, Default, uniffi::Object)]
pub struct RappBleSarReassembler {
    inner: Mutex<crate::ble_sar::BleSarReassembler>,
}

#[uniffi::export]
impl RappBleSarReassembler {
    /// A receiver waiting for the first fragment of a frame.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Consume one fragment at the platform's monotonic `now_monotonic_ms`;
    /// returns the complete message once its last fragment arrives.
    ///
    /// # Errors
    /// [`RappBindingError::ProtocolFailure`] for any fragment §5.3 refuses,
    /// and [`RappBindingError::LocalStateFailure`] on a poisoned lock.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn receive(
        &self,
        fragment: Vec<u8>,
        capacity: u32,
        now_monotonic_ms: u64,
    ) -> Result<Option<Vec<u8>>, RappBindingError> {
        let capacity = usize::try_from(capacity).map_err(|_| RappBindingError::InvalidInput)?;
        self.inner
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .receive(&fragment, capacity, now_monotonic_ms)
            .map_err(|_| RappBindingError::ProtocolFailure)
    }

    /// Refuse a frame whose 5.0-second reassembly timer has run out.
    ///
    /// # Errors
    /// [`RappBindingError::ProtocolFailure`] when the timer expired, and
    /// [`RappBindingError::LocalStateFailure`] on a poisoned lock.
    pub fn check_timer(&self, now_monotonic_ms: u64) -> Result<(), RappBindingError> {
        self.inner
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .check_timer(now_monotonic_ms)
            .map_err(|_| RappBindingError::ProtocolFailure)
    }

    /// Zeroize any partial frame and return to idle.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] on a poisoned lock.
    pub fn reset(&self) -> Result<(), RappBindingError> {
        self.inner
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .reset();
        Ok(())
    }
}

/// The uniform SAR fragment payload capacity for a negotiated ATT MTU and
/// any smaller value limit the platform reports (RAPP v26.11.8 §5.3).
///
/// # Errors
/// [`RappBindingError::InvalidInput`] below an MTU of 512 or when the limit
/// leaves no room for a non-final fragment.
#[uniffi::export]
pub fn rapp_ble_sar_payload_capacity(
    negotiated_att_mtu: u32,
    platform_value_limit: Option<u32>,
) -> Result<u32, RappBindingError> {
    let mtu = usize::try_from(negotiated_att_mtu).map_err(|_| RappBindingError::InvalidInput)?;
    let limit = platform_value_limit
        .map(usize::try_from)
        .transpose()
        .map_err(|_| RappBindingError::InvalidInput)?;
    let capacity =
        crate::ble_sar::payload_capacity(mtu, limit).map_err(|_| RappBindingError::InvalidInput)?;
    u32::try_from(capacity).map_err(|_| RappBindingError::InvalidInput)
}

/// Split one message into the SAR fragments that carry it, in order.
///
/// # Errors
/// [`RappBindingError::InvalidInput`] for an empty or oversized message or
/// a capacity outside the profile's range.
#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
pub fn rapp_ble_sar_segment(
    message: Vec<u8>,
    capacity: u32,
) -> Result<Vec<Vec<u8>>, RappBindingError> {
    let capacity = usize::try_from(capacity).map_err(|_| RappBindingError::InvalidInput)?;
    crate::ble_sar::segment(&message, capacity).map_err(|_| RappBindingError::InvalidInput)
}
