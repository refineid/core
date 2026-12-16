// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The requester engine: the workstation side of RAPP v26.11.8.
//!
//! The engine drives pairing, sessions, and operations through the
//! canonical protocol boundaries of `refineid_rapp`: the tries of a typed
//! code across the custodians in pairing mode (section 4.2), the session
//! handshake, the custodian's `session.ready` and this computer's
//! `session.hello` (section 7.1 items 5 and 6), the acknowledged close of
//! item 7, the liveness rule of section 8.3, the requester operation
//! engine of section 8, and revocation of section 4.6. Nothing of an
//! operation outlives its session: a lost result is asked for again as a new
//! operation.
//!
//! The engine is blocking and synchronous: the PKCS#11 module, TLS client,
//! CLI, and GUI call it from their own threads. A requester that follows a
//! [`Withdrawal`] closes its open session with `service_withdrawn` once
//! another thread raises it (section 4.5 item 8).

mod operations;
mod pairing;
mod pairing_types;
mod session;
mod session_types;

#[cfg(test)]
mod phase_deadline_tests;

pub use operations::{AdmissionError, OperationOutcome};
pub use pairing_types::{
    OpenedConnection, PairingCandidateSource, PairingConnection, PairingError, PairingSearchError,
};
pub use session_types::{Session, SessionEnd, SessionError};

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use refineid_rapp::{DisplayName, PairingState};

use crate::ids::PairId;
use crate::message::CloseReason;
use crate::store::{PairingRecord, PairingStore, StoreError};

/// Internal state of a [`Withdrawal`]: a mutex-protected flag paired with a
/// condition variable so sleeping waits wake immediately when raised.
#[derive(Debug, Default)]
struct WithdrawalState {
    raised: Mutex<bool>,
    changed: Condvar,
}

/// This computer's withdrawal from remote use (RAPP v26.11.8 section 4.5
/// item 8), raised once from any thread. A requester that follows it closes
/// its open session with `service_withdrawn` within a quarter of
/// `QUIT_WITHDRAWAL_BOUND_MS` of the raise, whatever the session waits for,
/// sends no new operation, and keeps every pairing.
#[derive(Clone, Debug, Default)]
pub struct Withdrawal(Arc<WithdrawalState>);

impl Withdrawal {
    /// A withdrawal not yet raised.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Raises the withdrawal for every requester that follows it, waking
    /// any thread waiting in [`Self::wait_timeout`].
    pub fn raise(&self) {
        let mut guard = self.0.raised.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = true;
        self.0.changed.notify_all();
    }

    /// Whether the withdrawal was raised.
    #[must_use]
    pub fn raised(&self) -> bool {
        *self.0.raised.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits up to `duration` for the withdrawal to be raised. Returns
    /// `true` if raised before or during the wait.
    #[must_use]
    pub fn wait_timeout(&self, duration: Duration) -> bool {
        let guard = self.0.raised.lock().unwrap_or_else(PoisonError::into_inner);
        if *guard {
            return true;
        }
        let (guard, _) = self
            .0
            .changed
            .wait_timeout_while(guard, duration, |raised| !*raised)
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }
}

/// Local labels sent inside `pairing.hello`, and the name again in every
/// `session.hello` (section 4.3 items 3 and 4). Labels, not identities.
#[derive(Clone, Debug)]
pub struct RequesterConfig {
    /// The name the phone shows for this computer.
    pub display_name: DisplayName,
    /// The platform label shown on the phone.
    pub platform: String,
}

/// The requester engine over its durable pairing store.
#[derive(Debug)]
pub struct Requester<Store: PairingStore> {
    config: RequesterConfig,
    store: Store,
    withdrawal: Option<Withdrawal>,
}

impl<Store: PairingStore> Requester<Store> {
    /// Creates an engine over its store, following no withdrawal.
    pub const fn new(config: RequesterConfig, store: Store) -> Self {
        Self {
            config,
            store,
            withdrawal: None,
        }
    }

    /// Follows `withdrawal` from now on (section 4.5 item 8).
    pub fn follow(&mut self, withdrawal: Withdrawal) {
        self.withdrawal = Some(withdrawal);
    }

    /// Whether the withdrawal this engine follows was raised.
    #[must_use]
    pub fn withdrawn(&self) -> bool {
        self.withdrawal.as_ref().is_some_and(Withdrawal::raised)
    }

    /// The pairing store, for inspection.
    pub const fn store(&self) -> &Store {
        &self.store
    }

    /// Mutable access to the pairing store.
    pub const fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    /// Revokes every record stored before the peer confirmed its storage
    /// (section 4.3 item 4): such a record was written inside a
    /// confirmation window this endpoint did not complete, and its key is
    /// destroyed at once, nobody told (section 4.6 item 3). Returns how
    /// many were revoked.
    pub fn revoke_unconfirmed_pairings(&mut self) -> usize {
        self.remove_where(|record| record.state() == PairingState::StorageConfirming)
    }

    /// Forgets a pairing at the user's word (section 4.6), destroying the
    /// stored record and its key immediately. With an open session, call
    /// [`Self::revoke_in_session`] instead to send a best-effort
    /// `pairing_revoked` close first.
    ///
    /// # Errors
    /// [`StoreError`] when no record names `pair_id` or the store refuses
    /// the write.
    pub fn forget(&mut self, pair_id: PairId) -> Result<(), StoreError> {
        self.store.remove(pair_id)
    }

    /// Removes every record `doomed` names, as the store durably holds it,
    /// its key with it; returns how many went.
    fn remove_where(&mut self, doomed: impl Fn(&PairingRecord) -> bool) -> usize {
        let candidates: Vec<PairId> = self
            .store
            .pair_ids()
            .into_iter()
            .filter(|pair_id| self.store.get(*pair_id).is_ok_and(&doomed))
            .collect();
        candidates
            .into_iter()
            .filter(|pair_id| {
                let mut removed = false;
                let _ = self.store.update(*pair_id, &mut |record| {
                    removed = doomed(&record);
                    (!removed).then_some(record)
                });
                removed
            })
            .count()
    }

    /// Applies a peer close reason's pairing effect: `pairing_revoked`
    /// revokes the pairing at once, its key and record destroyed (section
    /// 4.6 item 4). No other reason, and no failure, touches the pairing
    /// (section 10.1).
    fn apply_peer_close_reason(&mut self, pair_id: PairId, reason: CloseReason) {
        if reason == CloseReason::PairingRevoked {
            let _ = self.store.remove(pair_id);
        }
    }
}

/// A monotonic deadline for one post-PAKE pairing phase (section 3.3).
#[derive(Clone, Copy, Debug)]
struct PhaseDeadline(Instant);

impl PhaseDeadline {
    fn after(window_ms: u64) -> Self {
        Self(Instant::now() + Duration::from_millis(window_ms))
    }

    fn check(self) -> Result<(), PairingError> {
        if Instant::now() > self.0 {
            Err(PairingError::DeadlineExpired)
        } else {
            Ok(())
        }
    }
}

/// Milliseconds since the Unix epoch: the wall clock that dates stored
/// pairing events, and the receipt time handed to the message decoder.
#[must_use]
pub fn current_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
