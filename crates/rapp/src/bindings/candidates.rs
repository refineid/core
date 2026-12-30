// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Arc, CandidateError, EndpointRole, Mutex, MutexGuard, NextCandidate, NextEndpoint,
    PAIRING_BUSY_RETRY_AFTER_MAX_MS, PairingBridgeState, PairingCandidates,
    PreAuthenticationRateLimit, RappBindingError, RappPairingBridge,
};

/// The §3.3 item 6 limit of one pre-authentication attempt per 500 ms for a
/// custodian's connection accepts. The platform reads the routing preamble
/// of every accepted connection, then calls [`Self::admit`]. When it returns
/// `false`, a session connection is closed unanswered, and a pairing
/// connection, while an offer is live, is answered with
/// [`RappPairingBridge::busy_bytes`] called with `now_monotonic_ms` and
/// [`Self::wait_ms`] at that time, in place of
/// [`RappPairingBridge::bootstrap_bytes`], and then closed (§4.2, "Busy
/// Refusal"). The pairing bridge applies its own instance to CPace starts.
#[derive(Debug, Default, uniffi::Object)]
pub struct RappPreAuthenticationLimiter {
    limit: Mutex<PreAuthenticationRateLimit>,
}

#[uniffi::export]
impl RappPreAuthenticationLimiter {
    /// A limiter that has admitted nothing yet.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Admit one pre-authentication attempt at the platform's monotonic
    /// `now_monotonic_ms`, or refuse it inside the 500 ms spacing.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] on a poisoned lock.
    pub fn admit(&self, now_monotonic_ms: u64) -> Result<bool, RappBindingError> {
        Ok(self
            .limit
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .admit(now_monotonic_ms))
    }

    /// Milliseconds from `now_monotonic_ms` until [`Self::admit`] would
    /// admit an attempt, zero when it would admit one now. Asking moves
    /// nothing.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] on a poisoned lock.
    pub fn wait_ms(&self, now_monotonic_ms: u64) -> Result<u64, RappBindingError> {
        Ok(self
            .limit
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .wait_ms(now_monotonic_ms))
    }
}

/// What a requester does after a pairing connection closed without its
/// custodian taking the code (RAPP v26.12.29 §4.2, "Trying Each Custodian in
/// Pairing Mode").
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappNextCandidate {
    /// Open the next endpoint with [`RappPairingCandidates::next_endpoint`].
    Try,
    /// The custodian answered busy and is kept for another opening: open
    /// the next endpoint with [`RappPairingCandidates::next_endpoint`],
    /// showing nothing.
    Deferred,
    /// Every custodian tried refused the code, a custodian that answered
    /// busy counting as one that refused it: report it as not accepted,
    /// naming none of them.
    NotAccepted,
    /// No custodian has been tried and no endpoint is left to open: wait
    /// for discovery to find another, or report that none in pairing mode
    /// was found.
    NoneTried,
}

impl From<NextCandidate> for RappNextCandidate {
    fn from(next: NextCandidate) -> Self {
        match next {
            NextCandidate::Try => Self::Try,
            NextCandidate::Deferred => Self::Deferred,
            NextCandidate::NotAccepted => Self::NotAccepted,
            NextCandidate::NoneTried => Self::NoneTried,
        }
    }
}

/// The endpoint a requester opens next (RAPP v26.12.29 §4.2, "Trying Each
/// Custodian in Pairing Mode" item 1).
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappNextEndpoint {
    /// Open a pairing connection to this endpoint now.
    Open {
        /// The platform's name for the endpoint, as given to
        /// [`RappPairingCandidates::found`].
        endpoint: String,
    },
    /// Only endpoints waiting out a busy answer are left: ask again at this
    /// monotonic time.
    NotBefore {
        /// Platform monotonic milliseconds of the earliest reopening.
        monotonic_ms: u64,
    },
    /// No endpoint is left to open, or the connection limit is reached.
    Exhausted,
}

/// The custodians in pairing mode a requester tries with one typed code
/// (RAPP v26.12.29 §4.2, "Trying Each Custodian in Pairing Mode"). The
/// platform creates one per submitted code, reports every endpoint
/// discovery finds in pairing mode by its own name for it (a service
/// instance, a peripheral identifier), opens the endpoints the ledger hands
/// out one at a time, and reports how each connection ended.
#[derive(Debug, Default, uniffi::Object)]
pub struct RappPairingCandidates {
    candidates: Mutex<PairingCandidates<String>>,
}

#[uniffi::export]
impl RappPairingCandidates {
    /// The ledger of a code the user has just submitted.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Record an endpoint discovery found in pairing mode: a `mode=pairing`
    /// service instance, or a BLE peripheral of the RAPP service.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] on a poisoned lock.
    pub fn found(&self, endpoint: String) -> Result<(), RappBindingError> {
        self.lock()?.found(endpoint);
        Ok(())
    }

    /// The next endpoint to open a pairing connection to at the platform's
    /// monotonic `now_monotonic_ms`: one not yet opened, otherwise one that
    /// answered busy and whose wait has passed. When only endpoints still
    /// waiting out a busy answer are left, it names the earliest time to
    /// ask again; the platform waits quietly and asks then.
    ///
    /// # Errors
    /// [`RappBindingError::WrongPhase`] while a pairing connection is open
    /// or once the code is accepted or refused.
    pub fn next_endpoint(
        &self,
        now_monotonic_ms: u64,
    ) -> Result<RappNextEndpoint, RappBindingError> {
        let mut candidates = self.lock()?;
        let next = match candidates
            .next_endpoint(now_monotonic_ms)
            .map_err(|_| RappBindingError::WrongPhase)?
        {
            NextEndpoint::Open(endpoint) => RappNextEndpoint::Open {
                endpoint: endpoint.clone(),
            },
            NextEndpoint::NotBefore(monotonic_ms) => RappNextEndpoint::NotBefore { monotonic_ms },
            NextEndpoint::Exhausted => RappNextEndpoint::Exhausted,
        };
        drop(candidates);
        Ok(next)
    }

    /// Admit the offer `bridge` holds, read over the open connection, before
    /// CPace step 1. Returns `false` when CPace already ran on this offer
    /// with the code, the same custodian found on another transport: the
    /// caller closes the connection without CPace and calls [`Self::closed`].
    ///
    /// # Errors
    /// [`RappBindingError::WrongPhase`] when `bridge` is not a requester's
    /// offer awaiting CPace, or no connection awaits an offer.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn begin_try(&self, bridge: Arc<RappPairingBridge>) -> Result<bool, RappBindingError> {
        let state = bridge.lock()?;
        let PairingBridgeState::Offer {
            role: EndpointRole::Requester,
            offer,
            ..
        } = &*state
        else {
            return Err(RappBindingError::WrongPhase);
        };
        let admitted = self.lock()?.begin_try(offer);
        drop(state);
        match admitted {
            Ok(()) => Ok(true),
            Err(CandidateError::OfferAlreadyTried) => Ok(false),
            Err(_) => Err(RappBindingError::WrongPhase),
        }
    }

    /// The open connection closed without its custodian taking the code:
    /// refused or closed, no offer or one the requester rejects or already
    /// tried, no CPace step 2 within the attempt deadline, or a `T_B` that
    /// did not verify.
    ///
    /// # Errors
    /// [`RappBindingError::WrongPhase`] when no connection is open or the
    /// code is already accepted or refused.
    pub fn closed(&self) -> Result<RappNextCandidate, RappBindingError> {
        self.lock()?
            .closed()
            .map(RappNextCandidate::from)
            .map_err(|_| RappBindingError::WrongPhase)
    }

    /// The open connection's custodian answered `pairing-busy` at the
    /// platform's monotonic `now_monotonic_ms`, asking for a wait of
    /// `retry_after_ms`: the value [`rapp_pairing_busy_retry_after_ms`](super::rapp_pairing_busy_retry_after_ms)
    /// read from its bootstrap or from the frame in place of CPace step 2,
    /// or zero when, on BLE, the custodian refused step 1 and then served
    /// its offer (RAPP v26.12.29 §4.2, "Busy Refusal"). The endpoint is
    /// opened again after its wait; nothing is shown to the user.
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] for a wait beyond the schema's
    /// greatest, and [`RappBindingError::WrongPhase`] when no connection is
    /// open or the code is already accepted or refused.
    pub fn busy(
        &self,
        retry_after_ms: u64,
        now_monotonic_ms: u64,
    ) -> Result<RappNextCandidate, RappBindingError> {
        if retry_after_ms > PAIRING_BUSY_RETRY_AFTER_MAX_MS {
            return Err(RappBindingError::InvalidInput);
        }
        self.lock()?
            .busy(retry_after_ms, now_monotonic_ms)
            .map(RappNextCandidate::from)
            .map_err(|_| RappBindingError::WrongPhase)
    }

    /// The custodian tried proved it holds the code: its `T_B` verified.
    ///
    /// # Errors
    /// [`RappBindingError::WrongPhase`] when no CPace runs.
    pub fn accepted(&self) -> Result<(), RappBindingError> {
        self.lock()?
            .accepted()
            .map_err(|_| RappBindingError::WrongPhase)
    }
}

impl RappPairingCandidates {
    fn lock(&self) -> Result<MutexGuard<'_, PairingCandidates<String>>, RappBindingError> {
        self.candidates
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)
    }
}
