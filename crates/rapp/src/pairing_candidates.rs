// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The requester's tries of one typed pairing code across the custodians it
//! finds in pairing mode (RAPP v26.12.25 §4.2, "Trying Each Custodian in
//! Pairing Mode").
//!
//! Nothing a custodian advertises tells which one shows the typed code, so
//! the requester tries them in turn. A candidate is an endpoint discovery
//! found in pairing mode: a `mode=pairing` service instance, or a BLE
//! peripheral of the RAPP service, which shows its mode only by serving an
//! offer or a `pairing-busy`. A custodian that answers busy is asked again
//! after its wait, quietly, within the connection limit. The ledger holds no
//! code.

use core::fmt;

use crate::{Guards, OfferId, PairingEvent, PairingOffer};

/// Pairing connections one typed code may open (§4.2, "Trying Each
/// Custodian in Pairing Mode" item 5).
pub const PAIRING_CANDIDATES_MAX: usize = 8;

/// Where the tries of one typed code stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidatePhase {
    /// No pairing connection is open.
    Closed,
    /// A pairing connection is open and no CPace runs on it yet.
    Opened,
    /// CPace runs on the open connection's offer.
    Trying,
    /// A custodian's `T_B` verified: it holds the code.
    Accepted,
    /// Every custodian tried refused the code, or answered busy at the
    /// connection limit, and no endpoint is left.
    NotAccepted,
}

/// Where one endpoint stands for the typed code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointStatus {
    /// Found and not yet opened.
    Waiting,
    /// The pairing connection to it is open.
    Open,
    /// Its last answer was `pairing-busy`: it is opened again no sooner
    /// than `not_before_ms`, after every endpoint still waiting.
    Deferred {
        /// Monotonic time of the earliest reopening.
        not_before_ms: u64,
    },
    /// Its connection closed without a busy answer; it is not opened again
    /// for this code.
    Done,
}

/// One endpoint found in pairing mode and where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate<E> {
    endpoint: E,
    status: EndpointStatus,
}

/// The custodians in pairing mode a requester tries with one typed code.
///
/// One ledger serves one typed code; a new code starts a new ledger. It
/// opens each endpoint once, and again after each busy answer once the
/// endpoint's wait has passed and no other endpoint waits to be opened; it
/// opens at most [`PAIRING_CANDIDATES_MAX`] connections in all, reopenings
/// included, one at a time; it lets CPace run at most once per `offer_id`,
/// so a custodian found on two transports receives one guess; and it
/// reports the code as not accepted only once every custodian tried
/// refused it, a custodian still busy at the connection limit counting as
/// one that refused it. `E` is the platform's name for an endpoint: a
/// service instance or a peripheral address. No outcome names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingCandidates<E> {
    /// Endpoints found, in the order found.
    candidates: Vec<Candidate<E>>,
    /// Pairing connections opened, reopenings included.
    openings: usize,
    /// Offers CPace ran on.
    tried: Vec<OfferId>,
    /// Whether any custodian answered `pairing-busy` for this code.
    busy_answered: bool,
    phase: CandidatePhase,
}

/// What the requester does after a pairing connection closed without its
/// custodian taking the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextCandidate {
    /// Open the next endpoint ([`PairingCandidates::next_endpoint`]).
    Try,
    /// The custodian answered busy and is kept for another opening: open
    /// the next endpoint ([`PairingCandidates::next_endpoint`]), which
    /// hands this one out again once its wait has passed.
    Deferred,
    /// Every custodian tried refused the code, a custodian that answered
    /// busy counting as one that refused it: report it as not accepted,
    /// naming none of them.
    NotAccepted,
    /// No custodian has been tried, none answered busy, and no endpoint is
    /// left to open: wait for discovery to find another, or report that
    /// none in pairing mode was found.
    NoneTried,
}

impl NextCandidate {
    /// The pairing-machine event of this outcome on the requester, with the
    /// guards it carries. `remote_use_available` says whether the
    /// requester's remote use is on and no card is in a reader attached to
    /// it. Without it no further custodian is tried and the search ends as
    /// [`PairingEvent::SearchInterrupted`], unless every custodian tried
    /// already refused the code (hierarchy specification section 5.2).
    /// [`Self::NoneTried`] is [`PairingEvent::NoCustodianTried`] once the
    /// requester's search ends.
    #[must_use]
    pub fn pairing_event(self, remote_use_available: bool) -> (PairingEvent, Guards) {
        let untried = Guards {
            untried_pairing_candidate: true,
            ..Guards::default()
        };
        match self {
            Self::NotAccepted => (PairingEvent::LastCandidateFailed, Guards::default()),
            Self::Try | Self::Deferred | Self::NoneTried if !remote_use_available => {
                (PairingEvent::SearchInterrupted, Guards::default())
            }
            Self::Try => (PairingEvent::AttemptFailed, untried),
            Self::Deferred => (PairingEvent::CandidateBusy, untried),
            Self::NoneTried => (PairingEvent::NoCustodianTried, Guards::default()),
        }
    }
}

/// The endpoint the requester opens next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextEndpoint<'a, E> {
    /// Open a pairing connection to this endpoint now.
    Open(&'a E),
    /// Only endpoints that answered busy are left, and none of their waits
    /// has passed: ask again at this monotonic time.
    NotBefore(u64),
    /// No endpoint is left to open, or the connection limit is reached.
    Exhausted,
}

/// A ledger call that the tries of the code do not admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateError {
    /// A pairing connection is open; it closes before the next one opens.
    ConnectionOpen,
    /// No pairing connection is open, or CPace already runs on it.
    NoConnection,
    /// No CPace runs on the open connection.
    NoTry,
    /// CPace already ran on this offer with the code: the same custodian,
    /// found on another transport. Close the connection without CPace.
    OfferAlreadyTried,
    /// A custodian accepted the code, or every one tried refused it.
    Settled,
}

impl fmt::Display for CandidateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ConnectionOpen => "a pairing connection is already open",
            Self::NoConnection => "no pairing connection awaits an offer",
            Self::NoTry => "no CPace runs on the pairing connection",
            Self::OfferAlreadyTried => "this offer was already tried with the code",
            Self::Settled => "the code was already accepted or refused",
        })
    }
}

impl core::error::Error for CandidateError {}

impl<E> Default for PairingCandidates<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E> PairingCandidates<E> {
    /// The ledger of a code the user has just submitted.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            candidates: Vec::new(),
            openings: 0,
            tried: Vec::new(),
            busy_answered: false,
            phase: CandidatePhase::Closed,
        }
    }
}

impl<E: PartialEq> PairingCandidates<E> {
    /// Record an endpoint discovery found in pairing mode. An endpoint
    /// already recorded, one beyond [`PAIRING_CANDIDATES_MAX`], and one found
    /// once the code is accepted or refused are not tried with this code.
    pub fn found(&mut self, endpoint: E) {
        if self.is_settled()
            || self.candidates.len() >= PAIRING_CANDIDATES_MAX
            || self
                .candidates
                .iter()
                .any(|candidate| candidate.endpoint == endpoint)
        {
            return;
        }
        self.candidates.push(Candidate {
            endpoint,
            status: EndpointStatus::Waiting,
        });
    }

    /// The next endpoint to open a pairing connection to at the monotonic
    /// time `now_ms`: the first found and not yet opened, otherwise the
    /// one that answered busy whose wait passed first. An endpoint whose
    /// wait has not passed is not handed out; the answer then names the
    /// earliest time one will be.
    ///
    /// # Errors
    /// [`CandidateError::ConnectionOpen`] while a pairing connection is
    /// open, and [`CandidateError::Settled`] once the code is accepted or
    /// refused.
    pub fn next_endpoint(&mut self, now_ms: u64) -> Result<NextEndpoint<'_, E>, CandidateError> {
        match self.phase {
            CandidatePhase::Closed => {}
            CandidatePhase::Opened | CandidatePhase::Trying => {
                return Err(CandidateError::ConnectionOpen);
            }
            CandidatePhase::Accepted | CandidatePhase::NotAccepted => {
                return Err(CandidateError::Settled);
            }
        }
        if self.openings >= PAIRING_CANDIDATES_MAX {
            return Ok(NextEndpoint::Exhausted);
        }
        let waiting = self
            .candidates
            .iter()
            .position(|candidate| candidate.status == EndpointStatus::Waiting);
        let earliest_deferred = self
            .candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| match candidate.status {
                EndpointStatus::Deferred { not_before_ms } => Some((not_before_ms, index)),
                _ => None,
            })
            .min();
        let index = match (waiting, earliest_deferred) {
            (Some(index), _) => index,
            (None, Some((not_before_ms, index))) if not_before_ms <= now_ms => index,
            (None, Some((not_before_ms, _))) => return Ok(NextEndpoint::NotBefore(not_before_ms)),
            (None, None) => return Ok(NextEndpoint::Exhausted),
        };
        let Some(candidate) = self.candidates.get_mut(index) else {
            return Ok(NextEndpoint::Exhausted);
        };
        candidate.status = EndpointStatus::Open;
        self.openings += 1;
        self.phase = CandidatePhase::Opened;
        Ok(NextEndpoint::Open(&candidate.endpoint))
    }

    /// Admit the offer the open connection served, before CPace step 1.
    ///
    /// # Errors
    /// [`CandidateError::OfferAlreadyTried`] when CPace already ran on this
    /// `offer_id` with the code, [`CandidateError::NoConnection`] when no
    /// connection awaits an offer, and [`CandidateError::Settled`] once the
    /// code is accepted or refused. The caller closes the connection and
    /// calls [`Self::closed`].
    pub fn begin_try(&mut self, offer: &PairingOffer) -> Result<(), CandidateError> {
        match self.phase {
            CandidatePhase::Opened => {}
            CandidatePhase::Closed | CandidatePhase::Trying => {
                return Err(CandidateError::NoConnection);
            }
            CandidatePhase::Accepted | CandidatePhase::NotAccepted => {
                return Err(CandidateError::Settled);
            }
        }
        if self.tried.contains(&offer.offer_id) {
            return Err(CandidateError::OfferAlreadyTried);
        }
        self.tried.push(offer.offer_id);
        self.phase = CandidatePhase::Trying;
        Ok(())
    }

    /// The open connection closed without its custodian taking the code:
    /// the connection was refused or closed, it served no offer or one the
    /// requester rejects or already tried, CPace step 2 did not arrive
    /// within the attempt deadline, or `T_B` did not verify. The endpoint
    /// is not opened again for this code.
    ///
    /// # Errors
    /// [`CandidateError::NoConnection`] when no connection is open, and
    /// [`CandidateError::Settled`] once the code is accepted or refused.
    pub fn closed(&mut self) -> Result<NextCandidate, CandidateError> {
        self.end_connection(EndpointStatus::Done)?;
        Ok(self.after_connection(NextCandidate::Try))
    }

    /// The open connection's custodian answered `pairing-busy` at the
    /// monotonic time `now_ms`, asking for a wait of `retry_after_ms`: at
    /// bootstrap, in place of CPace step 2, or, on BLE, by refusing step 1
    /// and then serving its offer (a wait of zero). A busy answer is not a
    /// try: a CPace begun on the connection gives its `offer_id` back, and
    /// the endpoint is kept for another opening no sooner than
    /// `now_ms + retry_after_ms`.
    ///
    /// # Errors
    /// [`CandidateError::NoConnection`] when no connection is open, and
    /// [`CandidateError::Settled`] once the code is accepted or refused.
    pub fn busy(
        &mut self,
        retry_after_ms: u64,
        now_ms: u64,
    ) -> Result<NextCandidate, CandidateError> {
        let trying = self.phase == CandidatePhase::Trying;
        self.end_connection(EndpointStatus::Deferred {
            not_before_ms: now_ms.saturating_add(retry_after_ms),
        })?;
        if trying {
            self.tried.pop();
        }
        self.busy_answered = true;
        Ok(self.after_connection(NextCandidate::Deferred))
    }

    /// The custodian tried proved it holds the code: its `T_B` verified.
    /// No other custodian is tried with the code.
    ///
    /// # Errors
    /// [`CandidateError::NoTry`] when no CPace runs, and
    /// [`CandidateError::Settled`] once the code is accepted or refused.
    pub const fn accepted(&mut self) -> Result<(), CandidateError> {
        match self.phase {
            CandidatePhase::Trying => {
                self.phase = CandidatePhase::Accepted;
                Ok(())
            }
            CandidatePhase::Closed | CandidatePhase::Opened => Err(CandidateError::NoTry),
            CandidatePhase::Accepted | CandidatePhase::NotAccepted => Err(CandidateError::Settled),
        }
    }

    /// Close the open connection, leaving its endpoint at `status`.
    fn end_connection(&mut self, status: EndpointStatus) -> Result<(), CandidateError> {
        match self.phase {
            CandidatePhase::Opened | CandidatePhase::Trying => {}
            CandidatePhase::Closed => return Err(CandidateError::NoConnection),
            CandidatePhase::Accepted | CandidatePhase::NotAccepted => {
                return Err(CandidateError::Settled);
            }
        }
        if let Some(candidate) = self
            .candidates
            .iter_mut()
            .find(|candidate| candidate.status == EndpointStatus::Open)
        {
            candidate.status = status;
        }
        self.phase = CandidatePhase::Closed;
        Ok(())
    }

    /// What follows a closed connection: `next` while an endpoint is left
    /// to open within the connection limit, otherwise the report. A search
    /// that tried no custodian and received no busy answer found none in
    /// pairing mode; otherwise the code is not accepted, a custodian that
    /// answered busy counting as one that refused it.
    fn after_connection(&mut self, next: NextCandidate) -> NextCandidate {
        let left = self
            .candidates
            .iter()
            .any(|candidate| candidate.status != EndpointStatus::Done);
        if left && self.openings < PAIRING_CANDIDATES_MAX {
            return next;
        }
        if self.tried.is_empty() && !self.busy_answered {
            return NextCandidate::NoneTried;
        }
        self.phase = CandidatePhase::NotAccepted;
        NextCandidate::NotAccepted
    }

    /// Whether the code is accepted or refused.
    const fn is_settled(&self) -> bool {
        matches!(
            self.phase,
            CandidatePhase::Accepted | CandidatePhase::NotAccepted
        )
    }
}

#[cfg(test)]
mod tests;
