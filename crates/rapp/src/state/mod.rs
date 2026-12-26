// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The pairing, session and operation machines of the RAPP state model
//! (`Documentation/protocols/rapp-state-machine-v26.12.26.yaml`), and the runtime state
//! an endpoint keeps. No failure revokes a pairing; only a user or the peer's
//! revocation notice does.

mod action;
mod operation;
mod pairing;
mod session;

#[cfg(test)]
mod tests;

pub use action::Action;
pub use operation::{OperationEvent, OperationState};
pub use pairing::{PairingEvent, PairingState};
pub use session::{SessionEvent, SessionState};

/// Local projection of the distributed state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointRole {
    /// The computer asking for a credential operation.
    Requester,
    /// The custodian: the phone holding the card.
    Proxy,
}

/// Runtime facts the formal transition guards name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each field is an independent guard fact from the formal model, not a state encoding"
)]
pub struct Guards {
    /// An explicit local user action started this event.
    pub user_initiated: bool,
    /// The event originates from the local user, never the peer.
    pub local_user_action: bool,
    /// The completed handshake used the expected prologue and empty handshake payloads.
    pub transcript_matches: bool,
    /// Both pairing.confirm granted_profiles sets are equal.
    pub granted_sets_equal: bool,
    /// The requester's remote use is on, no card is in a reader attached to
    /// it, and an active pairing's view of the custodian is connecting.
    pub initiation_permitted: bool,
    /// The routing tag matched an active stored pairing and its nonce is not in the replay memory.
    pub pairing_routed: bool,
    /// Received session.ready parameters equal the local view.
    pub ready_parameters_match: bool,
    /// The requester's remote use is on, no card is in a reader attached to
    /// it, an endpoint found in pairing mode is not yet opened for the typed
    /// code or answered busy and its retry-after has passed, and fewer than
    /// `pairing_candidates_max` pairing connections were opened for it.
    pub untried_pairing_candidate: bool,
}

/// Successful transition and its ordered effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition<S> {
    /// Resulting component state.
    pub state: S,
    /// Ordered effects the endpoint carries out.
    pub actions: &'static [Action],
}

/// Why a transition does not apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionError {
    /// This endpoint role does not implement the transition.
    WrongRole,
    /// A named guard failed.
    GuardFailed,
    /// No transition exists for this input.
    UnexpectedInput,
    /// The operation already has its result.
    TerminalOperation,
}

const fn require(condition: bool) -> Result<(), TransitionError> {
    if condition {
        Ok(())
    } else {
        Err(TransitionError::GuardFailed)
    }
}

const fn require_role(role: EndpointRole, expected: EndpointRole) -> Result<(), TransitionError> {
    if matches!(
        (role, expected),
        (EndpointRole::Requester, EndpointRole::Requester)
            | (EndpointRole::Proxy, EndpointRole::Proxy)
    ) {
        Ok(())
    } else {
        Err(TransitionError::WrongRole)
    }
}

/// What an endpoint keeps of one pairing and its session. The session's
/// operation lives in the operation engines, which end it when the session
/// closes (cross-component rule X-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RappState {
    /// Local endpoint projection.
    pub role: EndpointRole,
    /// Pairing component.
    pub pairing: PairingState,
    /// Session component.
    pub session: SessionState,
}

/// Ordered effects of a security event that spans the machines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityOutcome {
    /// Ordered effects the endpoint carries out.
    pub actions: Vec<Action>,
}

impl RappState {
    /// An endpoint without a pairing.
    #[must_use]
    pub const fn unpaired(role: EndpointRole) -> Self {
        Self {
            role,
            pairing: PairingState::Unpaired,
            session: SessionState::Absent,
        }
    }

    /// The pairing and session half of operation admission (cross-component
    /// rule X-03); the operation engines refuse a second live operation.
    #[must_use]
    pub const fn operation_admission_permitted(&self) -> bool {
        matches!(self.pairing, PairingState::PairedConnected)
            && matches!(self.session, SessionState::Healthy)
    }

    /// An authenticated message violated the protocol. The session closes
    /// and the pairing stays; during a pairing, the attempt aborts (section
    /// 10.1). This state holds no pairing candidates, so a requester's
    /// ceremony ends with the attempt; trying the next custodian in pairing
    /// mode is [`crate::PairingCandidates`]'s.
    pub fn authenticated_protocol_violation(&mut self) -> SecurityOutcome {
        let pairing_event = match self.pairing {
            PairingState::Handshaking => Some(PairingEvent::HandshakeFailed),
            PairingState::Confirming | PairingState::StorageConfirming => {
                Some(PairingEvent::DeniedAbortedOrTimedOut)
            }
            PairingState::Exchanging => Some(match self.role {
                EndpointRole::Proxy => PairingEvent::AttemptFailed,
                EndpointRole::Requester => PairingEvent::LastCandidateFailed,
            }),
            _ => None,
        };
        if let Some(event) = pairing_event {
            let mut actions = Vec::new();
            if let Ok(transition) = self.pairing.transition(self.role, event, Guards::default()) {
                self.pairing = transition.state;
                actions.extend_from_slice(transition.actions);
            }
            return SecurityOutcome { actions };
        }
        self.close_session(SessionEvent::AuthenticatedProtocolViolation)
    }

    /// A frame failed authenticated decryption or framing; the session
    /// closes and the pairing stays.
    pub fn session_integrity_failed(&mut self) -> SecurityOutcome {
        self.close_session(SessionEvent::SessionIntegrityFailed)
    }

    /// Nothing arrived for the session silence limit; the session closes and
    /// the pairing stays (section 8.3).
    pub fn silence_limit_reached(&mut self) -> SecurityOutcome {
        self.close_session(SessionEvent::SilenceLimitReached)
    }

    fn close_session(&mut self, event: SessionEvent) -> SecurityOutcome {
        let mut actions = Vec::new();
        if let Ok(transition) = self.session.transition(self.role, event, Guards::default()) {
            self.session = transition.state;
            actions.extend_from_slice(transition.actions);
        }
        SecurityOutcome { actions }
    }
}
