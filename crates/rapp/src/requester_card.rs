// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card selection on one confirmed requester session (RAPP section 8.4, CC-126).
//! The session drives a single live operation and never reuses an operation ID.

use crate::{
    CardOperation, CardPresence, CardStatusMessage, CertificateFingerprint, OperationId,
    OperationRequest, ProfileName, RappSigningAvailability,
};

#[derive(Debug, Default)]
enum Selection {
    #[default]
    None,
    Reading(OperationId),
    Selected(OperationId),
}

/// The current authenticated card report and qualified selection. One per session.
/// Drop it on disconnect. A retained browser identity cannot initialize it.
#[derive(Debug, Default)]
pub struct RequesterCard {
    status: Option<CardStatusMessage>,
    selection: Selection,
}

/// Evidence required to accept the eventual validated operation result.
/// The requester keeps this on the stack while pumping session events.
#[must_use]
pub struct CardBinding(Option<OperationId>);

impl RequesterCard {
    /// Record every authenticated report, including intervening withdrawals.
    /// A reader attachment change alone does not replace the card.
    pub fn report(&mut self, status: CardStatusMessage) {
        if self.status.map(|old| old.card) != Some(status.card) {
            self.selection = Selection::None;
        }
        self.status = Some(status);
    }

    /// The latest card report on this session, if one has arrived.
    #[must_use]
    pub const fn status(&self) -> Option<CardStatusMessage> {
        self.status
    }

    /// The current signing offer. Pairing grants and user consent are separate.
    #[must_use]
    pub fn signing_card(&self) -> Option<CertificateFingerprint> {
        match self.status?.card {
            CardPresence::Present(id, RappSigningAvailability::Available) => Some(id),
            CardPresence::Present(..) | CardPresence::Absent => None,
        }
    }

    /// Admit a reconstructed request after checking the pairing grant.
    /// A signing operation needs a successful qualified leaf read on this
    /// uninterrupted offer. Other profiles are independent of PIN 2 readiness.
    pub fn begin(&mut self, request: &OperationRequest) -> Option<CardBinding> {
        if request.operation.required_profile() != ProfileName::DocumentSigning {
            return Some(CardBinding(None));
        }
        self.signing_card()?;
        // A read starts a new selection. A signature borrows that selection:
        // cancellation or refusal of the signature leaves the leaf valid.
        let read = if matches!(request.operation, CardOperation::ReadCertificate { .. }) {
            self.selection = Selection::Reading(request.operation_id);
            request.operation_id
        } else {
            let Selection::Selected(read) = self.selection else {
                return None;
            };
            read
        };
        Some(CardBinding(Some(read)))
    }

    /// Consume the binding only for a matching completion validated by the
    /// session operation engine. A false result means the offer lapsed. Drain
    /// the result without using it or replaying a possibly executed command.
    #[must_use]
    pub fn complete(&mut self, binding: CardBinding) -> bool {
        let Some(id) = binding.0 else {
            return true;
        };
        match self.selection {
            Selection::Reading(pending) | Selection::Selected(pending) if pending == id => {
                self.selection = Selection::Selected(id);
                true
            }
            _ => false,
        }
    }
}
