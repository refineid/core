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
        if self.status.and_then(|old| old.card.credential()) != status.card.credential() {
            self.selection = Selection::None;
        }
        self.status = Some(status);
    }

    /// The latest card report on this session, if one has arrived.
    #[must_use]
    pub const fn status(&self) -> Option<CardStatusMessage> {
        self.status
    }

    /// The card for which a document may be chosen (section 8.4).
    ///
    /// This query does no I/O and selects no certificate. The session must
    /// also grant document signing. Discovery without a document uses
    /// [Self::begin], which refuses deferred reads.
    #[must_use]
    pub fn document_card(&self) -> Option<CertificateFingerprint> {
        match self.status?.card {
            CardPresence::Present(
                id,
                RappSigningAvailability::Available | RappSigningAvailability::OnDemand,
                _,
            ) => Some(id),
            CardPresence::Present(..) | CardPresence::Absent => None,
        }
    }

    /// An established signing offer. Deferred reads need a document first.
    #[must_use]
    pub fn signing_card(&self) -> Option<CertificateFingerprint> {
        match self.status?.card {
            CardPresence::Present(id, RappSigningAvailability::Available, _) => Some(id),
            CardPresence::Present(id, RappSigningAvailability::OnDemand, _)
                if matches!(self.selection, Selection::Selected(_)) =>
            {
                Some(id)
            }
            CardPresence::Present(..) | CardPresence::Absent => None,
        }
    }

    /// Admit a signature certificate read for a document chosen for signing.
    /// A deferred read must never run during browser or token discovery.
    pub fn begin_document_read(&mut self, request: &OperationRequest) -> Option<CardBinding> {
        if request.operation.required_profile() != ProfileName::DocumentSigning
            || !matches!(request.operation, CardOperation::ReadCertificate { .. })
        {
            return None;
        }
        self.document_card()?;
        self.selection = Selection::Reading(request.operation_id);
        Some(CardBinding(Some(request.operation_id)))
    }

    /// Admit a reconstructed request after checking the pairing grant.
    /// A signing operation needs a successful qualified leaf read on this
    /// uninterrupted offer. Other profiles are independent of PIN 2 readiness.
    /// The generic card selection cannot bind an SCS transaction to its
    /// evidence, agreement and selected leaf (§9.5).
    pub fn begin(&mut self, request: &OperationRequest) -> Option<CardBinding> {
        if matches!(request.operation, CardOperation::ScsSign(_)) {
            return None;
        }
        if request.operation.required_profile() != ProfileName::DocumentSigning {
            return Some(CardBinding(None));
        }
        if matches!(request.operation, CardOperation::ReadCertificate { .. }) {
            if !matches!(
                self.status?.card,
                CardPresence::Present(_, RappSigningAvailability::Available, _)
            ) {
                return None;
            }
            return self.begin_document_read(request);
        }
        // A signature borrows the selection. Refusal leaves the leaf valid.
        self.signing_card()?;
        let Selection::Selected(read) = self.selection else {
            return None;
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
