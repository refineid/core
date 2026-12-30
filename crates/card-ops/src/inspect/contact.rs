// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Counter-safe contact card inspection and displayed-serial-bound management.

use refineid_atr::fineid::FineidCardModel;
use refineid_auth::{
    ActivationScheme, CardPinLengths, PinChangeRecord, PinManageOps as _, PinOps as _,
    PinReferenceScheme, PinSlot, PinStatus, Puk,
};
use refineid_pcsc::{ReaderBackend, ReaderFilter};
use refineid_pkcs15::{ChipSerial, PrintedSerial};

use crate::backend::CardOpsBackend;
use crate::pin::{
    ActivateOptions, ActivateReport, ActivationEvidence, BoundCardSession, CardPinError,
    ChangePinCredentials, ChangePinReport, PinActivation, QualifiedApplication, UnblockPinReport,
    UnblockPinTarget, activate, change_pin, ensure_serial, judge_activation, pin2_requires_change,
    probe_pin_change_record, restore_pkcs15_after_qualified_application,
    select_qualified_application_for_pin2, unblock_pin,
};
use crate::reader_pick::CredentialIdentity;

/// Counter-safe snapshot of a contact FINEID or Estonian eID card.
#[derive(Debug, Clone)]
pub struct CardSnapshot {
    session: crate::pin::BoundCardSession,
    /// Exact PC/SC reader name.
    pub reader: String,
    /// Full PKCS#15 chip serial used for operation binding.
    pub serial: ChipSerial,
    /// Printed card serial derived from [`Self::serial`], when available.
    pub printed_serial: Option<PrintedSerial>,
    /// Certificate-derived holder identity and printed serial.
    pub identity: CredentialIdentity,
    /// Certificate-derived holder display line.
    pub person: String,
    /// ATR-classified FINEID card model, when recognized.
    pub model: Option<FineidCardModel>,
    /// Credential-reference numbering the card answered to.
    pub numbering: PinReferenceScheme,
    /// FINEID activation scheme, or `None` on cards without FINEID factory
    /// activation (Estonian eID).
    pub scheme: Option<ActivationScheme>,
    /// Exact activation-code digit count for the FINEID scheme, if any.
    pub activation_code_length: Option<usize>,
    /// PIN 1, PIN 2, and PUK digit-length bounds the card accepts.
    pub lengths: CardPinLengths,
    /// Overall activation evidence from counter-safe probes.
    pub activation: ActivationEvidence,
    /// Whether PIN 1 awaits factory activation.
    pub pin1_activation: PinActivation,
    /// Whether PIN 2 awaits factory activation.
    pub pin2_activation: PinActivation,
    /// Side-effect-free PIN 1 status.
    pub pin1: Option<PinStatus>,
    /// Side-effect-free PIN 2 status.
    pub pin2: Option<PinStatus>,
    /// Side-effect-free shared-PUK status.
    pub puk: Option<PinStatus>,
    /// PIN 1 changed flag (`DF 2F`), when reported by the card.
    pub pin1_changed: Option<bool>,
    /// PIN 2 changed flag (`DF 2F`), when reported by the card.
    pub pin2_changed: Option<bool>,
}

impl CardSnapshot {
    /// Whether the card's initial PIN 2 must be changed before document
    /// signing is allowed (`EstEID` 2025 `DF 2F == 00`).
    #[must_use]
    pub const fn pin2_requires_change_before_signing(&self) -> bool {
        pin2_requires_change(self.numbering, self.pin2, self.pin2_changed)
    }

    /// Human-readable card model description for UI panels and CLI output.
    #[must_use]
    pub fn model_label(&self) -> String {
        match (self.model, self.numbering) {
            (Some(model), _) => format!(
                "{} {} v{}",
                model.vendor().as_dvv_label(),
                model.fineid_specification(),
                model.fineid_specification_version()
            ),
            (None, PinReferenceScheme::Estonian) => "EstEID 2025".to_owned(),
            (None, PinReferenceScheme::Organizational) => "FINEID organization card".to_owned(),
            (None, PinReferenceScheme::Citizen) => "FINEID".to_owned(),
        }
    }
}

/// One observation of the local slots. Only an absent reader inventory
/// calls for suggesting a remote reader. An empty slot cannot sign.
pub struct ReaderInventory {
    attached: bool,
    occupied: Vec<String>,
}

impl ReaderInventory {
    /// Classify a successful scan after the backend excludes software credentials.
    #[must_use]
    pub fn from_slots(slots: Vec<refineid_pcsc::ReaderInfo>) -> Self {
        let attached = !slots.is_empty();
        let mut occupied = slots
            .into_iter()
            .filter(|reader| reader.card_present)
            .map(|reader| reader.id.as_str().to_owned())
            .collect::<Vec<_>>();
        occupied.sort_unstable();
        Self { attached, occupied }
    }

    /// Whether there is no local slot, even an empty one.
    #[must_use]
    pub const fn suggest_remote_reader(&self) -> bool {
        !self.attached
    }

    /// Only occupied readers can be offered for inspection.
    #[must_use]
    pub fn into_occupied(self) -> Vec<String> {
        self.occupied
    }
}

/// Enumerates sorted names of connected readers that currently report a card.
///
/// # Errors
/// Returns the backend enumeration error.
pub fn present_readers<B: ReaderBackend>(backend: &B) -> Result<Vec<String>, B::Error> {
    Ok(ReaderInventory::from_slots(backend.enumerate()?).into_occupied())
}

/// Projects a card's [`PinChangeRecord`] into an optional boolean.
pub(super) const fn pin_change_record_flag(record: PinChangeRecord) -> Option<bool> {
    match record {
        PinChangeRecord::Changed => Some(true),
        PinChangeRecord::Unchanged => Some(false),
        PinChangeRecord::Unreadable => None,
    }
}

/// Falls back to the scheme's profile bounds if reading card PIN lengths fails.
pub(super) fn lengths_or_scheme_bounds(
    read: Option<CardPinLengths>,
    numbering: PinReferenceScheme,
) -> CardPinLengths {
    read.unwrap_or_else(|| CardPinLengths::not_listed(numbering))
}

/// Inspects one contact FINEID or Estonian eID card without sending any
/// credential-bearing command.
///
/// # Errors
/// Returns reader-pick, ATR classification, serial, certificate, or backend
/// failures.
pub fn inspect<B: CardOpsBackend>(
    backend: &B,
    reader_filter: Option<&ReaderFilter>,
) -> Result<CardSnapshot, CardPinError> {
    crate::document::DocumentRegistry::default().inspect_contact(backend, reader_filter)
}

impl crate::document::DocumentRegistry {
    /// Inspect a selected local insertion in a credential-free document session.
    ///
    /// # Errors
    /// Reject ambiguous readers, failed public reads and a changed insertion.
    pub fn inspect_contact<B: CardOpsBackend>(
        &mut self,
        backend: &B,
        filter: Option<&ReaderFilter>,
    ) -> Result<CardSnapshot, CardPinError> {
        self.read_maintenance(backend, filter, |session, tx| snapshot(session, tx))
    }
}

fn snapshot(
    context: BoundCardSession,
    mut transport: impl refineid_apdu::CardTransport,
) -> CardSnapshot {
    let numbering = context.numbering;
    let scheme = context.scheme;
    let lengths = lengths_or_scheme_bounds(context.lengths, numbering);
    let pin1 = transport
        .pin_status_with_scheme(numbering, PinSlot::Pin1)
        .ok();
    let puk = transport.probe_puk_status_with_scheme(numbering).ok();
    let pin1_record = probe_pin_change_record(&mut transport, numbering, PinSlot::Pin1);
    let (pin2, pin2_record) = if numbering == PinReferenceScheme::Estonian
        && matches!(context.qualified_application, QualifiedApplication::Absent)
    {
        (None, PinChangeRecord::Unreadable)
    } else if select_qualified_application_for_pin2(
        &mut transport,
        numbering,
        &context.qualified_application,
    )
    .is_ok()
    {
        let pin2_status = transport
            .pin_status_with_scheme(numbering, PinSlot::Pin2)
            .ok();
        let pin2_rec = probe_pin_change_record(&mut transport, numbering, PinSlot::Pin2);
        let _ = restore_pkcs15_after_qualified_application(
            &mut transport,
            numbering,
            &context.qualified_application,
        );
        (pin2_status, pin2_rec)
    } else {
        (None, PinChangeRecord::Unreadable)
    };

    let pin1_changed = pin_change_record_flag(pin1_record);
    let pin2_changed = pin_change_record_flag(pin2_record);
    let activation_code_length = scheme.map(ActivationScheme::activation_entry_digit_count);
    let pin1_activation = scheme.map_or(PinActivation::Activated, |activation_scheme| {
        PinActivation::judge(activation_scheme, pin1_record, pin1)
    });
    let pin2_activation = scheme.map_or(PinActivation::Activated, |activation_scheme| {
        PinActivation::judge(activation_scheme, pin2_record, pin2)
    });
    let activation = judge_activation(pin1_activation, pin2_activation);
    let printed_serial = context.identity.printed_serial.clone();
    let person = context.identity.holder_line();

    CardSnapshot {
        reader: context.reader_id.as_str().to_owned(),
        serial: context.bound_serial.clone(),
        printed_serial,
        identity: context.identity.clone(),
        person,
        model: context.model,
        numbering,
        scheme,
        activation_code_length,
        lengths,
        activation,
        pin1_activation,
        pin2_activation,
        pin1,
        pin2,
        puk,
        pin1_changed,
        pin2_changed,
        session: context,
    }
}

/// Activates the displayed card using its original insertion.
///
/// # Errors
/// Returns card-swap, policy, PC/SC, or activation failures.
pub fn activate_displayed<B: CardOpsBackend>(
    backend: &B,
    displayed: &CardSnapshot,
    options: ActivateOptions,
) -> Result<ActivateReport, CardPinError> {
    let context = displayed.session.clone().into_activation_context();
    ensure_serial(&displayed.serial, &context.bound_serial)?;
    activate(backend, context, options)
}

/// Changes PIN 1 or PIN 2 on the displayed card using its original insertion.
///
/// # Errors
/// Returns card-swap, retry-floor, policy, PC/SC, or card failures.
pub fn change_pin_displayed<B: CardOpsBackend>(
    backend: &B,
    displayed: &CardSnapshot,
    credentials: ChangePinCredentials,
) -> Result<ChangePinReport, CardPinError> {
    let session = displayed.session.clone();
    ensure_serial(&displayed.serial, &session.bound_serial)?;
    change_pin(backend, session.into_pin_management_context(), credentials)
}

/// Unblocks PIN 1 or PIN 2 on the displayed card with `puk` using its original insertion.
///
/// # Errors
/// Returns card-swap, retry-floor, policy, PC/SC, or card failures.
pub fn unblock_pin_displayed<B: CardOpsBackend>(
    backend: &B,
    displayed: &CardSnapshot,
    puk: Puk,
    new_pin: UnblockPinTarget,
) -> Result<UnblockPinReport, CardPinError> {
    let session = displayed.session.clone();
    ensure_serial(&displayed.serial, &session.bound_serial)?;
    unblock_pin(backend, session.into_pin_management_context(), puk, new_pin)
}
#[cfg(test)]
mod tests;
