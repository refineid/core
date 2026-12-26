// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Counter-safe contact card inspection and displayed-serial-bound management.

use refineid_atr::fineid::FineidCardModel;
use refineid_auth::{
    ActivationScheme, CardPinLengths, PinChangeRecord, PinManageOps as _, PinOps as _,
    PinReferenceScheme, PinSlot, PinStatus, Puk,
};
use refineid_pcsc::{ReaderAccessCap, ReaderBackend, ReaderFilter};
use refineid_pkcs15::{ChipSerial, Pkcs15Ops as _, PrintedSerial, derive_printed_serial};

use crate::backend::CardOpsBackend;
use crate::pin::{
    ActivateOptions, ActivateReport, ActivationEvidence, CardPinError, ChangePinCredentials,
    ChangePinReport, PinActivation, QualifiedApplication, UnblockPinReport, UnblockPinTarget,
    activate, change_pin, classify_card_for_activation, ensure_serial, establish_card_session,
    judge_activation, pin2_requires_change, probe_pin_change_record, re_verify_session,
    restore_pkcs15_after_qualified_application, select_qualified_application_for_pin2, unblock_pin,
};
use crate::reader_pick::CredentialIdentity;

/// Counter-safe snapshot of a contact FINEID or Estonian eID card.
#[derive(Debug, Clone)]
pub struct CardSnapshot {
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

/// Enumerates sorted names of connected readers that currently report a card.
///
/// # Errors
/// Returns the backend enumeration error.
pub fn present_readers<B: ReaderBackend>(backend: &B) -> Result<Vec<String>, B::Error> {
    let mut readers = backend
        .enumerate()?
        .into_iter()
        .filter(|reader| reader.card_present)
        .map(|reader| reader.id.as_str().to_owned())
        .collect::<Vec<_>>();
    readers.sort_unstable();
    Ok(readers)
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
pub(super) fn lengths_or_scheme_bounds<E>(
    read: Result<CardPinLengths, E>,
    numbering: PinReferenceScheme,
) -> CardPinLengths {
    read.unwrap_or_else(|_| CardPinLengths::not_listed(numbering))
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
    let context = classify_card_for_activation(backend, reader_filter)?;
    let mut transport = backend
        .open_exclusive(&context.reader_id, ReaderAccessCap::Read)
        .map_err(B::map_error)?;
    transport
        .select_pkcs15_application()
        .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
    re_verify_session(&mut transport, &context.bound_serial)?;

    let numbering = context.numbering;
    let scheme = context.scheme;
    let lengths = lengths_or_scheme_bounds(
        transport.read_card_pin_lengths_with_scheme(numbering),
        numbering,
    );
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
    let activation_code_length = context.expected_activation_pin_length();
    let pin1_activation = scheme.map_or(PinActivation::Activated, |activation_scheme| {
        PinActivation::judge(activation_scheme, pin1_record, pin1)
    });
    let pin2_activation = scheme.map_or(PinActivation::Activated, |activation_scheme| {
        PinActivation::judge(activation_scheme, pin2_record, pin2)
    });
    let activation = judge_activation(pin1_activation, pin2_activation);
    let context = context.into_details();
    let printed_serial = context
        .identity
        .printed_serial
        .clone()
        .or_else(|| derive_printed_serial(&context.bound_serial));
    let person = context.identity.holder_line();

    Ok(CardSnapshot {
        reader: context.reader_id.as_str().to_owned(),
        serial: context.bound_serial,
        printed_serial,
        identity: context.identity,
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
    })
}

/// Activates the displayed card after binding to `expected_serial`.
///
/// # Errors
/// Returns card-swap, policy, PC/SC, or activation failures.
pub fn activate_displayed<B: CardOpsBackend>(
    backend: &B,
    expected_serial: &ChipSerial,
    reader_filter: Option<&ReaderFilter>,
    options: ActivateOptions,
) -> Result<ActivateReport, CardPinError> {
    let context = classify_card_for_activation(backend, reader_filter)?;
    ensure_serial(expected_serial, &context.bound_serial)?;
    activate(backend, context, options)
}

/// Changes PIN 1 or PIN 2 on the displayed card after binding to
/// `expected_serial`.
///
/// # Errors
/// Returns card-swap, retry-floor, policy, PC/SC, or card failures.
pub fn change_pin_displayed<B: CardOpsBackend>(
    backend: &B,
    expected_serial: &ChipSerial,
    reader_filter: Option<&ReaderFilter>,
    credentials: ChangePinCredentials,
) -> Result<ChangePinReport, CardPinError> {
    let session = establish_card_session(backend, reader_filter)?;
    ensure_serial(expected_serial, &session.bound_serial)?;
    change_pin(backend, session.into_pin_management_context(), credentials)
}

/// Unblocks PIN 1 or PIN 2 on the displayed card with `puk` after binding to
/// `expected_serial`.
///
/// # Errors
/// Returns card-swap, retry-floor, policy, PC/SC, or card failures.
pub fn unblock_pin_displayed<B: CardOpsBackend>(
    backend: &B,
    expected_serial: &ChipSerial,
    reader_filter: Option<&ReaderFilter>,
    puk: Puk,
    new_pin: UnblockPinTarget,
) -> Result<UnblockPinReport, CardPinError> {
    let session = establish_card_session(backend, reader_filter)?;
    ensure_serial(expected_serial, &session.bound_serial)?;
    unblock_pin(backend, session.into_pin_management_context(), puk, new_pin)
}
