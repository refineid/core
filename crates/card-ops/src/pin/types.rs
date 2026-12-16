// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Core PIN slot labels, activation verdicts, and counter-safe probe helpers.

use core::fmt;

use refineid_apdu::CardTransport;
use refineid_auth::{
    ActivationScheme, PinChangeRecord, PinOps as _, PinReferenceScheme, PinSlot, PinStatus,
    pin_awaits_activation, read_pin_change_record_with_scheme,
};
use refineid_cms::x509::DateTime;

/// Shared notice shown when an `EstEID` 2025 card's initial Signature PIN 2
/// must be changed before document signing is permitted.
pub const PIN2_CHANGE_NOTICE: &str = "Change PIN 2 so you can sign documents.";

/// Which PIN slot a manage-PIN operation targets. Thin layer over [`PinSlot`]
/// that also carries the canonical user-facing label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinManageSlot {
    /// Authentication PIN; gates the authentication key.
    Pin1,
    /// Qualified-signature PIN; gates the non-repudiation signing key.
    Pin2,
}

impl PinManageSlot {
    /// Projects onto [`PinSlot`] from `refineid-auth`.
    #[must_use]
    pub const fn as_pin_slot(self) -> PinSlot {
        match self {
            Self::Pin1 => PinSlot::Pin1,
            Self::Pin2 => PinSlot::Pin2,
        }
    }

    /// Canonical user-facing slot name (`"Basic PIN 1"` or
    /// `"Signature PIN 2"`).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pin1 => "Basic PIN 1",
            Self::Pin2 => "Signature PIN 2",
        }
    }
}

/// Whether one PIN still awaits its FINEID factory activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinActivation {
    /// The PIN still holds its factory state.
    AwaitsActivation,
    /// The PIN does not await activation.
    Activated,
}

impl PinActivation {
    /// Judges one PIN from its counter-safe probes via
    /// [`refineid_auth::pin_awaits_activation`].
    #[must_use]
    pub const fn judge(
        scheme: ActivationScheme,
        record: PinChangeRecord,
        status: Option<PinStatus>,
    ) -> Self {
        let effective_status = match status {
            Some(status) => status,
            None => PinStatus::NoInfo,
        };
        if pin_awaits_activation(scheme, record, effective_status) {
            Self::AwaitsActivation
        } else {
            Self::Activated
        }
    }
}

/// What the counter-safe probes say about whether a card has been activated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationEvidence {
    /// At least one PIN still awaits its factory activation.
    Unactivated,
    /// No PIN awaits factory activation.
    Activated,
}

/// Judges the card's overall activation evidence from the per-PIN verdicts.
#[must_use]
pub const fn judge_activation(pin1: PinActivation, pin2: PinActivation) -> ActivationEvidence {
    match (pin1, pin2) {
        (PinActivation::AwaitsActivation, _) | (_, PinActivation::AwaitsActivation) => {
            ActivationEvidence::Unactivated
        }
        (PinActivation::Activated, PinActivation::Activated) => ActivationEvidence::Activated,
    }
}

/// Shared `EstEID` 2025 initial-PIN-2 check across contact and contactless
/// snapshots.
///
/// When `DF 2F == 00` (`pin2_changed == Some(false)`) was positively observed
/// on an Estonian eID card, only a proven blocked PIN 2 (`Locked` or `0`
/// retries, where recovery takes precedence) suppresses the change-PIN-2
/// requirement; an unreadable PIN 2 status (`None`) fails closed to `true`.
#[must_use]
pub const fn pin2_requires_change(
    numbering: PinReferenceScheme,
    pin2: Option<PinStatus>,
    pin2_changed: Option<bool>,
) -> bool {
    if !matches!(numbering, PinReferenceScheme::Estonian) {
        return false;
    }
    if !matches!(pin2_changed, Some(false)) {
        return false;
    }
    match pin2 {
        Some(PinStatus::Locked) => false,
        Some(PinStatus::Remaining(retries)) => retries.get() > 0,
        Some(PinStatus::Verified | PinStatus::NoInfo | PinStatus::Other(_)) | None => true,
    }
}

/// Decides the card's [`ActivationScheme`] from its resolved credential
/// numbering and authentication certificate validity start.
#[must_use]
pub(crate) fn activation_scheme_for_card(
    numbering: PinReferenceScheme,
    validity_start: Option<DateTime>,
) -> Option<ActivationScheme> {
    let validity_start_seconds =
        validity_start.and_then(|start| i64::try_from(start.unix_duration().as_secs()).ok());
    ActivationScheme::from_numbering_and_validity_start(numbering, validity_start_seconds)
}

/// Reads the card's PIN-changed record (`DF 2F`), returning
/// [`PinChangeRecord::Unreadable`] when the numbering/slot does not publish
/// the flag or the card does not report it.
pub(crate) fn probe_pin_change_record<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    slot: PinSlot,
) -> PinChangeRecord {
    let supported = match numbering {
        PinReferenceScheme::Citizen => true,
        PinReferenceScheme::Estonian => slot == PinSlot::Pin2,
        PinReferenceScheme::Organizational => false,
    };
    if !supported {
        return PinChangeRecord::Unreadable;
    }
    read_pin_change_record_with_scheme(transport, numbering, slot)
        .unwrap_or(PinChangeRecord::Unreadable)
}

/// Reads one PIN's counter-safe probes under the session's numbering and
/// judges whether it awaits activation.
pub(super) fn probe_pin_activation<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    scheme: Option<ActivationScheme>,
    slot: PinSlot,
) -> (Option<PinStatus>, PinActivation) {
    let status = transport.pin_status_with_scheme(numbering, slot).ok();
    let Some(activation_scheme) = scheme else {
        return (status, PinActivation::Activated);
    };
    let record = probe_pin_change_record(transport, numbering, slot);
    (
        status,
        PinActivation::judge(activation_scheme, record, status),
    )
}

/// Writes one line followed by a newline to a formatter.
pub(super) fn fmt_line(f: &mut fmt::Formatter<'_>, line: &str) -> fmt::Result {
    f.write_str(line)?;
    f.write_str("\n")
}
