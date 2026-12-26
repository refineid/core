// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Transactional PIN rotation (`change_pin`), PUK unblock (`unblock_pin`), and
//! their counter-safe pre-prompt gates.

use core::fmt;

use super::reader::{Gate, Maintenance, perform};
use refineid_apdu::{CardTransport, StatusWord};
use refineid_auth::{
    FlooredCredential, ManageOutcome, Pin1, Pin2, PinManageOps as _, PinOps as _, PinStatus, Puk,
    check_retry_floor_with_scheme,
};
use refineid_pkcs15::Pkcs15Ops as _;
use refineid_remote::DocumentReader;

use crate::backend::CardOpsBackend;

use super::error::{CardPinError, auth_to_card_pin};
use super::re_verify_session;
use super::session::{
    PinManagementCardContext, restore_pkcs15_if_pin2_selected, select_pin2_application_if_needed,
};
use super::types::{PinManageSlot, fmt_line};

/// Typed credentials for `change_pin`.
#[derive(Debug)]
pub enum ChangePinCredentials {
    /// Rotate Basic PIN 1.
    Pin1 {
        /// Current PIN 1 value.
        current: Pin1,
        /// New PIN 1 value.
        new: Pin1,
    },
    /// Rotate Signature PIN 2.
    Pin2 {
        /// Current PIN 2 value.
        current: Pin2,
        /// New PIN 2 value.
        new: Pin2,
    },
}

impl ChangePinCredentials {
    /// Which PIN slot these credentials target.
    #[must_use]
    pub const fn slot(&self) -> PinManageSlot {
        match self {
            Self::Pin1 { .. } => PinManageSlot::Pin1,
            Self::Pin2 { .. } => PinManageSlot::Pin2,
        }
    }
}

/// Outcome report of [`change_pin`].
#[derive(Debug, Clone)]
pub struct ChangePinReport {
    /// PC/SC reader name the modify APDU landed against.
    pub reader: String,
    /// Printed serial (`CredentialIdentity::best_serial()`) of the bound card.
    pub card_serial: String,
    /// Cardholder name (`CredentialIdentity::person_string()`).
    pub person: String,
    /// Which PIN slot the modify APDU targeted.
    pub slot: PinManageSlot,
    /// Card-side outcome from `CHANGE REFERENCE DATA`.
    pub outcome: ManageOutcome,
}

impl fmt::Display for ChangePinReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_line(f, &format!("reader: {}", self.reader))?;
        if !self.card_serial.is_empty() {
            fmt_line(f, &format!("card:   {}", self.card_serial))?;
        }
        if !self.person.is_empty() {
            fmt_line(f, &format!("person: {}", self.person))?;
        }
        let label = self.slot.label();
        match &self.outcome {
            ManageOutcome::Ok => fmt_line(
                f,
                &format!(
                    "{label} changed; retry counter reset; re-VERIFY required for further ops"
                ),
            ),
            ManageOutcome::WrongCredential { retries_left } => fmt_line(
                f,
                &format!("current {label} was wrong ({retries_left} retries left)"),
            ),
            ManageOutcome::Locked => fmt_line(
                f,
                &format!("{label} is blocked -- use the PUK to unblock before retrying"),
            ),
            ManageOutcome::Other(StatusWord::WrongLength) => {
                fmt_line(f, "card rejected APDU length (SW=6700) -- host bug")
            }
            ManageOutcome::Other(sw) => fmt_line(
                f,
                &format!("card returned unexpected SW={:#06X}", sw.as_u16()),
            ),
        }
    }
}

/// Target PIN slot and validated replacement value for [`unblock_pin`].
#[derive(Debug)]
pub enum UnblockPinTarget {
    /// Unblock and replace Basic PIN 1.
    Pin1(Pin1),
    /// Unblock and replace Signature PIN 2.
    Pin2(Pin2),
}

impl UnblockPinTarget {
    /// Which PIN slot this unblock targets.
    #[must_use]
    pub const fn slot(&self) -> PinManageSlot {
        match self {
            Self::Pin1(_) => PinManageSlot::Pin1,
            Self::Pin2(_) => PinManageSlot::Pin2,
        }
    }
}

/// Outcome report of [`unblock_pin`].
#[derive(Debug, Clone)]
pub struct UnblockPinReport {
    /// PC/SC reader name the unblock APDU landed against.
    pub reader: String,
    /// Printed serial (`CredentialIdentity::best_serial()`) of the bound card.
    pub card_serial: String,
    /// Cardholder name (`CredentialIdentity::person_string()`).
    pub person: String,
    /// Which PIN slot the unblock APDU targeted.
    pub slot: PinManageSlot,
    /// Card-side outcome from `RESET RETRY COUNTER`.
    pub outcome: ManageOutcome,
}

impl fmt::Display for UnblockPinReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_line(f, &format!("reader: {}", self.reader))?;
        if !self.card_serial.is_empty() {
            fmt_line(f, &format!("card:   {}", self.card_serial))?;
        }
        if !self.person.is_empty() {
            fmt_line(f, &format!("person: {}", self.person))?;
        }
        let label = self.slot.label();
        match &self.outcome {
            ManageOutcome::Ok => fmt_line(
                f,
                &format!(
                    "{label} unblocked; retry counter reset to max; re-VERIFY required for further ops"
                ),
            ),
            ManageOutcome::WrongCredential { retries_left } => fmt_line(
                f,
                &format!(
                    "PUK was wrong ({retries_left} retries left on the PUK itself; \
                     exhausting it permanently bricks the card)"
                ),
            ),
            ManageOutcome::Locked => fmt_line(
                f,
                "PUK is itself blocked -- card needs DVV reissue, no software recovery",
            ),
            ManageOutcome::Other(StatusWord::WrongLength) => {
                fmt_line(f, "card rejected APDU length (SW=6700) -- host bug")
            }
            ManageOutcome::Other(sw) => fmt_line(
                f,
                &format!("card returned unexpected SW={:#06X}", sw.as_u16()),
            ),
        }
    }
}

/// Counter-safe pre-prompt summary returned by [`probe_unblock_gate_for_slot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnblockGateReport {
    /// PUK status that cleared the retry floor.
    pub puk_status: PinStatus,
    /// Current counter-safe status of the target PIN slot, if readable.
    pub target_status: Option<PinStatus>,
}

/// Requires whole-card FINEID activation and returns the selected PIN’s
/// counter-safe [`PinStatus`].
fn require_activated<T: CardTransport>(
    transport: &mut T,
    ctx: &PinManagementCardContext,
    slot: PinManageSlot,
) -> Result<PinStatus, CardPinError> {
    let status = transport
        .pin_status_with_scheme(ctx.numbering(), slot.as_pin_slot())
        .map_err(auth_to_card_pin)?;
    refineid_auth::activation::require_activated(
        transport,
        ctx.numbering(),
        ctx.scheme(),
        Some((slot.as_pin_slot(), status)),
    )
    .map_err(auth_to_card_pin)?;
    Ok(status)
}

/// Runs the counter-safe pre-prompt gate for [`change_pin`] on a read-only
/// session so callers can refuse an unactivated slot or retry-floor counter
/// before prompting for PINs.
///
/// # Errors
/// Returns [`CardPinError::CardSessionRevoked`],
/// [`CardPinError::CardLooksUnactivated`], [`CardPinError::RetryFloor`], or
/// reader/transport failures.
pub fn probe_change_gate<B: CardOpsBackend>(
    backend: &B,
    ctx: &PinManagementCardContext,
    slot: PinManageSlot,
) -> Result<PinStatus, CardPinError> {
    let mut transport = Gate {
        backend,
        source: ctx.insertion(),
        prompt: &ctx.session.prompt,
        serial: ctx.bound_serial(),
    }
    .bind(())
    .run()?;
    select_pin2_application_if_needed(&mut transport, ctx, slot.as_pin_slot())?;
    let status = require_activated(&mut transport, ctx, slot)?;
    check_retry_floor_with_scheme(slot.as_pin_slot().into(), status, ctx.numbering())
        .map_err(CardPinError::RetryFloor)?;
    Ok(status)
}

/// Runs the counter-safe pre-prompt gate for [`unblock_pin`] on a read-only
/// session so callers can refuse a PUK at the retry floor before prompting for
/// the PUK and replacement PIN.
///
/// # Errors
/// Returns [`CardPinError::CardSessionRevoked`], [`CardPinError::RetryFloor`],
/// or reader/transport failures.
pub fn probe_unblock_gate<B: CardOpsBackend>(
    backend: &B,
    ctx: &PinManagementCardContext,
) -> Result<PinStatus, CardPinError> {
    let mut transport = Gate {
        backend,
        source: ctx.insertion(),
        prompt: &ctx.session.prompt,
        serial: ctx.bound_serial(),
    }
    .bind(())
    .run()?;
    refineid_auth::activation::require_recovery(&mut transport, ctx.numbering())
        .map_err(auth_to_card_pin)?;
    let status = transport
        .probe_puk_status_with_scheme(ctx.numbering())
        .unwrap_or(PinStatus::NoInfo);
    check_retry_floor_with_scheme(FlooredCredential::Puk, status, ctx.numbering())
        .map_err(CardPinError::RetryFloor)?;
    Ok(status)
}

/// As [`probe_unblock_gate`], also reporting the target PIN slot's current
/// counter-safe status in the same read session (for CLI informational notes
/// when the target PIN is not currently locked).
///
/// # Errors
/// As [`probe_unblock_gate`].
pub fn probe_unblock_gate_for_slot<B: CardOpsBackend>(
    backend: &B,
    ctx: &PinManagementCardContext,
    slot: PinManageSlot,
) -> Result<UnblockGateReport, CardPinError> {
    let mut transport = Gate {
        backend,
        source: ctx.insertion(),
        prompt: &ctx.session.prompt,
        serial: ctx.bound_serial(),
    }
    .bind(())
    .run()?;
    refineid_auth::activation::require_recovery_for_slot(
        &mut transport,
        ctx.numbering(),
        Some(slot.as_pin_slot()),
    )
    .map_err(auth_to_card_pin)?;
    let puk_status = transport
        .probe_puk_status_with_scheme(ctx.numbering())
        .unwrap_or(PinStatus::NoInfo);
    check_retry_floor_with_scheme(FlooredCredential::Puk, puk_status, ctx.numbering())
        .map_err(CardPinError::RetryFloor)?;
    select_pin2_application_if_needed(&mut transport, ctx, slot.as_pin_slot())?;
    let target_status = transport
        .pin_status_with_scheme(ctx.numbering(), slot.as_pin_slot())
        .ok();
    Ok(UnblockGateReport {
        puk_status,
        target_status,
    })
}

/// Rotates Basic PIN 1 or Signature PIN 2 inside a single transactional PIN
/// sequence that resets the card on exit.
///
/// Card-side answers such as a wrong current PIN or a locked slot are returned
/// in [`ChangePinReport::outcome`] rather than as `Err`.
///
/// # Errors
/// Returns card-swap, unactivated-slot, retry-floor, length-policy, PKCS#15,
/// or transport failures.
pub fn change_pin<B: CardOpsBackend>(
    backend: &B,
    ctx: PinManagementCardContext,
    credentials: ChangePinCredentials,
) -> Result<ChangePinReport, CardPinError> {
    let person = ctx.identity().person_string();
    let card_serial = ctx.identity().best_serial().unwrap_or("").to_owned();
    let reader_name = ctx.reader_id().as_str().to_owned();
    let manage_slot = credentials.slot();
    let outcome = perform(backend, &ctx, credentials)?;

    Ok(ChangePinReport {
        reader: reader_name,
        card_serial,
        person,
        slot: manage_slot,
        outcome,
    })
}

/// Unblocks and replaces Basic PIN 1 or Signature PIN 2 with the PUK inside a
/// single transactional PIN sequence that resets the card on exit.
///
/// The gate checks only the PUK's own retry floor — not the target PIN's
/// activation state — so blocked organizational PINs and post-2026 preset PINs
/// locked before activation can always be recovered with the PUK.
///
/// # Errors
/// Returns card-swap, PUK retry-floor, length-policy, PKCS#15, or transport
/// failures.
pub fn unblock_pin<B: CardOpsBackend>(
    backend: &B,
    ctx: PinManagementCardContext,
    puk: Puk,
    new_pin: UnblockPinTarget,
) -> Result<UnblockPinReport, CardPinError> {
    let person = ctx.identity().person_string();
    let card_serial = ctx.identity().best_serial().unwrap_or("").to_owned();
    let reader_name = ctx.reader_id().as_str().to_owned();
    let manage_slot = new_pin.slot();
    let outcome = perform(
        backend,
        &ctx,
        Recovery {
            puk,
            target: new_pin,
        },
    )?;

    Ok(UnblockPinReport {
        reader: reader_name,
        card_serial,
        person,
        slot: manage_slot,
        outcome,
    })
}

struct Recovery {
    puk: Puk,
    target: UnblockPinTarget,
}

impl Maintenance for ChangePinCredentials {
    type Selection = PinManagementCardContext;
    type Output = ManageOutcome;
    fn apply<E: core::fmt::Debug + core::fmt::Display + refineid_apdu::TransportErrorExt>(
        self,
        ctx: &Self::Selection,
        tx: &mut crate::backend::PinSequenceTransport<'_, E>,
        _: impl Fn() -> Result<(), CardPinError>,
    ) -> Result<Self::Output, CardPinError> {
        let credentials = self;
        let manage_slot = credentials.slot();
        let slot = manage_slot.as_pin_slot();
        let numbering = ctx.numbering();
        tx.select_pkcs15_application()
            .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
        re_verify_session(tx, ctx.bound_serial())?;
        let lengths = tx
            .read_card_pin_lengths_with_scheme(numbering)
            .map_err(auth_to_card_pin)?;

        select_pin2_application_if_needed(tx, ctx, slot)?;
        let status = require_activated(tx, ctx, manage_slot)?;
        check_retry_floor_with_scheme(slot.into(), status, numbering)
            .map_err(CardPinError::RetryFloor)?;

        restore_pkcs15_if_pin2_selected(tx, ctx, slot)?;
        re_verify_session(tx, ctx.bound_serial())?;
        select_pin2_application_if_needed(tx, ctx, slot)?;

        match credentials {
            ChangePinCredentials::Pin1 { current, new } => tx
                .change_pin1(&lengths, current, new)
                .map_err(auth_to_card_pin),
            ChangePinCredentials::Pin2 { current, new } => tx
                .change_pin2(&lengths, current, new)
                .map_err(auth_to_card_pin),
        }
    }
}

impl Maintenance for Recovery {
    type Selection = PinManagementCardContext;
    type Output = ManageOutcome;
    fn apply<E: core::fmt::Debug + core::fmt::Display + refineid_apdu::TransportErrorExt>(
        self,
        ctx: &Self::Selection,
        tx: &mut crate::backend::PinSequenceTransport<'_, E>,
        _: impl Fn() -> Result<(), CardPinError>,
    ) -> Result<Self::Output, CardPinError> {
        let Recovery {
            puk,
            target: new_pin,
        } = self;
        let manage_slot = new_pin.slot();
        let numbering = ctx.numbering();
        tx.select_pkcs15_application()
            .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
        re_verify_session(tx, ctx.bound_serial())?;
        let lengths = tx
            .read_card_pin_lengths_with_scheme(numbering)
            .map_err(auth_to_card_pin)?;

        let puk_status = tx
            .probe_puk_status_with_scheme(numbering)
            .unwrap_or(PinStatus::NoInfo);
        check_retry_floor_with_scheme(FlooredCredential::Puk, puk_status, numbering)
            .map_err(CardPinError::RetryFloor)?;

        re_verify_session(tx, ctx.bound_serial())?;
        select_pin2_application_if_needed(tx, ctx, manage_slot.as_pin_slot())?;

        match new_pin {
            UnblockPinTarget::Pin1(new) => tx
                .unblock_pin1(&lengths, puk, new)
                .map_err(auth_to_card_pin),
            UnblockPinTarget::Pin2(new) => tx
                .unblock_pin2(&lengths, puk, new)
                .map_err(auth_to_card_pin),
        }
    }
}
