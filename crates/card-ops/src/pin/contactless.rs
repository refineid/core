// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Transactional contactless (PACE) PIN rotation and PUK unblock workflows
//! for FINEID citizen cards, Estonian eID 2025 cards, and FINEID
//! organizational cards.

use core::fmt;

use refineid_apdu::CardTransport;
use refineid_auth::{
    ChannelProof, ManageOutcome, Pin1PaceChannelOps as _, Pin2ChangeError, Pin2PaceChannelOps as _,
    PinManageOps as _, PinOps as _, PinReferenceScheme, Puk, PukPaceChannelOps as _,
};
use refineid_pace::{Can, PaceError, SmTransport, read_card_access, run_pace};
use refineid_pcsc::ReaderFilter;
use refineid_pkcs15::{Pkcs15Ops as _, derive_printed_serial, render_chip_serial};

use super::reader::{Maintenance, perform_on};
use crate::backend::CardOpsBackend;

use super::error::{CardPinError, auth_to_card_pin};
use super::manage::{ChangePinCredentials, ChangePinReport, UnblockPinReport, UnblockPinTarget};

/// Single-use local NFC selection. Capture before collecting any credentials.
///
/// ```compile_fail
/// use refineid_card_ops::{ContactlessSelection, CardOpsBackend};
/// fn reuse<B: CardOpsBackend>(selection: ContactlessSelection<'_, B>) {
///     drop(selection);
///     drop(selection);
/// }
/// ```
pub struct ContactlessSelection<'a, B: CardOpsBackend> {
    backend: &'a B,
    channel: B::Transport,
    source: ContactlessSource,
}

pub(super) struct ContactlessSource {
    pub(super) insertion: refineid_pcsc::CardInsertion,
    pub(super) prompt: super::prompt::Prompt,
}

/// Select the insertion that owns the next contactless maintenance prompt.
///
/// # Errors
/// Returns selection failures or a conflicting maintenance dispatch.
pub fn select_contactless<'a, B: CardOpsBackend>(
    backend: &'a B,
    reader_filter: Option<&ReaderFilter>,
) -> Result<ContactlessSelection<'a, B>, CardPinError> {
    crate::document::DocumentRegistry::default()
        .open_contactless_maintenance(backend, reader_filter)
}

impl crate::document::DocumentRegistry {
    /// Bind a PACE maintenance prompt to one local contactless insertion.
    ///
    /// # Errors
    /// Return selection or connection failure before collecting a credential.
    pub fn open_contactless_maintenance<'a, B: CardOpsBackend>(
        &mut self,
        backend: &'a B,
        reader_filter: Option<&ReaderFilter>,
    ) -> Result<ContactlessSelection<'a, B>, CardPinError> {
        let insertion = self.pick_contactless_insertion(backend, reader_filter)?;
        let prompt = super::prompt::Prompt::capture(insertion.reader())?;
        // Keep a shared handle, never a transaction, across entry. Reader
        // reconnection can recycle the event counter but invalidates the handle.
        let channel = backend
            .open_exclusive(
                insertion.reader(),
                refineid_pcsc::ReaderAccessCap::PinSequence,
            )
            .map_err(B::map_error)?;
        super::reader::confirm(backend, &insertion)?;
        Ok(ContactlessSelection {
            backend,
            channel,
            source: ContactlessSource { insertion, prompt },
        })
    }
}

fn read_contactless_serial<T: CardTransport>(transport: &mut T) -> String {
    transport
        .read_token_info()
        .ok()
        .and_then(|token| token.serial_number_hex().cloned())
        .map(render_chip_serial)
        .and_then(|serial| derive_printed_serial(&serial))
        .map(|printed| printed.as_str().to_owned())
        .unwrap_or_default()
}

fn map_can_pace_error<E: fmt::Display>(error: PaceError<E>) -> CardPinError {
    match error {
        PaceError::RetryFloor(refusal) => CardPinError::RetryFloor(refusal),
        other => CardPinError::AccessNumberRejected(format!("{other}")),
    }
}

fn map_org_pace_error<E: fmt::Display>(error: PaceError<E>) -> Result<ManageOutcome, CardPinError> {
    match error {
        PaceError::RetryFloor(refusal) => Err(CardPinError::RetryFloor(refusal)),
        PaceError::WrongPin { retries_left } | PaceError::WrongPuk { retries_left } => {
            if retries_left.get() == 0 {
                Ok(ManageOutcome::Locked)
            } else {
                Ok(ManageOutcome::WrongCredential { retries_left })
            }
        }
        other => Err(CardPinError::Transport(format!(
            "organizational PACE failed: {other}"
        ))),
    }
}

fn map_pin2_change_error<E: fmt::Display>(error: Pin2ChangeError<E>) -> CardPinError {
    match error {
        Pin2ChangeError::Auth(auth_err) => auth_to_card_pin(auth_err),
        Pin2ChangeError::Directory(dir_err) => {
            CardPinError::Pkcs15Select(format!("SELECT DF.ESIGN: {dir_err}"))
        }
    }
}

/// Unblocks and replaces PIN 1 or PIN 2 with `puk` over a CAN-opened PACE
/// secure-messaging channel inside one transactional `PinSequence` (resetting
/// the card on exit).
///
/// Works for FINEID citizen cards (`Gemalto S4-1 v3.1`, `Thales S4-1 v4.0`)
/// and `EstEID 2025` cards. The PUK's retry floor and card PIN-length bounds
/// are enforced before `RESET RETRY COUNTER` is transmitted.
///
/// # Errors
/// Returns stale-selection, CAN PACE, PUK retry-floor, length-policy, PKCS#15,
/// or transport failures.
pub fn unblock_pin_contactless_with_can<B: CardOpsBackend>(
    selected: ContactlessSelection<'_, B>,
    can: &Can,
    puk: Puk,
    target: UnblockPinTarget,
) -> Result<UnblockPinReport, CardPinError> {
    let ContactlessSelection {
        backend,
        channel,
        source,
    } = selected;
    let reader_name = source.insertion.reader().as_str().to_owned();
    let manage_slot = target.slot();

    let (card_serial, outcome) =
        perform_on(backend, channel, &source, CanRecovery { can, puk, target })?;

    Ok(UnblockPinReport {
        reader: reader_name,
        card_serial,
        person: String::new(),
        slot: manage_slot,
        outcome,
    })
}

/// Rotates PIN 1 or PIN 2 over a CAN-opened PACE secure-messaging channel
/// inside one transactional `PinSequence` (resetting the card on exit).
///
/// Works for FINEID citizen cards and `EstEID 2025` cards. Enforces the card's
/// PIN-length bounds and retry floor before `CHANGE REFERENCE DATA` is sent.
///
/// # Errors
/// Returns stale-selection, CAN PACE, retry-floor, length-policy, PKCS#15, or
/// transport failures.
pub fn change_pin_contactless_with_can<B: CardOpsBackend>(
    selected: ContactlessSelection<'_, B>,
    can: &Can,
    credentials: ChangePinCredentials,
) -> Result<ChangePinReport, CardPinError> {
    let ContactlessSelection {
        backend,
        channel,
        source,
    } = selected;
    let reader_name = source.insertion.reader().as_str().to_owned();
    let manage_slot = credentials.slot();

    let (card_serial, outcome) =
        perform_on(backend, channel, &source, CanChange { can, credentials })?;

    Ok(ChangePinReport {
        reader: reader_name,
        card_serial,
        person: String::new(),
        slot: manage_slot,
        outcome,
    })
}

/// Unblocks and replaces PIN 1 or PIN 2 on a contactless FINEID organizational
/// card (`Idemia Cosmo X`) by establishing `PACE(PUK)` and issuing a
/// `PaceHandshake` `RESET RETRY COUNTER` inside one `PinSequence`.
///
/// # Errors
/// Returns stale-selection, PUK retry-floor, length-policy, PKCS#15 / `DF.ESIGN`
/// selection, or transport failures. A wrong PUK surfaces as
/// [`ManageOutcome::WrongCredential`] or [`ManageOutcome::Locked`] inside `Ok`.
pub fn unblock_org_pin_contactless<B: CardOpsBackend>(
    selected: ContactlessSelection<'_, B>,
    puk: Puk,
    target: UnblockPinTarget,
) -> Result<UnblockPinReport, CardPinError> {
    let ContactlessSelection {
        backend,
        channel,
        source,
    } = selected;
    let reader_name = source.insertion.reader().as_str().to_owned();
    let manage_slot = target.slot();

    let (card_serial, outcome) =
        perform_on(backend, channel, &source, OrgRecovery { puk, target })?;

    Ok(UnblockPinReport {
        reader: reader_name,
        card_serial,
        person: String::new(),
        slot: manage_slot,
        outcome,
    })
}

/// Rotates PIN 1 or PIN 2 on a contactless FINEID organizational card
/// (`Idemia Cosmo X`) by opening `PACE(PIN1)` or `PACE(PIN2)` and executing
/// `CHANGE REFERENCE DATA` (`PresentAgain`) inside one `PinSequence`.
///
/// # Errors
/// Returns stale-selection, retry-floor, length-policy, PKCS#15 / `DF.ESIGN`
/// selection, or transport failures. A wrong current PIN surfaces as
/// [`ManageOutcome::WrongCredential`] or [`ManageOutcome::Locked`] inside `Ok`.
pub fn change_org_pin_contactless<B: CardOpsBackend>(
    selected: ContactlessSelection<'_, B>,
    credentials: ChangePinCredentials,
) -> Result<ChangePinReport, CardPinError> {
    let ContactlessSelection {
        backend,
        channel,
        source,
    } = selected;
    let reader_name = source.insertion.reader().as_str().to_owned();
    let manage_slot = credentials.slot();

    let (card_serial, outcome) = perform_on(backend, channel, &source, OrgChange { credentials })?;

    Ok(ChangePinReport {
        reader: reader_name,
        card_serial,
        person: String::new(),
        slot: manage_slot,
        outcome,
    })
}

struct CanRecovery<'a> {
    can: &'a Can,
    puk: Puk,
    target: UnblockPinTarget,
}
impl Maintenance for CanRecovery<'_> {
    type Selection = ContactlessSource;
    type Output = (String, ManageOutcome);
    fn apply<E: core::fmt::Debug + core::fmt::Display + refineid_apdu::TransportErrorExt>(
        self,
        _source: &Self::Selection,
        tx: &mut crate::backend::PinSequenceTransport<'_, E>,
        _: impl Fn() -> Result<(), CardPinError>,
    ) -> Result<Self::Output, CardPinError> {
        let Self { can, puk, target } = self;
        let _mf = tx.select_mf();
        let card_access = read_card_access(tx).map_err(|error| {
            CardPinError::Transport(format!("contactless EF.CardAccess read failed: {error}"))
        })?;
        let session = run_pace(tx, &card_access, can).map_err(map_can_pace_error)?;
        let mut sm = SmTransport::new(tx.reborrow(), session);

        sm.select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let card_serial = read_contactless_serial(&mut sm);
        sm.select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let numbering = sm
            .resolve_pin_reference_scheme()
            .map_err(auth_to_card_pin)?;
        let lengths = sm
            .read_card_pin_lengths_with_scheme(numbering)
            .map_err(auth_to_card_pin)?;

        let outcome = match target {
            UnblockPinTarget::Pin1(new) => sm
                .unblock_pin1(&lengths, puk, new)
                .map_err(auth_to_card_pin)?,
            UnblockPinTarget::Pin2(new) => sm
                .unblock_pin2(&lengths, puk, new)
                .map_err(auth_to_card_pin)?,
        };
        Ok((card_serial, outcome))
    }
}

struct CanChange<'a> {
    can: &'a Can,
    credentials: ChangePinCredentials,
}
impl Maintenance for CanChange<'_> {
    type Selection = ContactlessSource;
    type Output = (String, ManageOutcome);
    fn apply<E: core::fmt::Debug + core::fmt::Display + refineid_apdu::TransportErrorExt>(
        self,
        _source: &Self::Selection,
        tx: &mut crate::backend::PinSequenceTransport<'_, E>,
        _: impl Fn() -> Result<(), CardPinError>,
    ) -> Result<Self::Output, CardPinError> {
        let Self { can, credentials } = self;
        let _mf = tx.select_mf();
        let card_access = read_card_access(tx).map_err(|error| {
            CardPinError::Transport(format!("contactless EF.CardAccess read failed: {error}"))
        })?;
        let session = run_pace(tx, &card_access, can).map_err(map_can_pace_error)?;
        let mut sm = SmTransport::new(tx.reborrow(), session);

        sm.select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let card_serial = read_contactless_serial(&mut sm);
        sm.select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let numbering = sm
            .resolve_pin_reference_scheme()
            .map_err(auth_to_card_pin)?;
        let lengths = sm
            .read_card_pin_lengths_with_scheme(numbering)
            .map_err(auth_to_card_pin)?;

        let outcome = match credentials {
            ChangePinCredentials::Pin1 { current, new } => sm
                .change_pin1(&lengths, current, new)
                .map_err(auth_to_card_pin)?,
            ChangePinCredentials::Pin2 { current, new } => sm
                .change_pin2(&lengths, current, new)
                .map_err(auth_to_card_pin)?,
        };
        Ok((card_serial, outcome))
    }
}

struct OrgRecovery {
    puk: Puk,
    target: UnblockPinTarget,
}
impl Maintenance for OrgRecovery {
    type Selection = ContactlessSource;
    type Output = (String, ManageOutcome);
    fn apply<E: core::fmt::Debug + core::fmt::Display + refineid_apdu::TransportErrorExt>(
        self,
        _source: &Self::Selection,
        tx: &mut crate::backend::PinSequenceTransport<'_, E>,
        _: impl Fn() -> Result<(), CardPinError>,
    ) -> Result<Self::Output, CardPinError> {
        let Self { puk, target } = self;
        let _mf = tx.select_mf();
        let card_access = read_card_access(tx).map_err(|error| {
            CardPinError::Transport(format!("contactless EF.CardAccess read failed: {error}"))
        })?;
        refineid_pace::check_org_recovery(tx, &card_access, target.slot().as_pin_slot())
            .map_err(|error| CardPinError::Transport(format!("recovery preflight: {error}")))?;
        let session = match run_pace(tx, &card_access, &puk) {
            Ok(session) => session,
            Err(error) => return map_org_pace_error(error).map(|o| (String::new(), o)),
        };
        let mut sm = SmTransport::new(tx.reborrow(), session);

        sm.select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let card_serial = read_contactless_serial(&mut sm);
        sm.select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let lengths = sm
            .read_card_pin_lengths_with_scheme(PinReferenceScheme::Organizational)
            .map_err(auth_to_card_pin)?;

        let outcome = match target {
            UnblockPinTarget::Pin1(new) => sm
                .reset_pin1_after_puk_pace(&lengths, new, ChannelProof::PaceHandshake)
                .map_err(auth_to_card_pin)?,
            UnblockPinTarget::Pin2(new) => {
                sm.select_esign_directory().map_err(|error| {
                    CardPinError::Pkcs15Select(format!("SELECT DF.ESIGN: {error}"))
                })?;
                sm.reset_pin2_after_puk_pace(&lengths, new, ChannelProof::PaceHandshake)
                    .map_err(auth_to_card_pin)?
            }
        };
        Ok((card_serial, outcome))
    }
}

struct OrgChange {
    credentials: ChangePinCredentials,
}
impl Maintenance for OrgChange {
    type Selection = ContactlessSource;
    type Output = (String, ManageOutcome);
    fn apply<E: core::fmt::Debug + core::fmt::Display + refineid_apdu::TransportErrorExt>(
        self,
        _source: &Self::Selection,
        tx: &mut crate::backend::PinSequenceTransport<'_, E>,
        _: impl Fn() -> Result<(), CardPinError>,
    ) -> Result<Self::Output, CardPinError> {
        let Self { credentials } = self;
        let _mf = tx.select_mf();
        let card_access = read_card_access(tx).map_err(|error| {
            CardPinError::Transport(format!("contactless EF.CardAccess read failed: {error}"))
        })?;

        match credentials {
            ChangePinCredentials::Pin1 { current, new } => {
                let session = match run_pace(tx, &card_access, &current) {
                    Ok(session) => session,
                    Err(error) => {
                        return map_org_pace_error(error).map(|o| (String::new(), o));
                    }
                };
                let mut sm = SmTransport::new(tx.reborrow(), session);
                sm.select_pkcs15_application()
                    .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
                let card_serial = read_contactless_serial(&mut sm);
                sm.select_pkcs15_application()
                    .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
                let lengths = sm
                    .read_card_pin_lengths_with_scheme(PinReferenceScheme::Organizational)
                    .map_err(auth_to_card_pin)?;
                let outcome = sm
                    .change_pin1_after_pin1_pace(&lengths, new, ChannelProof::PresentAgain(current))
                    .map_err(auth_to_card_pin)?;
                Ok((card_serial, outcome))
            }
            ChangePinCredentials::Pin2 { current, new } => {
                let session = match run_pace(tx, &card_access, &current) {
                    Ok(session) => session,
                    Err(error) => {
                        return map_org_pace_error(error).map(|o| (String::new(), o));
                    }
                };
                let mut sm = SmTransport::new(tx.reborrow(), session);
                sm.select_pkcs15_application()
                    .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
                let card_serial = read_contactless_serial(&mut sm);
                sm.select_pkcs15_application()
                    .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
                let lengths = sm
                    .read_card_pin_lengths_with_scheme(PinReferenceScheme::Organizational)
                    .map_err(auth_to_card_pin)?;
                let outcome = sm
                    .change_pin2_after_pin2_pace(&lengths, new, ChannelProof::PresentAgain(current))
                    .map_err(map_pin2_change_error)?;
                Ok((card_serial, outcome))
            }
        }
    }
}
