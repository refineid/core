// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card-session binding, typestate contexts, serial re-verification, and
//! Estonian qualified-signature application selection.

use refineid_apdu::{Aid, CardTransport, StatusWord};
use refineid_atr::fineid::FineidCardModel;
use refineid_auth::{
    ActivationScheme, CardPinLengths, PinManageOps as _, PinOps as _, PinReferenceScheme, PinSlot,
};
use refineid_cms::x509::DateTime;
use refineid_pcsc::{DocumentSession, ReaderAccessCap, ReaderFilter, ReaderId};
use refineid_pkcs15::{ChipSerial, PKCS15_AID, Pkcs15Error, Pkcs15Ops as _};

use crate::backend::{CardOpsBackend, CardSessionTransport as _};
use crate::reader_pick::{ContactIdentity, CredentialIdentity};

use super::continuity::ensure_serial;
use super::error::{CardPinError, auth_to_card_pin};
use super::types::activation_scheme_for_card;

/// Which card application owns Signature PIN 2 on an Estonian eID card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QualifiedApplication {
    /// Signature PIN 2 lives in the standard PKCS#15 application
    /// (`PKCS15_AID`).
    Standard,
    /// Signature PIN 2 lives in a distinct qualified-signature application
    /// AID.
    Distinct(Aid),
    /// Neither `PKCS15_AID` nor `EF.DIR` published a qualified-signature
    /// profile.
    Absent,
}

/// Bound card session: a [`ChipSerial`], reference numbering, and optional
/// FINEID activation scheme have been captured from the physical card.
///
/// Downstream flows promote this session into either
/// [`PinManagementCardContext`] (for `change_pin` / `unblock_pin`) or
/// [`ActivationCardContext`] (for `activate`).
#[derive(Debug, Clone)]
pub struct BoundCardSession {
    pub(super) prompt: super::prompt::Prompt,
    pub(super) token: refineid_pkcs15::TokenSerial,
    insertion: refineid_pcsc::CardInsertion,
    details: CardDetails,
}

/// Read-only display and policy information for a selected insertion.
/// A detached copy grants no authority to operate on a card.
#[derive(Debug, Clone)]
pub struct CardDetails {
    /// PC/SC reader id captured at session open; subsequent operations bind
    /// to this exact reader.
    pub reader_id: ReaderId,
    /// Person identity extracted from the auth cert's subject DN.
    pub identity: CredentialIdentity,
    /// Display serial for the selected chip. The session keeps the exact token separately.
    pub bound_serial: ChipSerial,
    /// ATR-classified FINEID card model; `None` for organizational and
    /// Estonian eID cards.
    pub model: Option<FineidCardModel>,
    /// The credential-reference numbering the card answered to.
    pub numbering: PinReferenceScheme,
    /// Authentication certificate validity start, when read.
    pub validity_start: Option<DateTime>,
    /// The card's FINEID activation scheme; `None` for cards without FINEID
    /// factory activation (Estonian eID).
    pub scheme: Option<ActivationScheme>,
    /// Qualified-signature application location discovered on an Estonian eID
    /// card (`Standard` for non-Estonian cards).
    pub qualified_application: QualifiedApplication,
    /// Card-advertised PIN/PUK length constraints captured counter-safely
    /// when opening the session, if readable.
    pub lengths: Option<CardPinLengths>,
}

impl core::ops::Deref for BoundCardSession {
    type Target = CardDetails;
    fn deref(&self) -> &CardDetails {
        &self.details
    }
}

impl BoundCardSession {
    /// The physical insertion bound at reader selection.
    #[must_use]
    pub const fn insertion(&self) -> &refineid_pcsc::CardInsertion {
        &self.insertion
    }

    /// Promotes a bound session into [`PinManagementCardContext`].
    #[must_use]
    pub const fn into_pin_management_context(self) -> PinManagementCardContext {
        PinManagementCardContext { session: self }
    }

    /// Promotes a bound session into [`ActivationCardContext`].
    #[must_use]
    pub const fn into_activation_context(self) -> ActivationCardContext {
        ActivationCardContext { session: self }
    }
}

/// Card session promoted into the PIN-management (`change_pin` / `unblock_pin`)
/// typestate.
#[derive(Debug, Clone)]
pub struct PinManagementCardContext {
    pub(super) session: BoundCardSession,
}

impl PinManagementCardContext {
    pub(super) const fn insertion(&self) -> &refineid_pcsc::CardInsertion {
        self.session.insertion()
    }

    /// Borrows the reader id this context is bound to.
    #[must_use]
    pub const fn reader_id(&self) -> &ReaderId {
        &self.session.details.reader_id
    }

    /// Borrows the person identity captured at session open.
    #[must_use]
    pub const fn identity(&self) -> &CredentialIdentity {
        &self.session.details.identity
    }

    /// Borrows the PKCS#15 chip serial bound at session open.
    #[must_use]
    pub const fn bound_serial(&self) -> &ChipSerial {
        &self.session.details.bound_serial
    }

    /// ATR-classified FINEID card model captured at session open, if any.
    #[must_use]
    pub const fn model(&self) -> Option<FineidCardModel> {
        self.session.details.model
    }

    /// Credential-reference numbering captured at session open.
    #[must_use]
    pub const fn numbering(&self) -> PinReferenceScheme {
        self.session.details.numbering
    }

    /// FINEID activation scheme captured at session open, if any.
    #[must_use]
    pub const fn scheme(&self) -> Option<ActivationScheme> {
        self.session.details.scheme
    }

    /// Discovered Estonian qualified-signature application location.
    #[must_use]
    pub const fn qualified_application(&self) -> &QualifiedApplication {
        &self.session.details.qualified_application
    }

    /// Card-advertised PIN/PUK length constraints captured at session open.
    #[must_use]
    pub const fn lengths(&self) -> Option<&CardPinLengths> {
        self.session.details.lengths.as_ref()
    }
}

/// Pre-activation card context for [`super::activate`] and
/// [`super::probe_activation_gate`].
#[derive(Debug, Clone)]
pub struct ActivationCardContext {
    pub(super) session: BoundCardSession,
}

impl core::ops::Deref for ActivationCardContext {
    type Target = CardDetails;
    fn deref(&self) -> &CardDetails {
        &self.session.details
    }
}

impl ActivationCardContext {
    pub(super) const fn insertion(&self) -> &refineid_pcsc::CardInsertion {
        self.session.insertion()
    }

    /// Exact activation-code digit count for the card's FINEID scheme, if any.
    #[must_use]
    pub fn expected_activation_pin_length(&self) -> Option<usize> {
        self.scheme
            .map(ActivationScheme::activation_entry_digit_count)
    }

    /// Whether the card answers the organization reference numbering.
    #[must_use]
    pub const fn is_organization_card(&self) -> bool {
        matches!(
            self.session.details.numbering,
            PinReferenceScheme::Organizational
        )
    }
}

/// Opens and binds a card session on the picked contact reader.
///
/// # Errors
/// Returns [`CardPinError::CardModelNotSupported`] if a citizen FINEID card's
/// ATR is not recognized, or a reader, chip identity, profile or certificate error.
pub fn establish_card_session<B: CardOpsBackend>(
    backend: &B,
    reader_filter: Option<&ReaderFilter>,
) -> Result<BoundCardSession, CardPinError> {
    crate::document::DocumentRegistry::default().open_maintenance(backend, reader_filter)
}

impl crate::document::DocumentRegistry {
    /// For an ABI that returns the displayed reader and chip serial, require
    /// both before binding a new operation. Reader filters permit substrings,
    /// so a second reader with a similar name cannot inherit the selection.
    /// Callers retaining a CardSnapshot can use the original session instead.
    ///
    /// # Errors
    /// Reject ambiguous readers and changes of reader or card before PIN use.
    pub fn open_displayed_maintenance<B: CardOpsBackend>(
        &mut self,
        backend: &B,
        submitted: super::DisplayedMaintenance,
        serial: &ChipSerial,
    ) -> Result<BoundCardSession, CardPinError> {
        submitted.check(backend)?;
        let reader = submitted.prompt.reader();
        let filter = ReaderFilter::new(reader.as_str());
        let mut session = self.open_maintenance(backend, Some(&filter))?;
        if reader.as_str().is_empty()
            || &session.reader_id != reader
            || session.insertion() != &submitted.insertion
        {
            return Err(CardPinError::CardSessionRevoked {
                reason: "the displayed reader changed".into(),
            });
        }
        ensure_serial(serial, &session.bound_serial)?;
        // A competing dispatch could have ended during discovery. Never
        // adopt a newer prompt for credentials already held by the caller.
        submitted.check(backend)?;
        session.prompt = submitted.prompt;
        Ok(session)
    }

    /// Bind activation or PIN management to one currently observed contact insertion.
    /// Setup-only cards stay eligible here even without a browser identity.
    ///
    /// # Errors
    /// Return the selection or card error before accepting any credential.
    pub fn open_maintenance<B: CardOpsBackend>(
        &mut self,
        backend: &B,
        reader_filter: Option<&ReaderFilter>,
    ) -> Result<BoundCardSession, CardPinError> {
        self.read_maintenance(backend, reader_filter, |session, _| session)
    }

    /// Keep status probes on the same public channel as the confirmed chip.
    /// No snapshot escapes a failed transaction or a changed insertion.
    pub(crate) fn read_maintenance<B: CardOpsBackend, R>(
        &mut self,
        backend: &B,
        reader_filter: Option<&ReaderFilter>,
        finish: impl FnOnce(BoundCardSession, <B::Transport as DocumentSession>::Channel<'_>) -> R,
    ) -> Result<R, CardPinError> {
        let (insertion, contact) =
            self.pick_fineid_insertion(backend, reader_filter, |_, serial| serial)?;
        let reader_id = insertion.reader().clone();
        let card = backend
            .open_session(&reader_id, ReaderAccessCap::Read)
            .map_err(B::map_error)?;
        let atr = card.atr();
        let result = card
            .read_document(|mut transport| {
                let atr =
                    atr.map_err(|e| CardPinError::Transport(format!("ATR parse failed: {e}")))?;
                let classified = FineidCardModel::from_atr(&atr);
                let ContactIdentity {
                    serial: bound_serial,
                    identity,
                    primary_start,
                } = ContactIdentity::confirmed(&mut transport, &contact)?;
                transport
                    .select_pkcs15_application()
                    .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
                let numbering = transport
                    .resolve_pin_reference_scheme()
                    .map_err(auth_to_card_pin)?;
                let model = match (classified, numbering) {
                    (Ok(model), _) => Some(model),
                    (Err(_), PinReferenceScheme::Organizational | PinReferenceScheme::Estonian) => {
                        None
                    }
                    (Err(e), PinReferenceScheme::Citizen) => {
                        return Err(CardPinError::CardModelNotSupported(e));
                    }
                };
                let (validity_start, scheme) = match numbering {
                    PinReferenceScheme::Organizational => {
                        let scheme =
                            activation_scheme_for_card(numbering, None).ok_or_else(|| {
                                CardPinError::Transport(
                                    "organization activation scheme unavailable".to_owned(),
                                )
                            })?;
                        (None, Some(scheme))
                    }
                    PinReferenceScheme::Citizen => {
                        let not_before = primary_start.ok_or_else(|| {
                            CardPinError::Transport(
                                "primary authentication certificate unavailable".into(),
                            )
                        })?;
                        let scheme = activation_scheme_for_card(numbering, Some(not_before))
                            .ok_or_else(|| {
                                CardPinError::Transport(
                                    "auth cert gives no validity start".to_owned(),
                                )
                            })?;
                        (Some(not_before), Some(scheme))
                    }
                    PinReferenceScheme::Estonian => (None, None),
                };

                let qualified_application =
                    discover_qualified_application(&mut transport, numbering)?;
                let lengths = transport.read_card_pin_lengths_with_scheme(numbering).ok();

                let session = BoundCardSession {
                    prompt: super::prompt::Prompt::capture(&reader_id)?,
                    token: contact,
                    insertion: insertion.clone(),
                    details: CardDetails {
                        reader_id,
                        identity,
                        bound_serial,
                        model,
                        numbering,
                        validity_start,
                        scheme,
                        qualified_application,
                        lengths,
                    },
                };
                Ok::<_, CardPinError>(finish(session, transport))
            })
            .map_err(B::map_error)??;
        super::reader::confirm(backend, &insertion)?;
        Ok(result)
    }
}

/// Opens and binds a session on the picked contact reader and promotes it into
/// [`ActivationCardContext`].
///
/// # Errors
/// As [`establish_card_session`].
pub fn classify_card_for_activation<B: CardOpsBackend>(
    backend: &B,
    reader_filter: Option<&ReaderFilter>,
) -> Result<ActivationCardContext, CardPinError> {
    establish_card_session(backend, reader_filter).map(BoundCardSession::into_activation_context)
}

/// Discovers which application holds Signature PIN 2 on an Estonian eID card,
/// restoring `PKCS15_AID` before returning.
fn discover_qualified_application<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
) -> Result<QualifiedApplication, CardPinError> {
    if numbering != PinReferenceScheme::Estonian {
        return Ok(QualifiedApplication::Standard);
    }
    let application = locate_qualified_application(transport)?;
    transport
        .select_pkcs15_application()
        .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    Ok(application)
}

pub(super) fn locate_qualified_application<T: CardTransport>(
    transport: &mut T,
) -> Result<QualifiedApplication, CardPinError> {
    let standard_aid =
        Aid::from_slice(PKCS15_AID).map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    let discovered = match transport.discover_qualified_signature_profile(&standard_aid) {
        Ok(profile) => Some(profile),
        Err(err) if is_slot_absent_error(&err) => {
            match transport.discover_estonian_qualified_signature_profile() {
                Ok(profile) => Some(profile),
                Err(dir_err) if is_slot_absent_error(&dir_err) => None,
                Err(dir_err) => {
                    return Err(CardPinError::Transport(format!(
                        "EstEID qualified profile discovery: {dir_err}"
                    )));
                }
            }
        }
        Err(err) => {
            return Err(CardPinError::Transport(format!(
                "EstEID qualified profile discovery: {err}"
            )));
        }
    };
    Ok(match discovered {
        Some(profile) if profile.application_aid().as_bytes() == PKCS15_AID => {
            QualifiedApplication::Standard
        }
        Some(profile) => QualifiedApplication::Distinct(profile.application_aid().clone()),
        None => QualifiedApplication::Absent,
    })
}

/// Whether a PKCS#15 read error indicates an absent slot or file rather than
/// a transport or protocol failure.
const fn is_slot_absent_error<E>(error: &Pkcs15Error<E>) -> bool {
    matches!(
        error,
        Pkcs15Error::Status(StatusWord::FileNotFound | StatusWord::ReferenceDataNotFound)
    )
}

/// Selects the discovered Estonian qualified-signature application AID before
/// PIN 2 probes or management commands.
pub(crate) fn select_qualified_application_for_pin2<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    qualified_application: &QualifiedApplication,
) -> Result<(), CardPinError> {
    if numbering != PinReferenceScheme::Estonian {
        return Ok(());
    }
    match qualified_application {
        QualifiedApplication::Standard => Ok(()),
        QualifiedApplication::Distinct(aid) => transport
            .select_application(aid)
            .map_err(|e| CardPinError::Pkcs15Select(format!("select qualified app: {e}"))),
        QualifiedApplication::Absent => Err(CardPinError::Pkcs15Select(
            "EstEID qualified-signature application was not found on the card".to_owned(),
        )),
    }
}

/// Restores `PKCS15_AID` after probing or operating inside a distinct Estonian
/// qualified-signature application.
pub(crate) fn restore_pkcs15_after_qualified_application<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    qualified_application: &QualifiedApplication,
) -> Result<(), CardPinError> {
    if numbering == PinReferenceScheme::Estonian
        && matches!(qualified_application, QualifiedApplication::Distinct(_))
    {
        transport
            .select_pkcs15_application()
            .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    }
    Ok(())
}

/// Selects the discovered Estonian qualified-signature application AID before
/// PIN 2 probes and management commands.
pub(super) fn select_pin2_application_if_needed<T: CardTransport>(
    transport: &mut T,
    ctx: &PinManagementCardContext,
    slot: PinSlot,
) -> Result<(), CardPinError> {
    if slot == PinSlot::Pin2 {
        select_qualified_application_for_pin2(
            transport,
            ctx.numbering(),
            ctx.qualified_application(),
        )?;
    }
    Ok(())
}

/// Restores `PKCS15_AID` before `EF.TokenInfo` re-verification when a distinct
/// Estonian qualified-signature application was selected for PIN 2.
pub(super) fn restore_pkcs15_if_pin2_selected<T: CardTransport>(
    transport: &mut T,
    ctx: &PinManagementCardContext,
    slot: PinSlot,
) -> Result<(), CardPinError> {
    if slot == PinSlot::Pin2 {
        restore_pkcs15_after_qualified_application(
            transport,
            ctx.numbering(),
            ctx.qualified_application(),
        )?;
    }
    Ok(())
}
