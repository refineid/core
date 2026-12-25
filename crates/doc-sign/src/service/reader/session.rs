// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card session trait, pre-PIN preparation, and PIN presentation.

use super::commit::Committed;
use super::discovery::{
    SlotCertificateDiscovery, SlotKeyReference, ensure_expected_serial, live_token_serial,
    read_slot_certificate,
};
use super::error::ReaderSignError;
use super::flow::SignOptions;
use crate::document::{self, DocumentPlan};
use crate::identity::ChipSerial;
use crate::pin::{CardPin, PinRole, PinSource};
use crate::service::{
    SignErrorKind, SignSlot, document_signer, ensure_visible_signature_format, load_data_objects,
};
use refineid_apdu::{Aid, CardTransport};
use refineid_auth::{PinOps as _, PinReferenceScheme, check_retry_floor_with_scheme};
use refineid_cms::x509::OwnedCert;
use refineid_pcsc::{PcscCard, PcscError, PcscTransactionCard};
use refineid_pkcs15::UnvalidatedCertificate;

/// A card session the signing flow drives: a reset in place, which
/// PACE starts from, and one PIN-bearing transaction ended with a card
/// reset.
pub trait SigningSession: CardTransport + Sized {
    /// The transport the PIN sequence's body receives.
    type Sequence<'a>: CardTransport;

    /// Reset the card in place, returning it to its post-ATR state.
    ///
    /// # Errors
    /// The backend's reset failure.
    fn reset_card(&mut self) -> Result<(), PcscError>;

    /// Run `body` inside one transaction that ends with a card reset,
    /// consuming the session.
    ///
    /// # Errors
    /// The backend's failure to begin or to end the transaction.
    fn pin_sequence<R>(
        self,
        body: impl for<'a> FnOnce(Self::Sequence<'a>) -> R,
    ) -> Result<R, PcscError>;
}

impl SigningSession for PcscCard {
    type Sequence<'a> = PcscTransactionCard<'a, 'a>;

    fn reset_card(&mut self) -> Result<(), PcscError> {
        self.reset()
    }

    fn pin_sequence<R>(
        self,
        body: impl for<'a> FnOnce(Self::Sequence<'a>) -> R,
    ) -> Result<R, PcscError> {
        Self::pin_sequence(self, |card: PcscTransactionCard<'_, '_>| body(card))
    }
}

/// What the card established before the PIN prompt: the slot's
/// certificate, the document bound to it, the PIN reference numbering
/// and the card's serial.
pub(super) struct Prepared {
    /// DER of the slot cert.
    pub(super) cert_der: UnvalidatedCertificate,
    /// The same certificate, parsed.
    pub(super) cert_owned: OwnedCert,
    /// The half-built document the signature completes, when a format
    /// was asked for.
    pub(super) plan: Option<DocumentPlan>,
    /// The PIN reference numbering the card declared.
    pub(super) scheme: PinReferenceScheme,
    /// Discovered PKCS#15 application AID when directory discovery
    /// resolved the card; `None` selects standard
    /// [`refineid_pkcs15::PKCS15_AID`].
    pub(super) application_aid: Option<Aid>,
    /// Optional EF.PrKDF-discovered key reference for cards whose key
    /// references are discovered via PKCS#15 directories (e.g. EstEID 2025).
    pub(super) key_reference: Option<SlotKeyReference>,
    /// The serial EF.TokenInfo named before the prompt.
    pub(super) serial: Option<ChipSerial>,
    /// The retry status read before the prompt.
    pub(super) pin_status: refineid_auth::verify::PinStatus,
}

/// Ask the card which reference numbering it speaks.
///
/// A VERIFY status probe against an absent reference answers
/// `SW=6A88` without touching any retry counter, so the probe
/// costs one command and no risk.
fn resolve_pin_reference_scheme<T: CardTransport>(
    transport: &mut T,
) -> Result<PinReferenceScheme, ReaderSignError> {
    transport
        .resolve_pin_reference_scheme()
        .map_err(|e| ReaderSignError::Transport(format!("{e}")))
}

/// Refuse when the slot's PIN counter is below the shared retry floor,
/// before the PIN is asked for. The VERIFY applies the same rule on its
/// own probe when the PIN is presented; this earlier reading spares the
/// holder a prompt whose entry would not be sent.
fn check_slot_retry_floor<T: CardTransport>(
    transport: &mut T,
    slot: SignSlot,
    scheme: PinReferenceScheme,
) -> Result<refineid_auth::verify::PinStatus, ReaderSignError> {
    let status = transport
        .pin_status_with_scheme(scheme, slot.pin_slot())
        .map_err(|e| ReaderSignError::Transport(format!("{e}")))?;
    check_retry_floor_with_scheme(slot.pin_slot().into(), status, scheme)
        .map_err(ReaderSignError::RetryFloor)?;
    Ok(status)
}

/// The card-facing preparation both interface paths share once the
/// PKCS#15 application is selected on `transport`: cert read + parse,
/// the document bound to the cert and the displayed card, the PIN
/// reference numbering, and the retry floor. Runs before the PIN is
/// asked for, so a missing cert, a swapped card, a malformed request
/// or a counter below the floor ends the flow without a prompt.
pub(super) fn prepare_on_card<T: CardTransport>(
    transport: &mut T,
    options: &SignOptions,
    input_bytes: &[u8],
) -> Result<Prepared, ReaderSignError> {
    let slot = options.slot;
    let SlotCertificateDiscovery {
        cert_der,
        key_reference,
        application_aid,
        discovered_pin_reference,
    } = read_slot_certificate(transport, slot)?;
    let serial = live_token_serial(transport, application_aid.as_ref())?;
    if let Some(expected) = options.expected_serial.as_ref() {
        ensure_expected_serial(expected, serial.as_ref())?;
    }
    let cert_owned =
        OwnedCert::from_der(cert_der.as_bytes()).map_err(|e| ReaderSignError::CertUnavailable {
            slot,
            detail: format!("parse: {e}"),
        })?;

    // What the card will sign, for a document: a structure built around
    // the certificate just read -- CAdES signed attributes, or a
    // canonical ds:SignedInfo -- which is why this cannot happen before
    // the card is open.
    let plan = match options.document {
        None => None,
        Some(ref request) => {
            let cert = cert_owned.view();
            let parameters =
                document_signer(&cert, cert.spki.algorithm(), slot, request.signing_time)?;
            let objects = load_data_objects(&options.input, request, input_bytes)?;
            ensure_visible_signature_format(request)?;
            request.check_signer_path(cert_der.as_bytes())?;
            Some(
                document::plan(request.format, objects, &parameters, &request.metadata)
                    .map_err(SignErrorKind::Document)?,
            )
        }
    };

    // The reference numbering is the card's to declare (citizen
    // S1 v4.2, organizational S4-2 v4.0, or Estonian eID), resolved by
    // counter-safe probes before any PIN is asked for.
    let scheme = resolve_pin_reference_scheme(transport)?;
    if let Some(discovered_ref) = discovered_pin_reference
        && discovered_ref != scheme.reference(slot.pin_slot())
    {
        return Err(ReaderSignError::CertUnavailable {
            slot,
            detail: format!(
                "EF.AOD PIN reference {discovered_ref:#04X} disagrees with resolved {:?} reference {:#04X}",
                scheme,
                scheme.reference(slot.pin_slot())
            ),
        });
    }
    let pin_status = check_slot_retry_floor(transport, slot, scheme)?;
    refineid_auth::activation::require_activated(
        transport,
        scheme,
        None,
        Some((slot.pin_slot(), pin_status)),
    )
    .map_err(|error| ReaderSignError::CertUnavailable {
        slot,
        detail: format!("activation check: {error}"),
    })?;
    let pin_is_blocked = matches!(pin_status, refineid_auth::verify::PinStatus::Locked)
        || matches!(
            pin_status,
            refineid_auth::verify::PinStatus::Remaining(retries) if retries.is_exhausted()
        );
    if slot.pin_role() == PinRole::Pin2 && !pin_is_blocked {
        let requires_change = transport
            .pin2_requires_change_before_signing_with_scheme(scheme)
            .map_err(|e| ReaderSignError::Transport(format!("{e}")))?;
        if requires_change {
            return Err(ReaderSignError::Pin2ChangeRequired);
        }
    }
    Ok(Prepared {
        cert_der,
        cert_owned,
        plan,
        scheme,
        application_aid,
        key_reference,
        serial,
        pin_status,
    })
}

/// Ask `pin` for `slot`'s PIN and hand it to `verify`. Unless the card
/// signed, the source forgets the PIN: one the card refused, one typed
/// for a card that has since changed, or one whose sequence failed
/// before or after VERIFY is never presented again.
pub(super) fn present_pin(
    pin: &mut dyn PinSource,
    slot: SignSlot,
    scheme: PinReferenceScheme,
    pin_status: refineid_auth::verify::PinStatus,
    verify: impl FnOnce(CardPin) -> Result<Committed, ReaderSignError>,
) -> Result<Committed, ReaderSignError> {
    let retry_limit = scheme.pin_retry_limit();
    if slot.pin_role() == PinRole::Pin1 {
        let keep_pre = matches!(
            pin_status,
            refineid_auth::verify::PinStatus::Remaining(r) if r.get() == retry_limit
        );
        if !keep_pre {
            pin.forget();
        }
    }

    let outcome = verify(
        pin.pin(slot.pin_role())
            .map_err(ReaderSignError::PinEntry)?,
    );

    match &outcome {
        Ok(committed) => {
            let keep = if slot.pin_role() == PinRole::Pin1 {
                matches!(
                    committed.pin_status_before_verify,
                    refineid_auth::verify::PinStatus::Remaining(r) if r.get() == retry_limit
                )
            } else {
                true
            };
            if !keep {
                pin.forget();
            }
        }
        Err(_) => {
            pin.forget();
        }
    }
    outcome
}
