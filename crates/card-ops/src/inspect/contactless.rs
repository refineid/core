// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Counter-safe contactless (PACE) card inspection.

use refineid_apdu::{Aid, CardTransport};
use refineid_atr::Atr;
use refineid_auth::{
    ActivationScheme, PinChangeRecord, PinManageOps as _, PinOps as _, PinReferenceScheme, PinSlot,
    PinStatus,
};
use refineid_cms::x509::OwnedCert;
use refineid_pace::{Can, OpenedByCan, PaceSession, SmTransport, read_card_access, run_pace};
use refineid_pcsc::{ReaderAccessCap, ReaderFilter, ReaderPickError};
use refineid_pkcs15::{
    CertSlot as CoreCertSlot, ChipSerial, PKCS15_AID, Pkcs15Ops as _, PrintedSerial,
    derive_printed_serial, render_chip_serial,
};

use super::contact::pin_change_record_flag;
use crate::backend::{CardOpsBackend, CardSessionTransport};
use crate::document::{DocumentKind, DocumentRegistry};
use crate::pin::{
    ActivationEvidence, CardPinError, PinActivation, activation_scheme_for_card, auth_to_card_pin,
    judge_activation, pin2_requires_change, probe_pin_change_record,
};
use crate::reader_pick::{CredentialIdentity, identity_from_certificate, pick_contactless_reader};

/// Counter-safe snapshot of a contactless card read over a CAN-opened PACE
/// secure-messaging channel.
#[derive(Debug, Clone)]
pub struct ContactlessSnapshot {
    /// Exact PC/SC reader name.
    pub reader: String,
    /// Complete PC/SC contactless ATR used for pre-PACE credential lookup.
    pub lookup_atr: Atr,
    /// Full PKCS#15 chip serial read inside secure messaging.
    pub serial: ChipSerial,
    /// Printed card serial derived from [`Self::serial`], when available.
    pub printed_serial: Option<PrintedSerial>,
    /// Certificate-derived holder identity and printed serial.
    pub identity: CredentialIdentity,
    /// Certificate-derived holder display line.
    pub person: String,
    /// Credential-reference numbering the card answered to over PACE.
    pub numbering: PinReferenceScheme,
    /// FINEID activation scheme derived from the numbering and auth cert
    /// validity start; `None` for Estonian eID cards.
    pub scheme: Option<ActivationScheme>,
    /// Side-effect-free PIN 1 status inside secure messaging.
    pub pin1: Option<PinStatus>,
    /// Side-effect-free PIN 2 status inside secure messaging.
    pub pin2: Option<PinStatus>,
    /// Side-effect-free PUK status inside secure messaging when safe to query
    /// (probed on FINEID citizen and Estonian eID cards via Case 1 VERIFY /
    /// container read; `None` on organizational cards inside CAN-PACE).
    pub puk: Option<PinStatus>,
    /// `EstEID` 2025 PIN 2 changed flag (`DF 2F`) read inside secure
    /// messaging; `None` on FINEID cards.
    pub pin2_changed: Option<bool>,
}

impl ContactlessSnapshot {
    /// Overall activation evidence from counter-safe PIN statuses.
    #[must_use]
    pub const fn activation(&self) -> ActivationEvidence {
        judge_activation(self.pin1_activation(), self.pin2_activation())
    }

    /// Whether PIN 1 awaits its activation.
    #[must_use]
    pub const fn pin1_activation(&self) -> PinActivation {
        match self.scheme {
            Some(scheme) => PinActivation::judge(scheme, PinChangeRecord::Unreadable, self.pin1),
            None => PinActivation::Activated,
        }
    }

    /// Whether PIN 2 awaits its activation.
    #[must_use]
    pub const fn pin2_activation(&self) -> PinActivation {
        match self.scheme {
            Some(scheme) => PinActivation::judge(scheme, PinChangeRecord::Unreadable, self.pin2),
            None => PinActivation::Activated,
        }
    }

    /// Exact activation-code digit count for the card's FINEID scheme, if any.
    #[must_use]
    pub const fn activation_code_length(&self) -> Option<usize> {
        match self.scheme {
            Some(scheme) => Some(scheme.activation_entry_digit_count()),
            None => None,
        }
    }

    /// Whether the card's initial PIN 2 must be changed before document
    /// signing is allowed (`EstEID` 2025 `DF 2F == 00`).
    #[must_use]
    pub const fn pin2_requires_change_before_signing(&self) -> bool {
        pin2_requires_change(self.numbering, self.pin2, self.pin2_changed)
    }
}

/// Returns the contactless ATR of a card currently on a contactless slot, or
/// `None` if no contactless card is present.
///
/// # Errors
/// Returns reader ambiguity or backend errors other than absence of a
/// contactless card.
pub fn contactless_lookup_atr<B: CardOpsBackend>(
    backend: &B,
    reader_filter: Option<&ReaderFilter>,
) -> Result<Option<Atr>, CardPinError> {
    let reader_id = match pick_contactless_reader(backend, reader_filter) {
        Ok(reader_id) => reader_id,
        Err(
            ReaderPickError::NoReaders
            | ReaderPickError::NoCardPresent
            | ReaderPickError::NoFineidCard { .. }
            | ReaderPickError::CardMute { .. },
        ) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let transport = backend
        .open_exclusive(&reader_id, ReaderAccessCap::Read)
        .map_err(B::map_error)?;
    let atr = transport
        .atr()
        .map_err(|error| CardPinError::Transport(format!("contactless ATR failed: {error}")))?;
    Ok(Some(atr))
}

fn read_protected_auth_cert<T: CardTransport>(
    transport: &mut SmTransport<T, OpenedByCan>,
    numbering: PinReferenceScheme,
) -> Result<OwnedCert, CardPinError>
where
    T::Error: core::fmt::Display,
{
    let parsed = if numbering == PinReferenceScheme::Estonian {
        let standard_aid = Aid::from_slice(PKCS15_AID).map_err(|error| {
            CardPinError::Transport(format!("standard PKCS#15 AID invalid: {error}"))
        })?;
        let profile = transport
            .discover_authentication_profile(&standard_aid)
            .map_err(|error| {
                CardPinError::Transport(format!("protected auth cert discovery: {error}"))
            })?;
        transport
            .read_certificate_at(profile.auth_cert_path())
            .map(|cert| OwnedCert::from_der(cert.as_bytes()))
    } else {
        transport
            .read_certificate(CoreCertSlot::Authentication)
            .map(|cert| OwnedCert::from_der(cert.as_bytes()))
    }
    .map_err(|error| CardPinError::Transport(format!("protected auth cert read: {error}")))?;
    parsed.map_err(|error| CardPinError::Transport(format!("protected auth cert parse: {error}")))
}

fn open_contactless_pace<T: CardSessionTransport>(
    transport: &mut T,
    can: &Can,
) -> Result<PaceSession<OpenedByCan>, CardPinError>
where
    T::Error: core::fmt::Display,
{
    let _master_file_selection = transport.select_mf();
    let card_access = match read_card_access(transport) {
        Ok(card_access) => card_access,
        Err(error) => {
            let read_error =
                CardPinError::Transport(format!("contactless EF.CardAccess read failed: {error}"));
            transport.reset().map_err(|reset_error| {
                CardPinError::Transport(format!(
                    "contactless EF.CardAccess read failed: {error}; card power reset failed: {reset_error}"
                ))
            })?;
            return Err(read_error);
        }
    };
    match run_pace(transport, &card_access, can) {
        Ok(session) => Ok(session),
        Err(error) => {
            let pace_error = CardPinError::AccessNumberRejected(format!("{error}"));
            transport.reset().map_err(|reset_error| {
                CardPinError::Transport(format!(
                    "contactless PACE failed: {error}; card power reset failed: {reset_error}"
                ))
            })?;
            Err(pace_error)
        }
    }
}

/// Inspects a contactless card over PACE opened with its printed CAN, then
/// power-resets the card so the secure-messaging session never outlives the
/// inspection.
///
/// No PIN, PUK, or PIN-modifying command is sent.
///
/// # Errors
/// Returns reader-pick, PACE, secure-messaging, serial, certificate, or
/// cleanup power-reset failures.
pub fn inspect_contactless<B: CardOpsBackend>(
    backend: &B,
    reader_filter: Option<&ReaderFilter>,
    can: &Can,
) -> Result<ContactlessSnapshot, CardPinError> {
    let reader_id = pick_contactless_reader(backend, reader_filter)?;
    let mut transport = backend
        .open_exclusive(&reader_id, ReaderAccessCap::Read)
        .map_err(|error| CardPinError::Transport(format!("open contactless reader: {error}")))?;
    let lookup_atr = transport
        .atr()
        .map_err(|error| CardPinError::Transport(format!("contactless ATR failed: {error}")))?;

    let pace_session = open_contactless_pace(&mut transport, can)?;
    let mut transport = SmTransport::new(transport, pace_session);

    let result = (|| {
        // The ATR selects a file layout only. The same channel still
        // supplies the live certificate and credential evidence below.
        let serial = match DocumentKind::from_atr(&lookup_atr) {
            DocumentKind::FinnishCitizenV31 | DocumentKind::FinnishCitizenV40 => {
                transport
                    .select_pkcs15_application()
                    .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
                transport
                    .read_selected_token_serial()
                    .map_err(|error| {
                        CardPinError::Transport(format!("protected EF.TokenInfo read: {error}"))
                    })?
                    .rendered()
            }
            _ => transport
                .read_token_info()
                .map_err(|error| {
                    CardPinError::Transport(format!("protected EF.TokenInfo read: {error}"))
                })?
                .serial_number_hex()
                .cloned()
                .map(render_chip_serial)
                .ok_or_else(|| CardPinError::CardSerialUnavailable {
                    description: "protected EF.TokenInfo did not publish a card serial".to_owned(),
                })?,
        };
        let numbering = transport
            .resolve_pin_reference_scheme()
            .map_err(auth_to_card_pin)?;

        read_snapshot(&mut transport, &reader_id, lookup_atr, serial, numbering)
    })();

    let mut raw_transport = transport
        .into_inner()
        .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset);
    let reset_result = raw_transport.reset().map_err(|error| {
        CardPinError::Transport(format!("contactless cleanup power reset failed: {error}"))
    });
    match (result, reset_result) {
        (Err(error), _) => Err(error),
        (Ok(snapshot), Ok(())) => Ok(snapshot),
        (Ok(_snapshot), Err(error)) => Err(error),
    }
}

fn read_snapshot<T: CardTransport>(
    transport: &mut SmTransport<T, OpenedByCan>,
    reader_id: &refineid_pcsc::ReaderId,
    lookup_atr: Atr,
    serial: ChipSerial,
    numbering: PinReferenceScheme,
) -> Result<ContactlessSnapshot, CardPinError> {
    let printed_serial = derive_printed_serial(&serial);
    let cert_owned = read_protected_auth_cert(transport, numbering)?;
    let cert = cert_owned.view();
    let scheme = match numbering {
        PinReferenceScheme::Estonian => None,
        PinReferenceScheme::Organizational => {
            Some(activation_scheme_for_card(numbering, None).ok_or_else(|| {
                CardPinError::Transport(
                    "protected organization activation scheme unavailable".to_owned(),
                )
            })?)
        }
        PinReferenceScheme::Citizen => Some(
            activation_scheme_for_card(numbering, Some(cert.not_before)).ok_or_else(|| {
                CardPinError::Transport(
                    "protected auth cert validity start could not be converted".to_owned(),
                )
            })?,
        ),
    };
    let mut identity = identity_from_certificate(&cert);
    if let Some(ref printed) = printed_serial {
        identity = identity.with_printed_serial(printed.clone());
    }
    let person = identity.holder_line();

    transport
        .select_pkcs15_application()
        .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
    let pin1 = transport
        .pin_status_with_scheme(numbering, PinSlot::Pin1)
        .ok();
    let pin2 = transport
        .pin_status_with_scheme(numbering, PinSlot::Pin2)
        .ok();
    let (puk, pin2_changed) = match numbering {
        PinReferenceScheme::Estonian => {
            let puk = transport.probe_puk_status_with_scheme(numbering).ok();
            let pin2_record = probe_pin_change_record(transport, numbering, PinSlot::Pin2);
            (puk, pin_change_record_flag(pin2_record))
        }
        PinReferenceScheme::Citizen => {
            let puk = transport.probe_puk_status_with_scheme(numbering).ok();
            (puk, None)
        }
        PinReferenceScheme::Organizational => (None, None),
    };

    Ok(ContactlessSnapshot {
        reader: reader_id.as_str().to_owned(),
        lookup_atr,
        serial,
        printed_serial,
        identity,
        person,
        numbering,
        scheme,
        pin1,
        pin2,
        puk,
        pin2_changed,
    })
}

impl DocumentRegistry {
    /// Inspect the exact personal NFC insertion selected by a native reader.
    /// A counter of zero cannot prove continuity. No reader substring match.
    ///
    /// # Errors
    /// Fail if the insertion, protected identity or release is uncertain.
    pub fn inspect_citizen_at<B: CardOpsBackend>(
        backend: &B,
        reader: &refineid_pcsc::ReaderId,
        events: u32,
        can: &Can,
    ) -> Result<ContactlessSnapshot, CardPinError> {
        use refineid_pcsc::DocumentSession as _;
        let current = || {
            if events != 0 && backend.card_events(reader).map_err(B::map_error)? == events {
                Ok(())
            } else {
                Err(CardPinError::CardSessionRevoked {
                    reason: "NFC insertion changed".into(),
                })
            }
        };
        current()?;
        let card = backend
            .open_session(reader, ReaderAccessCap::Read)
            .map_err(B::map_error)?;
        let atr = card
            .atr()
            .map_err(|error| CardPinError::Transport(error.to_string()))?;
        let result = card
            .read_document(|raw| {
                current()?;
                let (mut protected, serial) =
                    Self::citizen_on_transaction(raw, &atr, can)?.into_parts();
                read_snapshot(
                    &mut protected,
                    reader,
                    atr,
                    serial,
                    PinReferenceScheme::Citizen,
                )
            })
            .map_err(B::map_error)??;
        current()?;
        Ok(result)
    }
}
