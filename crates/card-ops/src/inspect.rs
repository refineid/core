// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Counter-safe contact and contactless (PACE) card inspection, plus
//! displayed-serial-bound management helpers.

use refineid_apdu::{Aid, CardTransport};
use refineid_atr::fineid::FineidCardModel;
use refineid_auth::{
    ActivationScheme, CardPinLengths, PinChangeRecord, PinManageOps as _, PinOps as _,
    PinReferenceScheme, PinSlot, PinStatus, Puk,
};
use refineid_cms::x509::OwnedCert;
use refineid_pace::{Can, OpenedByCan, PaceSession, SmTransport, read_card_access, run_pace};
use refineid_pcsc::{ReaderAccessCap, ReaderBackend, ReaderFilter, ReaderPickError};
use refineid_pkcs15::{
    CertSlot as CoreCertSlot, ChipSerial, PKCS15_AID, Pkcs15Ops as _, PrintedSerial,
    derive_printed_serial, render_chip_serial,
};

use crate::backend::{CardOpsBackend, CardSessionTransport};
use crate::pin::{
    ActivateOptions, ActivateReport, ActivationEvidence, CardPinError, ChangePinCredentials,
    ChangePinReport, PinActivation, QualifiedApplication, UnblockPinReport, UnblockPinTarget,
    activate, activation_scheme_for_card, auth_to_card_pin, change_pin,
    classify_card_for_activation, ensure_serial, establish_card_session, judge_activation,
    pin2_requires_change, probe_pin_change_record, re_verify_session,
    restore_pkcs15_after_qualified_application, select_qualified_application_for_pin2, unblock_pin,
};
use crate::reader_pick::{CredentialIdentity, identity_from_certificate, pick_contactless_reader};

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

/// Counter-safe snapshot of a contactless card read over a CAN-opened PACE
/// secure-messaging channel.
#[derive(Debug, Clone)]
pub struct ContactlessSnapshot {
    /// Exact PC/SC reader name.
    pub reader: String,
    /// Complete PC/SC contactless ATR used for pre-PACE credential lookup.
    pub lookup_atr: Vec<u8>,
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
    /// (`None` on FINEID cards where a PUK query can terminate SM; probed on
    /// Estonian eID cards via Case 1 VERIFY).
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

/// Returns the contactless ATR of a card currently on a contactless slot, or
/// `None` if no contactless card is present.
///
/// # Errors
/// Returns reader ambiguity or backend errors other than absence of a
/// contactless card.
pub fn contactless_lookup_atr<B: CardOpsBackend>(
    backend: &B,
    reader_filter: Option<&ReaderFilter>,
) -> Result<Option<Vec<u8>>, CardPinError> {
    let reader_id = match pick_contactless_reader(backend, reader_filter) {
        Ok(reader_id) => reader_id,
        Err(
            ReaderPickError::NoReaders
            | ReaderPickError::NoCardPresent
            | ReaderPickError::NoFineidCard { .. },
        ) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let transport = backend
        .open_exclusive(&reader_id, ReaderAccessCap::Read)
        .map_err(B::map_error)?;
    let atr = transport
        .atr()
        .map_err(|error| CardPinError::Transport(format!("contactless ATR failed: {error}")))?;
    Ok(Some(atr.to_wire_bytes()))
}

/// Projects a card's [`PinChangeRecord`] into an optional boolean.
const fn pin_change_record_flag(record: PinChangeRecord) -> Option<bool> {
    match record {
        PinChangeRecord::Changed => Some(true),
        PinChangeRecord::Unchanged => Some(false),
        PinChangeRecord::Unreadable => None,
    }
}

/// Falls back to the scheme's profile bounds if reading card PIN lengths fails.
fn lengths_or_scheme_bounds<E>(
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

fn read_protected_auth_cert<T: CardTransport>(
    transport: &mut SmTransport<T, OpenedByCan>,
    numbering: PinReferenceScheme,
) -> Result<Vec<u8>, CardPinError>
where
    T::Error: core::fmt::Display,
{
    if numbering == PinReferenceScheme::Estonian {
        let standard_aid = Aid::from_slice(PKCS15_AID).map_err(|error| {
            CardPinError::Transport(format!("standard PKCS#15 AID invalid: {error}"))
        })?;
        let profile = transport
            .discover_authentication_profile(&standard_aid)
            .map_err(|error| {
                CardPinError::Transport(format!("protected auth cert discovery: {error}"))
            })?;
        return transport
            .read_certificate_at(profile.auth_cert_path())
            .map(|cert| cert.as_bytes().to_vec())
            .map_err(|error| {
                CardPinError::Transport(format!("protected auth cert read: {error}"))
            });
    }
    transport
        .read_certificate(CoreCertSlot::Authentication)
        .map(|cert| cert.as_bytes().to_vec())
        .map_err(|error| CardPinError::Transport(format!("protected auth cert read: {error}")))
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
        .map_err(|error| CardPinError::Transport(format!("contactless ATR failed: {error}")))?
        .to_wire_bytes();

    let pace_session = open_contactless_pace(&mut transport, can)?;
    let mut transport = SmTransport::new(transport, pace_session);

    let result = (|| {
        transport
            .select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let token = transport.read_token_info().map_err(|error| {
            CardPinError::Transport(format!("protected EF.TokenInfo read: {error}"))
        })?;
        let serial = token
            .serial_number_hex()
            .cloned()
            .map(render_chip_serial)
            .ok_or_else(|| CardPinError::CardSerialUnavailable {
                description: "protected EF.TokenInfo did not publish a card serial".to_owned(),
            })?;
        let printed_serial = derive_printed_serial(&serial);

        transport
            .select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let numbering = transport
            .resolve_pin_reference_scheme()
            .map_err(auth_to_card_pin)?;

        let auth_der = read_protected_auth_cert(&mut transport, numbering)?;
        let cert_owned = OwnedCert::from_der(&auth_der).map_err(|error| {
            CardPinError::Transport(format!("protected auth cert parse: {error}"))
        })?;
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
        let (puk, pin2_changed) = if numbering == PinReferenceScheme::Estonian {
            let puk = transport.probe_puk_status_with_scheme(numbering).ok();
            let pin2_record = probe_pin_change_record(&mut transport, numbering, PinSlot::Pin2);
            (puk, pin_change_record_flag(pin2_record))
        } else {
            (None, None)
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

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use std::rc::Rc;

    use const_oid::ObjectIdentifier;
    use refineid_apdu::iso7816::{
        ReadBinary, SelectEfNoFci, SelectFile, SelectFileResponseMode, SelectFileTarget,
    };
    use refineid_apdu::{
        ApduClass, CardTransport, CommandApdu, CredentialCommand, FileId, PinRetries, ResponseApdu,
        StatusWord, TransportOutcome,
    };
    use refineid_atr::{Atr, AtrError};
    use refineid_auth::{ActivationScheme, CardPinLengths, PinReferenceScheme, PinStatus};
    use refineid_ber::{BerEncoder, BerTag, Integer, OctetString, Oid, Sequence, Set};
    use refineid_cms::testkit::{CertificateSpec, TestCurve, TestKey, certificate};
    use refineid_cms::x509::DateTime;
    use refineid_pace::testkit::OrganizationalCard;
    use refineid_pace::{Can, EF_CARD_ACCESS_FID, PASSWORD_REF_CAN, PaceDomain, UnvalidatedCan};
    use refineid_pcsc::{ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo};
    use refineid_pkcs15::ChipSerial;

    use super::{
        contactless_lookup_atr, inspect_contactless, lengths_or_scheme_bounds, present_readers,
    };
    use crate::backend::{CardOpsBackend, CardSessionTransport, PinSequenceTransport};
    use crate::pin::CardPinError;

    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (BSI TR-03110-3 section A.1.1.1).
    const PACE_ECDH_GM_AES_256_OID: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("0.4.0.127.0.7.2.2.4.2.4");
    /// `PACEInfo` protocol version 2.
    const PACE_INFO_VERSION_TWO: u8 = 2;
    /// Synthetic contactless ATR.
    const CONTACTLESS_ATR: &[u8] = &[0x3B, 0x00];
    /// Minimum `EstEID` 2025 Signature PIN 2 length (`5` digits).
    const ESTONIAN_PIN2_MIN: usize = 5;
    /// Maximum PIN / PUK digit length (`12` digits).
    const PIN_MAX: usize = 12;
    /// Minimum PUK digit length (`8` digits).
    const PUK_MIN: usize = 8;
    /// Synthetic CAN digits for PACE test.
    // codeql[rust/hard-coded-cryptographic-value]: Synthetic unit-test CAN fixture.
    const TEST_CAN_STR: &str = "123456";
    /// Synthetic wrong CAN digits for PACE failure test.
    const WRONG_CAN_STR: &str = "654321";
    /// Offset of INS byte in an APDU.
    const INS_OFFSET: usize = 1;
    /// TokenInfo version.
    const TOKEN_VERSION: u8 = 0;
    /// Certificate serial.
    const CERT_SERIAL: u8 = 3;
    /// Certificate start year (post-2026 cutover).
    const CERT_YEAR: u16 = 2026;
    /// Certificate month (March).
    const CERT_MONTH: u8 = 3;
    /// Certificate end year.
    const CERT_END_YEAR: u16 = 2030;
    /// Certificate day.
    const CERT_DAY: u8 = 1;
    /// Five retries remaining.
    const FIVE_RETRIES: u8 = 5;
    /// Initial card events.
    const INITIAL_EVENTS: u32 = 0;

    fn ok_apdu(body: Vec<u8>) -> ResponseApdu {
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        ResponseApdu { body, sw1, sw2 }
    }

    fn status_apdu(sw: StatusWord) -> ResponseApdu {
        let [sw1, sw2] = sw.as_u16().to_be_bytes();
        ResponseApdu {
            body: Vec::new(),
            sw1,
            sw2,
        }
    }

    fn encode_token_info(serial: &[u8]) -> Vec<u8> {
        let mut inner = BerEncoder::default();
        let int_tag = u8::try_from(Integer::TAG).expect("int tag");
        let oct_tag = u8::try_from(OctetString::TAG).expect("oct tag");
        let seq_tag = u8::try_from(Sequence::TAG).expect("seq tag");
        inner.push_tlv(int_tag, [TOKEN_VERSION]).expect("version");
        inner.push_tlv(oct_tag, serial).expect("serial");
        refineid_ber::tlv(seq_tag, inner.finish()).expect("seq")
    }

    fn encode_card_access() -> Vec<u8> {
        let mut fields = BerEncoder::default();
        let oid_tag = u8::try_from(Oid::TAG).expect("oid tag");
        let int_tag = u8::try_from(Integer::TAG).expect("int tag");
        let seq_tag = u8::try_from(Sequence::TAG).expect("seq tag");
        let set_tag = u8::try_from(Set::TAG).expect("set tag");
        fields
            .push_tlv(oid_tag, PACE_ECDH_GM_AES_256_OID.as_bytes())
            .expect("oid");
        fields
            .push_tlv(int_tag, [PACE_INFO_VERSION_TWO])
            .expect("version");
        fields
            .push_tlv(int_tag, [PaceDomain::NistP384.parameter_id()])
            .expect("domain");
        let info = refineid_ber::tlv(seq_tag, fields.finish()).expect("info");
        refineid_ber::tlv(set_tag, info).expect("set")
    }

    fn test_auth_cert() -> Vec<u8> {
        let key = TestKey::derive(TestCurve::P384, b"contactless-auth-key");
        let issuer = TestKey::derive(TestCurve::P384, b"contactless-auth-issuer");
        let spec = CertificateSpec {
            serial: CERT_SERIAL,
            subject: "Liisa Testi",
            issuer: "Test FINEID CA",
            not_before: DateTime::new(CERT_YEAR, CERT_MONTH, CERT_DAY, 0, 0, 0).expect("start"),
            not_after: DateTime::new(CERT_END_YEAR, CERT_MONTH, CERT_DAY, 0, 0, 0).expect("end"),
            extensions: Vec::new(),
        };
        certificate(&spec, &key, &issuer)
    }

    struct ContactlessCard {
        pace_card: OrganizationalCard,
        card_access_bytes: Vec<u8>,
        selected_card_access: bool,
        resets: Rc<RefCell<usize>>,
    }

    impl CardSessionTransport for ContactlessCard {
        fn atr(&self) -> Result<Atr, AtrError> {
            Atr::new(CONTACTLESS_ATR)
        }

        fn reset(&mut self) -> Result<(), Self::Error> {
            *self.resets.borrow_mut() += 1;
            self.selected_card_access = false;
            Ok(())
        }
    }

    impl CardTransport for ContactlessCard {
        type Error = String;

        fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            let select_mf = SelectFile {
                class: ApduClass::Plain,
                target: SelectFileTarget::AnyByFileId(Some(FileId::MF)),
                response_mode: SelectFileResponseMode::None,
            }
            .into_apdu();
            let select_mf_empty = SelectFile {
                class: ApduClass::Plain,
                target: SelectFileTarget::AnyByFileId(None),
                response_mode: SelectFileResponseMode::None,
            }
            .into_apdu();
            let select_card_access = SelectEfNoFci {
                fid: FileId::new(EF_CARD_ACCESS_FID.to_be_bytes()),
            }
            .into_apdu();
            let read_binary_ins = ReadBinary::INS;

            let bytes = apdu.as_bytes();
            if bytes == select_mf.as_bytes() || bytes == select_mf_empty.as_bytes() {
                self.selected_card_access = false;
                return Ok(TransportOutcome::Response(ok_apdu(Vec::new())));
            }
            if bytes == select_card_access.as_bytes() {
                self.selected_card_access = true;
                return Ok(TransportOutcome::Response(ok_apdu(Vec::new())));
            }
            if bytes.get(INS_OFFSET) == Some(&read_binary_ins) && self.selected_card_access {
                self.selected_card_access = false;
                return Ok(TransportOutcome::Response(ok_apdu(
                    self.card_access_bytes.clone(),
                )));
            }
            self.pace_card
                .transmit(apdu)
                .map_err(|e| format!("pace card: {e}"))
        }

        fn transmit_credential(
            &mut self,
            _command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            Err("credential command forbidden during contactless inspect".to_owned())
        }
    }

    struct ContactlessBackend {
        reader: String,
        answers: Vec<ResponseApdu>,
        resets: Rc<RefCell<usize>>,
    }

    impl ReaderBackend for ContactlessBackend {
        type Transport = ContactlessCard;
        type Error = String;

        fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
            Ok(vec![ReaderInfo {
                id: ReaderId::new(self.reader.clone()),
                card_present: true,
                card_events: INITIAL_EVENTS,
            }])
        }

        fn card_events(&self, _reader: &ReaderId) -> Result<u32, Self::Error> {
            Ok(INITIAL_EVENTS)
        }

        fn open_exclusive(
            &self,
            _reader: &ReaderId,
            _access: ReaderAccessCap,
        ) -> Result<Self::Transport, Self::Error> {
            Ok(ContactlessCard {
                pace_card: OrganizationalCard::new(
                    PASSWORD_REF_CAN,
                    TEST_CAN_STR.as_bytes(),
                    self.answers.clone(),
                ),
                card_access_bytes: encode_card_access(),
                selected_card_access: false,
                resets: Rc::clone(&self.resets),
            })
        }
    }

    impl CardOpsBackend for ContactlessBackend {
        fn run_pin_sequence<R>(
            &self,
            _reader: &ReaderId,
            _body: impl FnOnce(&mut PinSequenceTransport<'_, Self::Error>) -> R,
        ) -> Result<R, Self::Error> {
            Err("unused in contactless inspect test".to_owned())
        }
    }

    #[test]
    fn lengths_that_do_not_read_take_the_scheme_bounds() {
        for numbering in [
            PinReferenceScheme::Citizen,
            PinReferenceScheme::Organizational,
            PinReferenceScheme::Estonian,
        ] {
            let failed: Result<CardPinLengths, &str> = Err("synthetic transport failure");
            assert_eq!(
                lengths_or_scheme_bounds(failed, numbering),
                CardPinLengths::not_listed(numbering)
            );
            let read: Result<CardPinLengths, &str> = Ok(CardPinLengths::not_listed(numbering));
            assert_eq!(
                lengths_or_scheme_bounds(read, numbering),
                CardPinLengths::not_listed(numbering)
            );
        }
        let estonian =
            lengths_or_scheme_bounds::<&str>(Err("unreadable"), PinReferenceScheme::Estonian);
        let pin2_range = estonian.pin2().accepted().expect("EstEID PIN 2 fallback");
        assert_eq!(pin2_range.min(), ESTONIAN_PIN2_MIN);
        assert_eq!(pin2_range.max(), PIN_MAX);
        let puk_range = estonian.puk().accepted().expect("EstEID PUK fallback");
        assert_eq!(puk_range.min(), PUK_MIN);
        assert_eq!(puk_range.max(), PIN_MAX);
    }

    #[test]
    fn contactless_pace_inspection_reads_protected_fields_and_resets_card() {
        let cert = test_auth_cert();
        let token_info = encode_token_info(b"1122334455");
        let five = StatusWord::PinIncorrect {
            retries: PinRetries::from_nibble(FIVE_RETRIES).expect("5"),
        };
        // Scripted protected responses in exact call order of `inspect_contactless`:
        // 1. select PKCS#15
        // 2. read_token_info -> select PKCS#15, select EF.TokenInfo, READ BINARY
        // 3. select PKCS#15
        // 4. resolve_pin_reference_scheme -> VERIFY PIN1 citizen (5 retries -> Citizen)
        // 5. read_certificate(Auth) -> select PKCS#15, select EF.AuthCert, READ BINARY(0), READ BINARY(end)
        // 6. select PKCS#15
        // 7. pin_status(PIN1) -> 5 retries
        // 8. pin_status(PIN2) -> 5 retries
        let answers = vec![
            ok_apdu(Vec::new()),
            ok_apdu(Vec::new()),
            ok_apdu(Vec::new()),
            ok_apdu(token_info),
            ok_apdu(Vec::new()),
            status_apdu(five),
            ok_apdu(Vec::new()),
            ok_apdu(Vec::new()),
            ok_apdu(cert),
            ok_apdu(Vec::new()),
            status_apdu(five),
            status_apdu(five),
        ];
        let resets = Rc::new(RefCell::new(0_usize));
        let backend = ContactlessBackend {
            reader: "NFC Reader 0".to_owned(),
            answers,
            resets: Rc::clone(&resets),
        };

        assert_eq!(
            present_readers(&backend).expect("present readers"),
            vec!["NFC Reader 0".to_owned()]
        );
        let atr = contactless_lookup_atr(&backend, None)
            .expect("lookup atr")
            .expect("some atr");
        assert_eq!(atr, CONTACTLESS_ATR);

        let can = Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN_STR.to_owned()))
            .expect("valid can");
        let snapshot = inspect_contactless(&backend, None, &can).expect("contactless inspect ok");
        assert_eq!(snapshot.reader, "NFC Reader 0");
        assert_eq!(snapshot.numbering, PinReferenceScheme::Citizen);
        assert_eq!(snapshot.scheme, Some(ActivationScheme::PresetActivationPin));
        assert_eq!(snapshot.serial, ChipSerial::new("1122334455".to_owned()));
        assert_eq!(
            snapshot.pin1,
            Some(PinStatus::Remaining(
                PinRetries::from_nibble(FIVE_RETRIES).expect("5")
            ))
        );
        assert_eq!(
            snapshot.pin2,
            Some(PinStatus::Remaining(
                PinRetries::from_nibble(FIVE_RETRIES).expect("5")
            ))
        );
        assert_eq!(*resets.borrow(), 1);

        // Wrong CAN must fail with AccessNumberRejected and still power-reset the card.
        let wrong_can = Can::reconstruct(UnvalidatedCan::from_owned_text(WRONG_CAN_STR.to_owned()))
            .expect("valid wrong can");
        let err =
            inspect_contactless(&backend, None, &wrong_can).expect_err("wrong CAN must fail PACE");
        assert!(matches!(err, CardPinError::AccessNumberRejected(_)));
        assert_eq!(*resets.borrow(), 1 + 1);
    }
}
