// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#15 certificate discovery and card-serial verification.

use super::error::ReaderSignError;
use crate::identity::{ChipSerial, render_chip_serial};
use crate::service::SignSlot;
use refineid_apdu::iso7816::AbsolutePath;
use refineid_apdu::status_word::StatusWord;
use refineid_apdu::{Aid, CardTransport};
use refineid_card_ops::document::{LeafReadError, LeafSlot};
use refineid_cms::x509::OwnedCert;
use refineid_pkcs15::Pkcs15Ops as _;
use refineid_pkcs15::{
    AuthenticationKeyReference, DF_ESTONIAN_AWP_FID, DF_ESTONIAN_QSCD_FID,
    EF_ESTONIAN_2025_AUTH_CERT_FID, EF_ESTONIAN_2025_SIGN_CERT_FID, PKCS15_AID, Pkcs15Error,
    QualifiedKeyReference,
};

/// EF.PrKDF-discovered key reference typed by signing role so an
/// authentication reference can never reach a qualified unlock path.
#[derive(Debug, Clone, Copy)]
pub(super) enum SlotKeyReference {
    Auth(AuthenticationKeyReference),
    Qualified(QualifiedKeyReference),
}

/// Certificate and directory metadata resolved for one signing slot.
pub(super) struct SlotCertificateDiscovery {
    pub(super) cert_owned: OwnedCert,
    pub(super) directory: Option<DirectoryBinding>,
}

/// A directory key always has its application and its own validated AOD entry.
pub(super) struct DirectoryBinding {
    pub(super) key_reference: SlotKeyReference,
    pub(super) application_aid: Aid,
    pub(super) password: refineid_pkcs15::PasswordObject,
}

enum Directory<'a> {
    Standard(&'a Aid),
    Estonian,
}

fn read_directory<T: CardTransport>(
    transport: &mut T,
    slot: SignSlot,
    directory: Directory<'_>,
) -> Result<SlotCertificateDiscovery, Pkcs15Error<T::Error>> {
    let (file, binding) = match slot {
        SignSlot::Authentication => {
            let profile = match directory {
                Directory::Standard(aid) => transport.discover_authentication_profile(aid)?,
                Directory::Estonian => transport.discover_estonian_authentication_profile()?,
            };
            (
                transport.read_certificate_at(profile.auth_cert_path())?,
                DirectoryBinding {
                    key_reference: SlotKeyReference::Auth(profile.auth_key_reference()),
                    application_aid: profile.application_aid().clone(),
                    password: profile.pin1().clone(),
                },
            )
        }
        SignSlot::Qualified => {
            let profile = match directory {
                Directory::Standard(aid) => transport.discover_qualified_signature_profile(aid)?,
                Directory::Estonian => transport.discover_estonian_qualified_signature_profile()?,
            };
            (
                transport.read_certificate_at(profile.sign_cert_path())?,
                DirectoryBinding {
                    key_reference: SlotKeyReference::Qualified(profile.sign_key_reference()),
                    application_aid: profile.application_aid().clone(),
                    password: profile.pin2().clone(),
                },
            )
        }
    };
    let cert_owned = OwnedCert::from_der(file.as_bytes())
        .map_err(|_| Pkcs15Error::InvalidData("certificate"))?;
    transport.select_application(&binding.application_aid)?;
    Ok(SlotCertificateDiscovery {
        cert_owned,
        directory: Some(binding),
    })
}

/// Whether a PKCS#15 read failure indicates a fatal transport, card
/// state, or secure-channel error that must abort certificate fallback
/// immediately instead of probing further paths.
fn is_fatal_pkcs15_error<E>(error: &Pkcs15Error<E>) -> bool {
    matches!(
        error,
        Pkcs15Error::Transport(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Status(
                StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect
            )
    )
}

/// Whether a PKCS#15 directory-discovery failure must terminate fallback
/// immediately rather than dropping through to hardcoded paths.
///
/// In addition to transport/card-state errors, [`Pkcs15Error::InvalidData`]
/// indicates that a live PKCS#15 directory exists and is malformed or
/// ambiguous (for example multiple `nonRepudiation` signing keys), so
/// bypassing it via hardcoded paths would violate fail-closed discovery.
fn is_terminal_discovery_error<E>(error: &Pkcs15Error<E>) -> bool {
    is_fatal_pkcs15_error(error) || matches!(error, Pkcs15Error::InvalidData(_))
}

/// Read the slot certificate using the FINEID direct paths first, falling
/// back to ISO/IEC 7816-15 EF.ODF discovery (standard [`PKCS15_AID`], then
/// EF.DIR `"Estonian eID"` label discovery for custom AIDs) and EstEID
/// 2025 default paths (`ADF1/3411` or `ADF2/3421`) when FINEID EFs are
/// absent. Aborts immediately on fatal transport/card-state errors or
/// ambiguous/malformed PKCS#15 directories, and leaves the resolved
/// PKCS#15 application selected on success.
pub(super) fn read_slot_certificate<T: CardTransport>(
    transport: &mut T,
    slot: SignSlot,
) -> Result<SlotCertificateDiscovery, ReaderSignError> {
    let candidates = match slot {
        SignSlot::Authentication => [LeafSlot::Authentication, LeafSlot::AuthenticationAlt],
        SignSlot::Qualified => [LeafSlot::Signature, LeafSlot::SignatureAlt],
    };
    let mut fallback_notes = Vec::new();
    for candidate in candidates {
        match candidate.read(transport) {
            Ok(cert_owned) => {
                return Ok(SlotCertificateDiscovery {
                    cert_owned,
                    directory: None,
                });
            }
            Err(LeafReadError::InvalidCertificate) => {
                return Err(ReaderSignError::CertUnavailable {
                    slot,
                    detail: "invalid certificate".to_owned(),
                });
            }
            Err(LeafReadError::File(err)) if is_fatal_pkcs15_error(&err) => {
                return Err(ReaderSignError::CertUnavailable {
                    slot,
                    detail: format!("read: {err}"),
                });
            }
            Err(LeafReadError::File(err)) => {
                fallback_notes.push(format!("{}: {err}", candidate.cert_slot().label()))
            }
        }
    }

    if let Ok(standard_aid) = Aid::from_slice(PKCS15_AID) {
        let std_result = read_directory(transport, slot, Directory::Standard(&standard_aid));
        match std_result {
            Ok(found) => return Ok(found),
            Err(err) => {
                if is_terminal_discovery_error(&err) {
                    return Err(ReaderSignError::CertUnavailable {
                        slot,
                        detail: format!("pkcs15 discovery: {err}"),
                    });
                }
                fallback_notes.push(format!("pkcs15 discovery: {err}"));
            }
        }
    }

    // Fallback 2: EF.DIR "Estonian eID" label discovery (custom AIDs).
    let dir_result = read_directory(transport, slot, Directory::Estonian);
    match dir_result {
        Ok(found) => return Ok(found),
        Err(err) => {
            if is_terminal_discovery_error(&err) {
                return Err(ReaderSignError::CertUnavailable {
                    slot,
                    detail: format!("EF.DIR discovery: {err}"),
                });
            }
            fallback_notes.push(format!("EF.DIR discovery: {err}"));
        }
    }

    // Fallback 3: documented EstEID 2025 default paths (GED24035_015 s8.5).
    let default_steps = match slot {
        SignSlot::Authentication => vec![DF_ESTONIAN_AWP_FID, EF_ESTONIAN_2025_AUTH_CERT_FID],
        SignSlot::Qualified => vec![DF_ESTONIAN_QSCD_FID, EF_ESTONIAN_2025_SIGN_CERT_FID],
    };
    if let Ok(path) = AbsolutePath::new(default_steps) {
        let default_result = transport.select_pkcs15_application().and_then(|()| {
            transport.select_path(&path)?;
            let read_result = transport.read_binary_der_object(slot.cert_slot().label());
            let reselect_result = transport.select_pkcs15_application();
            let bytes = read_result?;
            reselect_result?;
            OwnedCert::from_der(&bytes).map_err(|_| Pkcs15Error::InvalidData("certificate"))
        });
        match default_result {
            Ok(cert_owned) => {
                return Ok(SlotCertificateDiscovery {
                    cert_owned,
                    directory: None,
                });
            }
            Err(err) => {
                if is_fatal_pkcs15_error(&err) {
                    return Err(ReaderSignError::CertUnavailable {
                        slot,
                        detail: format!("default EstEID path: {err}"),
                    });
                }
                fallback_notes.push(format!("default EstEID path: {err}"));
            }
        }
    }

    Err(ReaderSignError::CertUnavailable {
        slot,
        detail: fallback_notes.join("; "),
    })
}

/// The serial of the card in the reader, as EF.TokenInfo names it.
pub(super) fn live_token_serial<T: CardTransport>(
    transport: &mut T,
    application_aid: Option<&Aid>,
) -> Result<Option<ChipSerial>, ReaderSignError> {
    let token = match application_aid {
        Some(aid) => transport.read_token_info_in_application(aid),
        None => transport.read_token_info(),
    }
    .map_err(|error| {
        ReaderSignError::DisplayedCard(format!("cannot re-read EF.TokenInfo: {error}"))
    })?;
    Ok(token.serial_number_hex().cloned().map(render_chip_serial))
}

/// Ensure the live card serial matches the displayed card's serial.
pub(super) fn ensure_expected_serial(
    expected: &ChipSerial,
    live: Option<&ChipSerial>,
) -> Result<(), ReaderSignError> {
    match live {
        Some(live) if live == expected => Ok(()),
        Some(_different) => Err(ReaderSignError::DisplayedCard(
            "the card in the reader is not the card displayed by the application".to_owned(),
        )),
        None => Err(ReaderSignError::DisplayedCard(
            "the card does not publish a PKCS#15 serial for session binding".to_owned(),
        )),
    }
}
