// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Reading local PC/SC cards into cached [`TokenObjects`].

use refineid_apdu::{CardTransport, StatusWord};
use refineid_auth::{CardPinParameters, PinReferenceScheme};
use refineid_card_ops::document::{
    AuthenticationFile, AuthenticationProfile, AuthenticationReadError, LocalAuthentication,
};
use refineid_cms::x509::OwnedCert;
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId};
use refineid_pkcs15::{
    ApplicationLabel, CertSlot, ESTONIAN_EID_APPLICATION_LABEL, Pkcs15Error, Pkcs15Ops as _,
    TokenInfo, derive_printed_serial, render_chip_serial,
};

use crate::ck::{CKR_DEVICE_ERROR, CkRv};

use super::card_session::DirectoryAuthProfile;
use super::handles::ON_CARD_CA_SLOTS;
use super::objects::{KeyGate, TokenObjects};
use super::trust::{
    attach_ca_chain, ca_chain_for_leaf, is_ca_cert, is_cert_valid, load_eu_trusted_list_cas,
};

/// Attempt to read and parse an optional CA certificate from a card slot.
///
/// Returns `Some(OwnedCert)` when the slot is populated on the card profile
/// and contains a valid DER X.509 certificate; returns `None` when the slot
/// is absent on older card generations or unreadable.
fn read_optional_ca_cert<T: CardTransport>(card: &mut T, slot: CertSlot) -> Option<OwnedCert> {
    let raw = match card.read_certificate(slot) {
        Ok(raw) => raw,
        Err(_read_err) => return None,
    };
    OwnedCert::from_der(raw.as_bytes()).ok()
}

/// Extract the plastic-printed or rendered chip serial from a parsed
/// EF.TokenInfo, if present.
fn token_info_serial(info: Option<TokenInfo>) -> Option<String> {
    info.as_ref()
        .and_then(TokenInfo::serial_number_hex)
        .cloned()
        .map(render_chip_serial)
        .map(|full| {
            derive_printed_serial(&full).map_or_else(
                || full.as_str().to_owned(),
                |printed| printed.as_str().to_owned(),
            )
        })
}

/// Build the token objects for `reader`: open the card once, resolve
/// either the FINEID authentication certificate or the ISO/IEC 7816-15
/// directory-discovered Estonian eID authentication profile, read the
/// serial / document number and chain CAs, drop the card, and parse.
///
/// A missing or unreadable EF.TokenInfo or document number is tolerated;
/// the authentication certificate and (for directory-discovered cards)
/// its EF.DIR / EF.ODF / EF.CDF / EF.PrKDF / EF.AOD chain are mandatory.
///
/// # Errors
/// [`CKR_DEVICE_ERROR`] if the reader cannot be opened, directory
/// discovery fails or omits required EF.AOD parameters, or the
/// certificate cannot be read or parsed.
pub(crate) fn build_token_objects(
    reader: &ReaderId,
    profile: &mut Option<AuthenticationProfile>,
) -> Result<TokenObjects, CkRv> {
    let backend = PcscBackend;
    let mut card = backend
        .open_session(reader, ReaderAccessCap::Read)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    let objects = build_token_objects_from_card(&mut card, load_eu_trusted_list_cas, profile)?;
    drop(card);
    Ok(objects)
}

/// Transport-generic core of [`build_token_objects`], testable without
/// PC/SC hardware.
pub(super) fn build_token_objects_from_card<T: CardTransport>(
    card: &mut T,
    load_anchors: impl FnOnce() -> Vec<OwnedCert>,
    profile: &mut Option<AuthenticationProfile>,
) -> Result<TokenObjects, CkRv> {
    let (leaf, directory_profile, token_serial) =
        match LocalAuthentication::read(card, AuthenticationFile::Primary) {
            Ok(cert) => {
                *profile = Some(cert.profile());
                let leaf = cert
                    .into_offer()
                    .ok_or(CKR_DEVICE_ERROR)?
                    .into_certificate();
                let serial = token_info_serial(card.read_token_info().ok());
                (leaf, None, serial)
            }
            Err(
                AuthenticationReadError::Interrupted
                | AuthenticationReadError::File(
                    Pkcs15Error::Transport(_)
                    | Pkcs15Error::Outcome(_)
                    | Pkcs15Error::InvalidData(_)
                    | Pkcs15Error::Status(
                        StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
                    ),
                ),
            ) => return Err(CKR_DEVICE_ERROR),
            Err(_) => {
                let label = ESTONIAN_EID_APPLICATION_LABEL
                    .parse::<ApplicationLabel>()
                    .map_err(|_empty| CKR_DEVICE_ERROR)?;
                match card.discover_application_by_label(&label) {
                    Ok(aid) => {
                        let discovered = card
                            .discover_authentication_profile(&aid)
                            .map_err(|_disc_err| CKR_DEVICE_ERROR)?;
                        let pin1 = CardPinParameters::from_aod(
                            PinReferenceScheme::Estonian,
                            discovered.pin1(),
                        )
                        .map_err(|_param_err| CKR_DEVICE_ERROR)?;
                        if pin1.lengths().max() < crate::state::PIN1_MIN_DIGITS
                            || pin1.lengths().min() > crate::state::PIN1_MAX_DIGITS
                        {
                            return Err(CKR_DEVICE_ERROR);
                        }
                        let cert = card
                            .read_certificate_at(discovered.auth_cert_path())
                            .map_err(|_cert_err| CKR_DEVICE_ERROR)?;
                        let document_number = card.read_document_number().ok();
                        let serial = if let Some(number) = document_number {
                            Some(number.as_str().to_owned())
                        } else {
                            token_info_serial(
                                card.read_token_info_in_application(discovered.application_aid())
                                    .ok(),
                            )
                        };
                        let profile = DirectoryAuthProfile::new(
                            discovered.application_aid().clone(),
                            discovered.auth_key_reference(),
                            discovered.aod_path().clone(),
                            discovered.pin1_auth_id().clone(),
                            pin1,
                        );
                        (
                            OwnedCert::from_der(cert.as_bytes()).map_err(|_| CKR_DEVICE_ERROR)?,
                            Some(profile),
                            serial,
                        )
                    }
                    Err(
                        Pkcs15Error::Transport(_)
                        | Pkcs15Error::Outcome(_)
                        | Pkcs15Error::Status(
                            StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
                        ),
                    ) => return Err(CKR_DEVICE_ERROR),
                    Err(_) => {
                        let cert = LocalAuthentication::read(card, AuthenticationFile::Alternate)
                            .map_err(|_read_err| CKR_DEVICE_ERROR)?;
                        *profile = Some(cert.profile());
                        let leaf = cert
                            .into_offer()
                            .ok_or(CKR_DEVICE_ERROR)?
                            .into_certificate();
                        let serial = token_info_serial(card.read_token_info().ok());
                        (leaf, None, serial)
                    }
                }
            }
        };

    let mut objects = TokenObjects::from_cert(leaf, KeyGate::Login)?;
    let is_directory = directory_profile.is_some();
    if let Some(profile) = directory_profile {
        objects.set_directory_profile(profile);
    }
    if let Some(serial) = token_serial {
        objects.set_token_serial(serial);
    }

    // Build the CA chain from EU Trusted List CA/QC anchors plus
    // optional in-memory on-card CA certificates (never written to
    // disk). Only CAs present in `eu_tl_cas` receive NSS delegator
    // trust; any on-card-only CA stays `MustVerifyTrust`.
    // A setup-only insertion is rechecked on each poll. Never load the
    // offline trust lists for a certificate we cannot offer.
    let anchors = load_anchors();
    let eu_tl_cas = anchors.as_slice();
    let eu_chain = ca_chain_for_leaf(objects.auth_cert(), eu_tl_cas);
    let selected_chain = if !is_directory {
        let on_card_cas: Vec<OwnedCert> = ON_CARD_CA_SLOTS
            .iter()
            .filter_map(|slot| read_optional_ca_cert(card, *slot))
            .filter(|cert| is_cert_valid(cert) && is_ca_cert(cert))
            .collect();
        let mut combined = Vec::with_capacity(eu_tl_cas.len().saturating_add(on_card_cas.len()));
        for ca in eu_tl_cas {
            if !combined
                .iter()
                .any(|existing: &OwnedCert| existing.as_der() == ca.as_der())
            {
                combined.push(ca.clone());
            }
        }
        for ca in on_card_cas {
            if !combined
                .iter()
                .any(|existing: &OwnedCert| existing.as_der() == ca.as_der())
            {
                combined.push(ca);
            }
        }
        ca_chain_for_leaf(objects.auth_cert(), &combined)
    } else {
        eu_chain
    };

    attach_ca_chain(&mut objects, selected_chain, eu_tl_cas);
    Ok(objects)
}
