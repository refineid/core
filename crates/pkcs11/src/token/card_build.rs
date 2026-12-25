// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Reading local PC/SC cards into cached [`TokenObjects`].

use refineid_apdu::{CardTransport, StatusWord};
use refineid_auth::{CardPinParameters, PinReferenceScheme};
use refineid_card_ops::document::{
    AuthenticationCertificate, AuthenticationFile, AuthenticationProfile, AuthenticationReadError,
    LocalAuthentication,
};
use refineid_cms::x509::OwnedCert;
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId, ReaderIdentity};
use refineid_pkcs15::{
    ApplicationLabel, ESTONIAN_EID_APPLICATION_LABEL, Pkcs15Error, Pkcs15Ops as _, TokenInfo,
    derive_printed_serial, render_chip_serial,
};

use crate::ck::{CKR_DEVICE_ERROR, CkRv};

use super::card_session::DirectoryAuthProfile;

use super::objects::{KeyGate, TokenObjects};
use super::trust::{attach_ca_chain, ca_chain_for_leaf, load_eu_trusted_list_cas};

enum OfferedLeaf {
    Fineid(AuthenticationCertificate),
    Directory(OwnedCert),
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
) -> Result<(TokenObjects, ReaderIdentity), CkRv> {
    let backend = PcscBackend;
    use refineid_pcsc::DocumentSession as _;
    let card = backend
        .open_session(reader, ReaderAccessCap::Read)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    let identity = card.reader_identity();
    let objects = card
        .read_document(|mut tx| {
            build_token_objects_from_card(&mut tx, load_eu_trusted_list_cas, profile)
        })
        .map_err(|_| CKR_DEVICE_ERROR)??;
    Ok((objects, identity))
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
                let leaf = OfferedLeaf::Fineid(cert.into_offer().ok_or(CKR_DEVICE_ERROR)?);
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
                            OfferedLeaf::Directory(
                                OwnedCert::from_der(cert.as_bytes())
                                    .map_err(|_| CKR_DEVICE_ERROR)?,
                            ),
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
                        let leaf = OfferedLeaf::Fineid(cert.into_offer().ok_or(CKR_DEVICE_ERROR)?);
                        let serial = token_info_serial(card.read_token_info().ok());
                        (leaf, None, serial)
                    }
                }
            }
        };

    // Setup-only cards never reach directory or trust-list discovery.
    let anchors = load_anchors();
    let (leaf, chain) = match leaf {
        OfferedLeaf::Fineid(offer) => {
            let bundle = offer.into_bundle(card, &anchors);
            (
                bundle.certificate().clone(),
                bundle.path().certificates().to_vec(),
            )
        }
        OfferedLeaf::Directory(cert) => {
            let chain = ca_chain_for_leaf(&cert, &anchors);
            (cert, chain)
        }
    };
    let mut objects = TokenObjects::from_cert(leaf, KeyGate::Login)?;
    if let Some(profile) = directory_profile {
        objects.set_directory_profile(profile);
    }
    if let Some(serial) = token_serial {
        objects.set_token_serial(serial);
    }
    // Only an independently authenticated EU list can grant NSS trust.
    attach_ca_chain(&mut objects, chain, &anchors);
    Ok(objects)
}
