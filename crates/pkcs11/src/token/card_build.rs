// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Reading local PC/SC cards into cached [`TokenObjects`].

use refineid_apdu::{
    CardTransport, StatusWord, TransportErrorExt, TransportErrorKind, TransportOutcome,
};
use refineid_card_ops::document::{
    AuthenticationFile, AuthenticationProfile, AuthenticationReadError, DirectoryAuthentication,
    DocumentKind, LocalAuthentication,
};
use refineid_cms::x509::OwnedCert;
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderIdentity, ReaderInfo};
use refineid_pkcs15::{
    ApplicationLabel, ESTONIAN_EID_APPLICATION_LABEL, Pkcs15Error, Pkcs15Ops as _, TokenInfo,
    derive_printed_serial,
};

use crate::ck::{CKR_DEVICE_ERROR, CkRv};

use super::card_session::DirectoryAuthProfile;

use super::objects::{IssuerState, KeyGate, TokenLeaf, TokenObjects};
use super::trust::{attach_ca_chain, load_eu_trusted_list_cas};

fn local_objects(
    offer: refineid_card_ops::document::AuthenticationCertificate,
    chip: refineid_pkcs15::TokenSerial,
) -> Result<TokenObjects, CkRv> {
    let full = chip.rendered();
    let serial = derive_printed_serial(&full).map_or_else(
        || full.as_str().to_owned(),
        |printed| printed.as_str().to_owned(),
    );
    let leaf = TokenLeaf::Local {
        offer,
        chip,
        issuers: IssuerState::Pending,
    };
    let mut objects = TokenObjects::from_leaf(leaf, KeyGate::Login)?;
    objects.set_token_serial(serial);
    Ok(objects)
}

/// Build the token objects for `reader`: open the card once, resolve
/// either the FINEID authentication certificate or the ISO/IEC 7816-15
/// directory-discovered Estonian eID authentication profile, read the
/// serial / document number, and bind the leaf to this insertion.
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
    scan: &refineid_card_ops::document::LocalScan,
    reader: &ReaderInfo,
    profile: &mut Option<AuthenticationProfile>,
) -> Result<(TokenObjects, ReaderIdentity), CkRv> {
    let backend = PcscBackend;
    use refineid_pcsc::DocumentSession as _;
    let card = backend
        .open_session(&reader.id, ReaderAccessCap::Read)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    let identity = card.reader_identity();
    use crate::platform::PlatformCard;
    let atr = card.atr().map_err(|_| CKR_DEVICE_ERROR)?;
    let kind = DocumentKind::from_atr(&atr);
    if crate::platform::citizen_pad(&atr) {
        let mut objects = refineid_card_ops::document::DocumentRegistry::read_citizen(
            card,
            crate::platform::access_number,
            |mut protected, chip| {
                let cert = LocalAuthentication::read(&mut protected, AuthenticationFile::Primary)
                    .map_err(|_| CKR_DEVICE_ERROR)?;
                *profile = Some(cert.profile());
                local_objects(cert.into_offer().ok_or(CKR_DEVICE_ERROR)?, chip)
            },
        )
        .map_err(|_| CKR_DEVICE_ERROR)??;
        if objects.chip().is_none()
            || reader.card_events == 0
            || !crate::platform::handles(&atr, PlatformCard::CitizenNfc, objects.auth_cert())
        {
            return Err(CKR_DEVICE_ERROR);
        }
        objects.bind_fineid_kind(kind);
        objects.use_platform(PlatformCard::CitizenNfc);
        return Ok((objects, identity));
    }
    let mut objects = card
        .read_document(|mut tx| {
            let mut objects = build_token_objects_from_card(
                Some(scan),
                &mut tx,
                load_eu_trusted_list_cas,
                profile,
            )?;
            // Without a physical event count there is no evidence linking
            // this channel to a later one. Finish within this transaction.
            if reader.card_events == 0 {
                objects.resolve_issuers(&mut tx, load_eu_trusted_list_cas);
            }
            Ok::<_, CkRv>(objects)
        })
        .map_err(|_| CKR_DEVICE_ERROR)??;
    objects.bind_fineid_kind(kind);
    let family = if objects.pending_directory() {
        PlatformCard::Directory
    } else {
        PlatformCard::Fineid
    };
    if crate::platform::handles(&atr, family, objects.auth_cert()) {
        if reader.card_events == 0 {
            return Err(CKR_DEVICE_ERROR);
        }
        objects.use_platform(family);
    }
    Ok((objects, identity))
}

/// Transport-generic core of [`build_token_objects`], testable without
/// PC/SC hardware.
pub(super) fn build_token_objects_from_card<T: CardTransport>(
    scan: Option<&refineid_card_ops::document::LocalScan>,
    card: &mut T,
    load_anchors: impl FnOnce() -> Vec<OwnedCert>,
    profile: &mut Option<AuthenticationProfile>,
) -> Result<TokenObjects, CkRv> {
    let (admission, directory_profile, token_serial) =
        match LocalAuthentication::read(card, AuthenticationFile::Primary) {
            Ok(cert) => return fineid_objects(card, cert, profile, load_anchors),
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
                        let (admission, discovered) =
                            DirectoryAuthentication::read(card, &aid, scan)
                                .map_err(|_| CKR_DEVICE_ERROR)?;
                        let pin1 = admission.pin();
                        if pin1.lengths().max() < crate::state::PIN1_MIN_DIGITS
                            || pin1.lengths().min() > crate::state::PIN1_MAX_DIGITS
                        {
                            return Err(CKR_DEVICE_ERROR);
                        }
                        let document = card.read_document_number().map_err(|_| CKR_DEVICE_ERROR)?;
                        let serial = document.as_str().to_owned();
                        let profile = DirectoryAuthProfile::new(
                            discovered.application_aid().clone(),
                            discovered.auth_key_reference(),
                            document,
                            discovered.auth_cert_path().clone(),
                            discovered.aod_path().clone(),
                            discovered.pin1_auth_id().clone(),
                            pin1,
                        );
                        (admission, profile, serial)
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
                        return fineid_objects(card, cert, profile, load_anchors);
                    }
                }
            }
        };

    // Directory issuers come entirely from the offline registry. Never
    // verify signed XML with a live PC/SC transaction or module lock held.
    let kind = admission.kind();
    let mut objects =
        TokenObjects::from_leaf(TokenLeaf::Directory(Box::new(admission)), KeyGate::Login)?;
    objects.kind = kind;
    objects.set_directory_profile(directory_profile);
    objects.set_token_serial(token_serial);
    Ok(objects)
}

fn fineid_objects<T: CardTransport>(
    card: &mut T,
    cert: LocalAuthentication,
    profile: &mut Option<AuthenticationProfile>,
    load_anchors: impl FnOnce() -> Vec<OwnedCert>,
) -> Result<TokenObjects, CkRv> {
    *profile = Some(cert.profile());
    let offer = cert.into_offer().ok_or(CKR_DEVICE_ERROR)?;
    let info = card.read_token_info().ok();
    // A reader may reconnect under its old name and event count. Only
    // defer when we can also match the full chip serial on the next channel.
    if let Some(chip) = info.and_then(TokenInfo::into_serial) {
        local_objects(offer, chip)
    } else {
        let anchors = load_anchors();
        let bundle = offer
            .clone()
            .into_bundle(card, &anchors)
            .map_err(|error| match error {
                Pkcs15Error::Outcome(
                    TransportOutcome::NoCard | TransportOutcome::ReaderRemoved,
                ) => crate::ck::CKR_DEVICE_REMOVED,
                Pkcs15Error::Transport(error) => reader_error(error),
                _ => CKR_DEVICE_ERROR,
            })?;
        let mut objects = TokenObjects::from_leaf(TokenLeaf::Eager(offer), KeyGate::Login)?;
        attach_ca_chain(
            &mut objects,
            bundle.path().certificates().to_vec(),
            &anchors,
        );
        Ok(objects)
    }
}

impl TokenObjects {
    pub(crate) fn register_local(
        &self,
        registry: &mut refineid_card_ops::document::DocumentRegistry,
        scan: refineid_card_ops::document::LocalScan,
    ) {
        match &self.leaf {
            TokenLeaf::Local { offer, .. } | TokenLeaf::Eager(offer) => {
                registry.record_offer(scan, self.kind, offer)
            }
            TokenLeaf::Directory(admission) => registry.record_directory(scan, admission),
            TokenLeaf::Resolved(_) | TokenLeaf::Phone(_) => {}
        }
    }

    pub(crate) const fn chip(&self) -> Option<&refineid_pkcs15::TokenSerial> {
        match &self.leaf {
            TokenLeaf::Local { chip, .. } => Some(chip),
            TokenLeaf::Eager(_)
            | TokenLeaf::Directory(_)
            | TokenLeaf::Resolved(_)
            | TokenLeaf::Phone(_) => None,
        }
    }

    pub(crate) const fn pending_directory(&self) -> bool {
        matches!(self.leaf, TokenLeaf::Directory(_))
    }

    pub(crate) const fn awaits_issuers(&self) -> bool {
        self.pending_directory()
            || matches!(
                self.leaf,
                TokenLeaf::Local {
                    issuers: IssuerState::Pending,
                    ..
                }
            )
    }

    /// A hidden token carries no trust across suspension. Its next
    /// certificate search must resolve and verify the path again.
    pub(crate) fn suspend_issuers(&mut self) {
        if let TokenLeaf::Local { issuers, .. } = &mut self.leaf {
            *issuers = IssuerState::Pending;
            self.ca_store = super::ca::RefinedTrustStore::default();
        }
    }

    /// Complete a local offer in a public read transaction. The caller
    /// checks the insertion before and after the operation.
    pub(crate) fn read_issuers(
        &mut self,
        source: &refineid_pcsc::CardInsertion,
        profile: AuthenticationProfile,
        anchors: Vec<OwnedCert>,
    ) -> Result<(), CkRv> {
        use refineid_pcsc::DocumentSession as _;
        let card = PcscBackend
            .open_session(source.reader(), ReaderAccessCap::Read)
            .map_err(reader_error)?;
        if self.key_gate() == KeyGate::Platform(crate::platform::PlatformCard::CitizenNfc) {
            return refineid_card_ops::document::DocumentRegistry::read_citizen(
                card,
                crate::platform::access_number,
                |mut protected, chip| {
                    if self.chip() != Some(&chip) {
                        return Err(crate::ck::CKR_DEVICE_REMOVED);
                    }
                    self.resume_verified_issuers(&mut protected, profile, || anchors)
                },
            )
            .map_err(|_| crate::ck::CKR_DEVICE_REMOVED)?;
        }
        card.read_document(|mut tx| self.resume_issuers(&mut tx, profile, || anchors))
            .map_err(reader_error)?
    }

    pub(super) fn resume_issuers<T: CardTransport>(
        &mut self,
        card: &mut T,
        profile: AuthenticationProfile,
        load_anchors: impl FnOnce() -> Vec<OwnedCert>,
    ) -> Result<(), CkRv> {
        let TokenLeaf::Local {
            chip,
            issuers: IssuerState::Pending,
            ..
        } = &self.leaf
        else {
            return Ok(());
        };
        check_chip(card, chip)?;
        self.resume_verified_issuers(card, profile, load_anchors)
    }

    fn resume_verified_issuers<T: CardTransport>(
        &mut self,
        card: &mut T,
        profile: AuthenticationProfile,
        load_anchors: impl FnOnce() -> Vec<OwnedCert>,
    ) -> Result<(), CkRv> {
        use refineid_card_ops::document::AuthenticationReadiness;
        if profile.recheck(card) != Some(AuthenticationReadiness::Ready) {
            return Err(CKR_DEVICE_ERROR);
        }
        self.resolve_issuers(card, load_anchors);
        Ok(())
    }

    pub(super) fn resolve_issuers<T: CardTransport>(
        &mut self,
        card: &mut T,
        load_anchors: impl FnOnce() -> Vec<OwnedCert>,
    ) {
        let TokenLeaf::Local { offer, issuers, .. } = &mut self.leaf else {
            return;
        };
        if *issuers == IssuerState::Resolved {
            return;
        }
        let anchors = load_anchors();
        let Ok(bundle) = offer.clone().into_bundle(card, &anchors) else {
            return;
        };
        *issuers = IssuerState::Resolved;
        attach_ca_chain(self, bundle.path().certificates().to_vec(), &anchors);
    }
}

fn reader_error(error: impl TransportErrorExt) -> CkRv {
    match error.kind() {
        TransportErrorKind::NoCard | TransportErrorKind::ReaderRemoved => {
            crate::ck::CKR_DEVICE_REMOVED
        }
        _ => CKR_DEVICE_ERROR,
    }
}

/// Physical removal is final even if the next inventory repeats its count.
pub(crate) fn check_chip<T: CardTransport>(
    card: &mut T,
    expected: &refineid_pkcs15::TokenSerial,
) -> Result<(), CkRv> {
    match card.read_token_info() {
        Ok(info) => {
            if info.into_serial().as_ref() == Some(expected) {
                Ok(())
            } else {
                Err(crate::ck::CKR_DEVICE_REMOVED)
            }
        }
        Err(Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved)) => {
            Err(crate::ck::CKR_DEVICE_REMOVED)
        }
        Err(Pkcs15Error::Transport(error)) => Err(reader_error(error)),
        Err(_) => Err(CKR_DEVICE_ERROR),
    }
}
