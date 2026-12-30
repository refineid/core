// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Route a connected session before sending any application commands.

use super::{
    AuthenticationFile, AuthenticationReadiness, CertBundle, DocumentCapabilities, DocumentKind,
    LocalAuthentication,
};
use crate::CardSessionTransport;

use refineid_pcsc::{CardInsertion, DocumentSession};
use refineid_pkcs15::Pkcs15Ops as _;

/// A recognized NFC passport insertion. Discovery reads no holder data and
/// does not start PACE. The source expires on replacement or disconnect.
pub struct PassportSource {
    insertion: CardInsertion,
    capabilities: DocumentCapabilities,
}

impl PassportSource {
    pub(super) const fn new(insertion: CardInsertion) -> Self {
        Self {
            insertion,
            capabilities: DocumentKind::FinnishPassport.capabilities(),
        }
    }

    /// The original insertion, independent of any later occupant of this slot.
    #[must_use]
    pub const fn insertion(&self) -> &CardInsertion {
        &self.insertion
    }

    /// Travel-only access, without an eID key.
    #[must_use]
    pub const fn capabilities(&self) -> &DocumentCapabilities {
        &self.capabilities
    }
}

pub(super) enum Discovery {
    Passport,
    Fineid(DocumentKind, LocalAuthentication),
    Ready(DocumentKind, CertBundle),
    Directory(Box<super::DirectoryAuthentication>),
}

impl Discovery {
    pub(super) fn read(
        session: impl CardSessionTransport + DocumentSession,
        lookup: impl FnOnce(refineid_atr::fineid::CitizenNfc) -> Option<refineid_pace::Can>,
    ) -> Option<Self> {
        let atr = session.atr();
        // Consume even a rejected connection. A raw PC/SC handle resets on drop.
        session
            .read_document(|mut tx| {
                let atr = atr.ok()?;
                let kind = DocumentKind::from_atr(&atr);
                if let Some(profile) = refineid_atr::fineid::CitizenNfc::from_atr(&atr) {
                    let can = lookup(profile)?;
                    let (mut protected, _) =
                        super::DocumentRegistry::citizen_on_transaction(tx, &atr, &can)
                            .ok()?
                            .into_parts();
                    return Self::discover(kind, &mut protected);
                }
                Self::discover(kind, &mut tx)
            })
            .ok()?
    }

    fn discover(
        kind: DocumentKind,
        channel: &mut impl refineid_apdu::CardTransport,
    ) -> Option<Self> {
        if kind == DocumentKind::FinnishPassport {
            return Some(Self::Passport);
        }
        if kind.can_probe_fineid() {
            channel.read_token_info().ok()?;
            let auth = LocalAuthentication::read(channel, AuthenticationFile::Primary).ok()?;
            return Some(Self::Fineid(kind, auth));
        }
        let aid = channel.estonian_application().ok()?;
        let admission = super::DirectoryAuthentication::read(channel, &aid, None).ok()?;
        (admission.kind() != DocumentKind::Unrecognized)
            .then(|| Self::Directory(Box::new(admission)))
    }

    pub(super) fn publication(
        channel: impl CardSessionTransport + DocumentSession,
        lookup: impl FnOnce(refineid_atr::fineid::CitizenNfc) -> Option<refineid_pace::Can>,
    ) -> Option<Self> {
        let atr = channel.atr().ok()?;
        let kind = DocumentKind::from_atr(&atr);
        if !kind.can_probe_fineid() {
            return None;
        }
        if atr.has_contactless_envelope() {
            let can = lookup(refineid_atr::fineid::CitizenNfc::from_atr(&atr)?)?;
            return channel
                .read_document(|raw| {
                    let (mut protected, _) =
                        super::DocumentRegistry::citizen_on_transaction(raw, &atr, &can)
                            .ok()?
                            .into_parts();
                    Self::bundle(kind, &mut protected)
                })
                .ok()?;
        }
        channel
            .read_document(|mut plain| Self::bundle(kind, &mut plain))
            .ok()?
    }

    fn bundle(kind: DocumentKind, channel: &mut impl refineid_apdu::CardTransport) -> Option<Self> {
        let auth = LocalAuthentication::read(channel, AuthenticationFile::Primary).ok()?;
        if auth.readiness() != AuthenticationReadiness::Ready {
            return Some(Self::Fineid(kind, auth));
        }
        let bundle = auth.into_offer()?.into_bundle(channel, &[]).ok()?;
        Some(Self::Ready(kind, bundle))
    }
}

impl DocumentKind {
    fn can_probe_fineid(self) -> bool {
        matches!(
            self,
            Self::FinnishCitizenV31 | Self::FinnishCitizenV40 | Self::FinnishOrganizationV50
        )
    }
}

impl<B: refineid_pcsc::ReaderBackend> super::LocalDocumentReader<B> {
    /// Start a dedicated one-operation inventory with directory and FINEID
    /// discovery. A protected read stays on its original transaction. No
    /// enrollment or approval carries into the next browser process.
    ///
    /// # Errors
    /// Return the inventory error if the source cannot be confirmed.
    pub fn authentication_snapshot(
        backend: B,
        mut lookup: impl FnMut(refineid_atr::fineid::CitizenNfc) -> Option<refineid_pace::Can>,
    ) -> Result<Self, B::Error>
    where
        B::Transport: CardSessionTransport + DocumentSession,
    {
        let mut reader = Self::new(backend);
        reader.refresh_observations(
            |backend, source| {
                let channel = backend
                    .open_session(source.reader(), refineid_pcsc::ReaderAccessCap::Read)
                    .ok()?;
                Discovery::read(channel, &mut lookup)
            },
            |_, _, _| None,
        )?;
        Ok(reader)
    }
}
