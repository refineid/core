// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Route a connected session before sending any application commands.

use super::{
    AuthenticationFile, AuthenticationReadiness, CertBundle, DocumentCapabilities, DocumentKind,
    LocalAuthentication,
};
use crate::{CardSessionTransport, reader_pick::directory_authentication_certificate};
use refineid_cms::x509::OwnedCert;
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
    Directory(DocumentKind, OwnedCert),
}

impl Discovery {
    pub(super) fn read(channel: &mut impl CardSessionTransport) -> Option<Self> {
        let kind = DocumentKind::from_atr(&channel.atr().ok()?);
        if kind == DocumentKind::FinnishPassport {
            return Some(Self::Passport);
        }
        channel.read_token_info().ok()?;
        if kind.can_probe_fineid() {
            let auth = LocalAuthentication::read(channel, AuthenticationFile::Primary).ok()?;
            return Some(Self::Fineid(kind, auth));
        }
        let (kind, cert) = directory_authentication_certificate(channel)?;
        Some(Self::Directory(kind, cert))
    }

    pub(super) fn publication(
        channel: impl CardSessionTransport + DocumentSession,
    ) -> Option<Self> {
        let kind = DocumentKind::from_atr(&channel.atr().ok()?);
        if !kind.can_probe_fineid() {
            return None;
        }
        channel
            .read_document(|mut channel| {
                let auth =
                    LocalAuthentication::read(&mut channel, AuthenticationFile::Primary).ok()?;
                if auth.readiness() != AuthenticationReadiness::Ready {
                    return Some(Self::Fineid(kind, auth));
                }
                Some(Self::Ready(
                    kind,
                    auth.into_offer()?.into_bundle(&mut channel, &[]),
                ))
            })
            .ok()?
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
