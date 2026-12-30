// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One RAPP pairing and a short-lived source for each uninterrupted offer.
//! Transport hierarchy §5.2 suspends the whole route on local occupancy.

use super::{
    AuthenticationKey, DocumentCapabilities, DocumentRegistry, DocumentSources, IdentityDocument,
    RemoteOffer, RemoteSlotId,
};
use refineid_cms::x509::EcCurve;
use refineid_remote::DisplayText;
use std::sync::{Arc, Weak};

/// Only a complete empty inventory permits a scan. A scan holds no
/// credential, certificate or authorization and cannot be replayed.
#[must_use]
pub struct RemoteScan(Weak<()>);

pub(super) enum PhoneDiscovery {
    Suspended,
    Available,
    Reading(Arc<()>),
}

impl PhoneDiscovery {
    pub(super) fn allow_discovery(&mut self) {
        if matches!(self, Self::Suspended) {
            *self = Self::Available;
        }
    }
}

/// A process-local selection for one continuous phone observation. Cloning
/// a selection does not retain its certificate, key or any session.
#[derive(Clone)]
pub struct RemoteSource(Arc<Origin>);

/// Browser authentication profiles carried by a confirmed RAPP offer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteKey {
    /// A 3072-bit RSA public key.
    Rsa3072,
    /// An ECDSA public point on NIST P-384.
    EcdsaP384,
}

struct Origin {
    key: RemoteKey,
    pairing: RemoteSlotId,
    context: DisplayText,
}

impl<B: refineid_pcsc::ReaderBackend> super::LocalDocumentReader<B> {
    /// Confirm only the original phone after platform I/O. A new local
    /// insertion or a changed phone cannot replace the selected source.
    ///
    /// # Errors
    /// A failed inventory retires all pending publications.
    pub fn confirm_remote(
        &mut self,
        scan: RemoteScan,
        source: &RemoteSource,
        live: Option<&RemoteOffer>,
    ) -> Result<bool, B::Error> {
        self.inventory()?;
        Ok(self.registry.confirm_remote(scan, source, live))
    }
}

impl RemoteSource {
    /// Scheme admitted when the registry accepted this offer.
    #[must_use]
    pub fn key(&self) -> RemoteKey {
        self.0.key
    }

    /// Pairing confirmed by the installed phone host.
    #[must_use]
    pub fn pairing(&self) -> &RemoteSlotId {
        &self.0.pairing
    }

    /// The computer name shown to the holder for consent.
    #[must_use]
    pub fn context(&self) -> &DisplayText {
        &self.0.context
    }
}

impl PartialEq for RemoteSource {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for RemoteSource {}

impl core::fmt::Debug for RemoteSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RemoteSource")
    }
}

impl DocumentRegistry {
    pub(super) fn suspend_remote(&mut self) {
        self.phone = PhoneDiscovery::Suspended;
        self.withdraw_remote();
    }

    fn withdraw_remote(&mut self) {
        self.documents
            .retain(|doc| matches!(doc.origins(), DocumentSources::Local(_)));
    }

    /// Begin a phone read without retaining a borrow across host I/O.
    /// A newer scan supersedes an unfinished one.
    pub fn begin_remote(&mut self) -> Option<RemoteScan> {
        if matches!(self.phone, PhoneDiscovery::Suspended) {
            return None;
        }
        let ticket = Arc::new(());
        let scan = RemoteScan(Arc::downgrade(&ticket));
        self.phone = PhoneDiscovery::Reading(ticket);
        Some(scan)
    }

    /// Apply only this catalog's current scan. A false result means the
    /// entire observation was superseded. An accepted empty or unsupported
    /// offer withdraws the source, without forgetting the host's pairing.
    pub fn finish_remote(&mut self, scan: RemoteScan, offer: Option<&RemoteOffer>) -> bool {
        if !self.accept_remote(scan) {
            return false;
        }
        self.reconcile(offer);
        true
    }

    fn accept_remote(&mut self, scan: RemoteScan) -> bool {
        let PhoneDiscovery::Reading(ticket) = &self.phone else {
            return false;
        };
        if !Weak::ptr_eq(&scan.0, &Arc::downgrade(ticket)) {
            return false;
        }
        self.phone = PhoneDiscovery::Available;
        true
    }

    /// Check an in-flight operation against the original source. Only
    /// discovery may publish a replacement. A current mismatch withdraws
    /// the selection even when the requesting session has since closed.
    pub fn confirm_remote(
        &mut self,
        scan: RemoteScan,
        source: &RemoteSource,
        offer: Option<&RemoteOffer>,
    ) -> bool {
        if self.remote_source() != Some(source) || !self.accept_remote(scan) {
            return false;
        }
        if offer.is_some_and(|live| self.matches_offer(source, live)) {
            return true;
        }
        self.withdraw_remote();
        false
    }

    fn matches_offer(&self, source: &RemoteSource, offer: &RemoteOffer) -> bool {
        source.pairing() == offer.pair_id()
            && source.context() == offer.context()
            && self
                .resolve_remote(source)
                .and_then(IdentityDocument::session_certificate)
                .is_some_and(|confirmed| Some(confirmed) == offer.certificate())
    }

    fn reconcile(&mut self, offer: Option<&RemoteOffer>) {
        let Some((offer, certificate)) = offer.and_then(|o| o.certificate().map(|cert| (o, cert)))
        else {
            self.withdraw_remote();
            return;
        };
        let leaf = certificate.leaf();
        if self
            .remote_source()
            .is_some_and(|source| self.matches_offer(source, offer))
        {
            return;
        }
        self.withdraw_remote();
        // RAPP browser authentication profiles. The key does not identify
        // a national document generation or a local PIN policy.
        const RSA_BITS: usize = 3072;
        let (key, profile) = match leaf.key() {
            Some(key @ AuthenticationKey::Rsa(rsa)) if rsa.modulus.bit_length() == RSA_BITS => {
                (key, RemoteKey::Rsa3072)
            }
            Some(key @ AuthenticationKey::Ec(point)) if point.curve() == EcCurve::Secp384r1 => {
                (key, RemoteKey::EcdsaP384)
            }
            _ => return,
        };
        let source = RemoteSource(Arc::new(Origin {
            pairing: *offer.pair_id(),
            key: profile,
            context: offer.context().clone(),
        }));
        self.documents.push(IdentityDocument {
            authentication: super::DocumentAuthentication::Phone(certificate.clone()),
            capabilities: DocumentCapabilities::remote(key),
            sources: DocumentSources::Remote(source),
        });
    }

    /// The current phone selection, if the offer proved a supported leaf.
    #[must_use]
    pub fn remote_source(&self) -> Option<&RemoteSource> {
        match self.documents.first()?.origins() {
            DocumentSources::Remote(source) => Some(source),
            DocumentSources::Local(_) => None,
        }
    }

    /// Resolve only the original observation. The same pairing and leaf
    /// offered again after an interruption constitute a new source.
    #[must_use]
    pub fn resolve_remote(&self, source: &RemoteSource) -> Option<&IdentityDocument> {
        let document = self.documents.first()?;
        match document.origins() {
            DocumentSources::Remote(current) if current == source => Some(document),
            _ => None,
        }
    }
}

impl core::fmt::Debug for DocumentRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DocumentRegistry")
            .field("documents", &self.documents.len())
            .finish_non_exhaustive()
    }
}
