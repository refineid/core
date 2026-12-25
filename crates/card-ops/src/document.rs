// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local discovery of eID documents and contactless passports.
//!
//! The platform owns the reader and calls [`LocalDocumentReader::refresh`]
//! on startup and reader changes. Discovery establishes which authentication
//! certificate was read through which insertion. It grants no operation,
//! reports local authentication readiness and writes no OS certificate store.

mod authentication;
mod bundle;
mod capabilities;
mod discovery;
mod kind;
pub use authentication::{
    AuthenticationCertificate, AuthenticationFile, AuthenticationLeaf, AuthenticationProfile,
    AuthenticationReadError, AuthenticationReadiness, LocalAuthentication,
};
pub use bundle::{CertBundle, IssuerPath, MAX_CA_CERTS};
pub use capabilities::{
    AuthenticationKey, DocumentCapabilities, NamedCurvePoint, TravelAccess, UnsealCredentialKind,
};
use discovery::Discovery;
pub use discovery::PassportSource;
pub use kind::DocumentKind;

use crate::CardSessionTransport;
use refineid_cms::x509::OwnedCert;
use refineid_pcsc::{
    CardInsertion, ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo, SmartCardAdapter,
};

/// One document observation. A second source for the same leaf does not
/// inherit this insertion's readiness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSource {
    insertion: CardInsertion,
    readiness: DocumentReadiness,
}

/// Evidence for this insertion only. Directory discovery supplies neither
/// FINEID activation evidence nor an issuer bundle. Only a ready observation
/// can hold a bundle for publication.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DocumentReadiness {
    Directory,
    Fineid {
        profile: AuthenticationProfile,
        authentication: AuthenticationReadiness,
    },
    Bundled(CertBundle),
}

impl LocalSource {
    /// Retain the insertion to resolve the selection after a refresh.
    #[must_use]
    pub const fn insertion(&self) -> &CardInsertion {
        &self.insertion
    }

    /// The local authentication decision after checking activation on this insertion.
    #[must_use]
    pub const fn authentication(&self) -> AuthenticationReadiness {
        match &self.readiness {
            DocumentReadiness::Directory => AuthenticationReadiness::Unavailable,
            DocumentReadiness::Fineid { authentication, .. } => *authentication,
            DocumentReadiness::Bundled(_) => AuthenticationReadiness::Ready,
        }
    }

    fn profile(&self) -> Option<AuthenticationProfile> {
        match &self.readiness {
            DocumentReadiness::Directory => None,
            DocumentReadiness::Fineid { profile, .. } => Some(*profile),
            DocumentReadiness::Bundled(bundle) => Some(bundle.leaf().profile()),
        }
    }

    fn recheck(&mut self, authentication: AuthenticationReadiness) {
        let Some(profile) = self.profile() else {
            return;
        };
        if authentication == AuthenticationReadiness::Ready
            && matches!(self.readiness, DocumentReadiness::Bundled(_))
        {
            return;
        }
        self.readiness = DocumentReadiness::Fineid {
            profile,
            authentication,
        };
    }
}

/// A document observed through one or more live local insertions. Exact
/// authentication certificate equality and matching kind group sources.
pub struct IdentityDocument {
    authentication: AuthenticationLeaf,
    capabilities: DocumentCapabilities,
    sources: Vec<LocalSource>,
}

impl IdentityDocument {
    /// Document profile shared by the sources of this certificate.
    #[must_use]
    pub const fn kind(&self) -> DocumentKind {
        self.capabilities.kind()
    }

    /// Immutable certificate and key facts, independent of source readiness.
    #[must_use]
    pub const fn authentication_leaf(&self) -> &AuthenticationLeaf {
        &self.authentication
    }

    /// Parsed public authentication certificate, borrowed for this snapshot.
    #[must_use]
    pub const fn authentication_certificate(&self) -> &OwnedCert {
        self.authentication.certificate()
    }

    /// Static facts shared by every insertion supplying this leaf.
    #[must_use]
    pub const fn capabilities(&self) -> &DocumentCapabilities {
        &self.capabilities
    }

    /// The insertions that independently supplied this certificate.
    #[must_use]
    pub fn sources(&self) -> &[LocalSource] {
        &self.sources
    }
}

/// In-memory catalog of distinct local documents. A snapshot borrows the
/// reader so it cannot outlive a refresh. A selection can retain a
/// [`CardInsertion`] and look it up again after the refresh.
#[derive(Default)]
pub struct DocumentRegistry {
    documents: Vec<IdentityDocument>,
    passports: Vec<PassportSource>,
    unresolved: Vec<CardInsertion>,
    ambiguous: bool,
}

impl DocumentRegistry {
    /// Recognized travel-only insertions, separate from certificate publication.
    #[must_use]
    pub fn passports(&self) -> &[PassportSource] {
        &self.passports
    }

    fn has_passport(&self, source: &CardInsertion) -> bool {
        self.passports
            .iter()
            .any(|passport| passport.insertion() == source)
    }

    /// Certificate-bearing documents with a live source.
    #[must_use]
    pub fn documents(&self) -> &[IdentityDocument] {
        &self.documents
    }

    /// Occupied slots without a confirmed document, including unrelated
    /// tokens, busy cards and insertions observed during a read. An empty
    /// document list alone does not establish that the readers are empty.
    #[must_use]
    pub fn unresolved(&self) -> &[CardInsertion] {
        &self.unresolved
    }

    /// Duplicate slot names cannot be safely assigned an insertion. If
    /// true, even an empty snapshot is insufficient evidence of absence.
    #[must_use]
    pub const fn has_ambiguous_slots(&self) -> bool {
        self.ambiguous
    }

    /// Resolve only the original insertion, even when the same document
    /// remains present through another reader.
    #[must_use]
    pub fn resolve(&self, source: &CardInsertion) -> Option<&IdentityDocument> {
        self.documents
            .iter()
            .find(|doc| doc.sources.iter().any(|entry| entry.insertion() == source))
    }

    /// Only offer a certificate through the insertion that proved readiness.
    #[must_use]
    pub fn eligible_authentication(&self, source: &CardInsertion) -> Option<&OwnedCert> {
        let document = self.resolve(source)?;
        document.sources.iter().find(|entry| {
            entry.insertion() == source && entry.authentication() == AuthenticationReadiness::Ready
        })?;
        Some(document.authentication_certificate())
    }

    /// Path material belongs to this insertion only. A second source with
    /// the same leaf cannot confer readiness or supply a missing issuer.
    #[must_use]
    pub fn eligible_bundle(&self, source: &CardInsertion) -> Option<&CertBundle> {
        let entry = self
            .resolve(source)?
            .sources
            .iter()
            .find(|entry| entry.insertion() == source)?;
        match &entry.readiness {
            DocumentReadiness::Bundled(bundle) => Some(bundle),
            DocumentReadiness::Directory | DocumentReadiness::Fineid { .. } => None,
        }
    }

    fn source_mut(&mut self, insertion: &CardInsertion) -> Option<&mut LocalSource> {
        self.documents
            .iter_mut()
            .flat_map(|doc| &mut doc.sources)
            .find(|entry| entry.insertion() == insertion)
    }

    fn retain_current(&mut self, adapter: &SmartCardAdapter) {
        self.passports
            .retain(|passport| adapter.is_current(passport.insertion()));
        self.documents.retain_mut(|doc| {
            doc.sources
                .retain(|source| adapter.is_current(source.insertion()));
            !doc.sources.is_empty()
        });
    }

    fn register(&mut self, insertion: CardInsertion, observation: Discovery) {
        let (kind, certificate, readiness) = match observation {
            Discovery::Passport => {
                self.passports.push(PassportSource::new(insertion));
                return;
            }
            Discovery::Fineid(kind, auth) => {
                let profile = auth.profile();
                (
                    kind,
                    auth.certificate,
                    DocumentReadiness::Fineid {
                        profile,
                        authentication: auth.readiness,
                    },
                )
            }
            Discovery::Directory(kind, cert) => (
                kind,
                AuthenticationLeaf::from_certificate(cert),
                DocumentReadiness::Directory,
            ),
            Discovery::Ready(kind, bundle) => (
                kind,
                bundle.leaf().clone(),
                DocumentReadiness::Bundled(bundle),
            ),
        };
        let source = LocalSource {
            insertion,
            readiness,
        };
        if let Some(document) = self
            .documents
            .iter_mut()
            .find(|doc| doc.kind() == kind && doc.authentication == certificate)
        {
            document.sources.push(source);
        } else {
            self.documents.push(IdentityDocument {
                capabilities: DocumentCapabilities::from_leaf(kind, &certificate),
                authentication: certificate,
                sources: vec![source],
            });
        }
    }
}

/// A local reader over a PC/SC inventory. Channels are short-lived read-only
/// sessions. A selection is bound to the insertion, never to an open handle.
pub struct LocalDocumentReader<B> {
    backend: B,
    adapter: SmartCardAdapter,
    registry: DocumentRegistry,
}

impl<B: ReaderBackend> LocalDocumentReader<B> {
    /// Start with an empty registry for this backend.
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            adapter: SmartCardAdapter::default(),
            registry: DocumentRegistry::default(),
        }
    }

    /// Report a known departure or fresh arrival before the next refresh.
    /// Use this for a slot-specific notification even if the backend has
    /// no event counter. A generic wake-up or busy reader is insufficient.
    pub fn retire_slot(&mut self, reader: &ReaderId) {
        if let Some(source) = self.adapter.retire_slot(reader) {
            self.registry.retain_current(&self.adapter);
            self.registry.unresolved.retain(|entry| entry != &source);
        }
    }

    /// Reconcile all slots before probing new insertions and again after
    /// reads. An unrecognized or busy insertion stays undiscovered until
    /// a subsequent refresh. A departed source loses its association even
    /// when its replacement cannot be read.
    ///
    /// # Errors
    /// A failed inventory invalidates local selections and returns the
    /// backend error. An OS publisher must defer destructive cleanup until
    /// a successful inventory confirms absence.
    pub fn refresh(&mut self) -> Result<&DocumentRegistry, B::Error>
    where
        B::Transport: CardSessionTransport,
    {
        self.refresh_observations(
            |backend, source| {
                let mut channel = backend
                    .open_session(source.reader(), ReaderAccessCap::Read)
                    .ok()?;
                Discovery::read(&mut channel)
            },
            |backend, source, profile| {
                let mut channel = backend
                    .open_session(source.reader(), ReaderAccessCap::Read)
                    .ok()?;
                profile.recheck(&mut channel)
            },
        )
    }

    /// Build a fresh publication snapshot for registered FINEID readers.
    /// Check the open session before any SELECT. Refresh even an unchanged
    /// insertion so an interrupted directory read can recover in place.
    ///
    /// # Errors
    /// On inventory failure the caller must defer store reconciliation.
    pub fn refresh_bundles(
        &mut self,
        mut registered: impl FnMut(&ReaderId) -> bool,
        mut accepts: impl FnMut(&ReaderId, &B::Transport) -> bool,
    ) -> Result<&DocumentRegistry, B::Error>
    where
        B::Transport: refineid_pcsc::DocumentSession + CardSessionTransport,
    {
        self.registry = DocumentRegistry::default();
        self.refresh_observations(
            |backend, source| {
                if !registered(source.reader()) {
                    return None;
                }
                let channel = backend
                    .open_session(source.reader(), ReaderAccessCap::Read)
                    .ok()?;
                if !accepts(source.reader(), &channel) {
                    return None;
                }
                Discovery::publication(channel)
            },
            |_, _, _| None,
        )
    }

    #[cfg(test)]
    fn refresh_with(
        &mut self,
        mut read: impl FnMut(&B, &CardInsertion) -> Option<LocalAuthentication>,
    ) -> Result<&DocumentRegistry, B::Error> {
        self.refresh_observations(
            |backend, source| {
                read(backend, source)
                    .map(|auth| Discovery::Fineid(DocumentKind::FinnishCitizenV40, auth))
            },
            |_, _, _| Some(AuthenticationReadiness::Ready),
        )
    }

    fn refresh_observations(
        &mut self,
        mut read: impl FnMut(&B, &CardInsertion) -> Option<Discovery>,
        mut recheck: impl FnMut(
            &B,
            &CardInsertion,
            AuthenticationProfile,
        ) -> Option<AuthenticationReadiness>,
    ) -> Result<&DocumentRegistry, B::Error> {
        let mut readers = self.inventory()?;
        let mut probed = false;
        for reader in &readers {
            let Some(source) = self.adapter.insertion(&reader.id) else {
                continue;
            };
            if let Some(entry) = self.registry.source_mut(source) {
                if !reader.card_mute
                    && let Some(profile) = entry.profile()
                {
                    probed = true;
                    entry.recheck(
                        recheck(&self.backend, source, profile)
                            .unwrap_or(AuthenticationReadiness::Unavailable),
                    );
                }
                continue;
            }
            if reader.card_mute || self.registry.has_passport(source) {
                continue;
            }
            probed = true;
            if let Some(cert) = read(&self.backend, source) {
                self.registry.register(source.clone(), cert);
            }
        }
        // No result escapes until the insertion that supplied it is rechecked.
        if probed {
            readers = self.inventory()?;
        }
        self.registry.unresolved = readers
            .iter()
            .filter_map(|reader| self.adapter.insertion(&reader.id))
            .filter(|source| {
                self.registry.resolve(source).is_none() && !self.registry.has_passport(source)
            })
            .cloned()
            .collect();
        Ok(&self.registry)
    }

    fn inventory(&mut self) -> Result<Vec<ReaderInfo>, B::Error> {
        let readers = self.backend.enumerate().inspect_err(|_| {
            self.registry = DocumentRegistry::default();
            self.adapter = SmartCardAdapter::default();
        })?;
        self.adapter.observe(&readers);
        self.registry.ambiguous = self.adapter.has_ambiguous_slots();
        self.registry.retain_current(&self.adapter);
        // A final inventory can preserve the insertion but report that the
        // card stopped responding during discovery. Retain identity only.
        for reader in readers.iter().filter(|reader| reader.card_mute) {
            if let Some(source) = self.adapter.insertion(&reader.id)
                && let Some(entry) = self.registry.source_mut(source)
            {
                entry.recheck(AuthenticationReadiness::Unavailable);
            }
        }
        Ok(readers)
    }
}

#[cfg(test)]
mod tests;
