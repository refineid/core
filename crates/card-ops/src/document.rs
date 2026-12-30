// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Discovery of local eID documents, contactless passports, RAPP offers, and
//! transport-agnostic on-card issuer paths.
//!
//! With the default `pcsc` feature enabled, the platform owns the reader and
//! calls `LocalDocumentReader::refresh` on startup and reader changes.
//! Discovery establishes which authentication certificate was read through
//! which insertion. It grants no operation, reports local authentication
//! readiness and writes no OS certificate store.
//!
//! With the `contactless` feature, readers can ask the registry which empty
//! credential field to offer for a single NFC presentation without PC/SC.
//!
//! With `--no-default-features`, [`IssuerPath`], [`LeafSlot`], and
//! [`MAX_CA_CERTS`] remain available over any `refineid_apdu::CardTransport`.

#[cfg(feature = "pcsc")]
mod authentication;
#[cfg(feature = "pcsc")]
mod directory;
#[cfg(feature = "pcsc")]
pub use directory::DirectoryPin;
mod bundle;
#[cfg(feature = "pcsc")]
mod capabilities;
#[cfg(feature = "pcsc")]
mod citizen;
#[cfg(feature = "pcsc")]
pub use citizen::{CitizenChannel, NativeDocumentTransaction};
#[cfg(feature = "contactless")]
mod contactless;
#[cfg(feature = "pcsc")]
mod discovery;
#[cfg(feature = "pcsc")]
mod kind;
#[cfg(feature = "pcsc")]
mod offer;
#[cfg(feature = "pcsc")]
mod operations;
#[cfg(feature = "pcsc")]
mod picker;
#[cfg(feature = "pcsc")]
mod registry;
#[cfg(feature = "pcsc")]
pub mod travel;
#[cfg(feature = "contactless")]
pub use contactless::ContactlessEntry;
#[cfg(feature = "pcsc")]
pub use operations::{AuthenticationOperation, PublishedSource};
#[cfg(feature = "pcsc")]
pub use refineid_remote::{DocumentReader, ReaderOperation};
#[cfg(feature = "pcsc")]
pub use registry::LocalScan;
#[cfg(feature = "pcsc")]
mod remote;
#[cfg(feature = "pcsc")]
pub use offer::{PAIR_ID_SIZE, RemoteOffer, RemoteSlotId, RemoteSlotIdError, SessionCertificate};
#[cfg(feature = "pcsc")]
pub use remote::{RemoteKey, RemoteScan, RemoteSource};

#[cfg(feature = "pcsc")]
pub use authentication::{
    AuthenticationCertificate, AuthenticationFile, AuthenticationLeaf, AuthenticationProfile,
    AuthenticationReadError, AuthenticationReadiness, DirectoryAuthentication, LocalAuthentication,
};
#[cfg(feature = "pcsc")]
pub use bundle::CertBundle;
pub use bundle::{IssuerPath, LeafReadError, LeafSlot, MAX_CA_CERTS};
#[cfg(feature = "pcsc")]
pub use capabilities::{
    AuthenticationKey, DocumentCapabilities, NamedCurvePoint, TravelAccess, UnsealCredentialKind,
};
#[cfg(feature = "pcsc")]
use discovery::Discovery;
#[cfg(feature = "pcsc")]
pub use discovery::PassportSource;
#[cfg(feature = "pcsc")]
pub use kind::DocumentKind;

#[cfg(feature = "pcsc")]
use crate::CardSessionTransport;
#[cfg(feature = "pcsc")]
use refineid_cms::x509::OwnedCert;
#[cfg(feature = "pcsc")]
use refineid_pcsc::{
    CardInsertion, DocumentSession, ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo,
};

/// A single catalog of certificate-bearing documents and travel-only insertions.
/// Re-resolve a source after each change. Observations grant no operation.
#[cfg(feature = "contactless")]
pub struct DocumentRegistry {
    #[cfg(feature = "pcsc")]
    adapter: refineid_pcsc::SmartCardAdapter,
    #[cfg(feature = "pcsc")]
    probes: std::collections::BTreeMap<ReaderId, std::sync::Weak<()>>,
    #[cfg(feature = "pcsc")]
    phone: remote::PhoneDiscovery,
    #[cfg(feature = "pcsc")]
    documents: Vec<IdentityDocument>,
    #[cfg(feature = "pcsc")]
    passports: Vec<PassportSource>,
    #[cfg(feature = "pcsc")]
    unresolved: Vec<CardInsertion>,
}

/// One document observation. A second source for the same leaf does not
/// inherit this insertion's readiness.
#[cfg(feature = "pcsc")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSource {
    insertion: CardInsertion,
    /// Identity of this publication, retired on withdrawal even without a card event.
    presentation: std::sync::Arc<()>,
    readiness: DocumentReadiness,
}

/// Evidence for this insertion only. Directory discovery supplies neither
/// FINEID activation evidence nor an issuer bundle. Only a ready observation
/// can hold a bundle for publication.
#[cfg(feature = "pcsc")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum DocumentReadiness {
    Directory,
    /// An admitted PKCS#15 token. A discovery observation alone cannot authorize use.
    DirectoryToken,
    Fineid {
        profile: AuthenticationProfile,
        authentication: AuthenticationReadiness,
    },
    Bundled(CertBundle),
}

#[cfg(feature = "pcsc")]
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
            DocumentReadiness::DirectoryToken => AuthenticationReadiness::Ready,
            DocumentReadiness::Fineid { authentication, .. } => *authentication,
            DocumentReadiness::Bundled(_) => AuthenticationReadiness::Ready,
        }
    }

    fn profile(&self) -> Option<AuthenticationProfile> {
        match &self.readiness {
            DocumentReadiness::Directory | DocumentReadiness::DirectoryToken => None,
            DocumentReadiness::Fineid { profile, .. } => Some(*profile),
            DocumentReadiness::Bundled(bundle) => Some(bundle.leaf().profile()),
        }
    }

    fn recheck(&mut self, authentication: AuthenticationReadiness) {
        let Some(profile) = self.profile() else {
            if matches!(self.readiness, DocumentReadiness::DirectoryToken)
                && authentication != AuthenticationReadiness::Ready
            {
                self.readiness = DocumentReadiness::Directory;
            }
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

/// RAPP §5.2 of the transport hierarchy gives local presence priority
/// across the entire catalog. An effective document cannot mix both routes.
#[cfg(feature = "pcsc")]
pub enum DocumentSources {
    /// All current insertions with the same document kind and parsed leaf.
    Local(Vec<LocalSource>),
    /// The one offer confirmed by the phone, without any local credentials.
    Remote(RemoteSource),
}

// Local readiness belongs to an insertion. A phone confirms a single
// authentication certificate and its presentation material per offer.
#[cfg(feature = "pcsc")]
enum DocumentAuthentication {
    Local(AuthenticationLeaf),
    Phone(SessionCertificate),
}

/// A certificate-bearing document with one or more live sources.
#[cfg(feature = "pcsc")]
pub struct IdentityDocument {
    authentication: DocumentAuthentication,
    capabilities: DocumentCapabilities,
    sources: DocumentSources,
}

#[cfg(feature = "pcsc")]
impl IdentityDocument {
    /// Document profile shared by the sources of this certificate.
    #[must_use]
    pub const fn kind(&self) -> DocumentKind {
        self.capabilities.kind()
    }

    /// Immutable certificate and key facts, independent of source readiness.
    #[must_use]
    pub const fn authentication_leaf(&self) -> &AuthenticationLeaf {
        match &self.authentication {
            DocumentAuthentication::Local(leaf) => leaf,
            DocumentAuthentication::Phone(session) => session.leaf(),
        }
    }

    /// The current phone's material, never retained by a selection handle.
    #[must_use]
    pub const fn session_certificate(&self) -> Option<&SessionCertificate> {
        match &self.authentication {
            DocumentAuthentication::Local(_) => None,
            DocumentAuthentication::Phone(session) => Some(session),
        }
    }

    /// Parsed public authentication certificate, borrowed for this snapshot.
    #[must_use]
    pub const fn authentication_certificate(&self) -> &OwnedCert {
        self.authentication_leaf().certificate()
    }

    /// Static facts shared by every insertion supplying this leaf.
    #[must_use]
    pub const fn capabilities(&self) -> &DocumentCapabilities {
        &self.capabilities
    }

    /// The effective source family. Select an insertion or a phone offer
    /// explicitly, even when the certificate also appeared on another route.
    #[must_use]
    pub const fn origins(&self) -> &DocumentSources {
        &self.sources
    }

    /// The local insertions that supplied this certificate. A local
    /// certificate publisher sees no insertions on a remote document.
    #[must_use]
    pub fn sources(&self) -> &[LocalSource] {
        match &self.sources {
            DocumentSources::Local(local) => local,
            DocumentSources::Remote(_) => &[],
        }
    }

    fn local_mut(&mut self) -> Option<&mut Vec<LocalSource>> {
        match &mut self.sources {
            DocumentSources::Local(local) => Some(local),
            DocumentSources::Remote(_) => None,
        }
    }
}

/// A local reader over a PC/SC inventory. Channels are short-lived read-only
/// sessions. A selection is bound to the insertion, never to an open handle.
#[cfg(feature = "pcsc")]
pub struct LocalDocumentReader<B> {
    backend: B,
    registry: DocumentRegistry,
}

#[cfg(feature = "pcsc")]
mod workstation;

#[cfg(feature = "pcsc")]
impl<B: ReaderBackend> LocalDocumentReader<B> {
    /// Start with an empty registry for this backend.
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            registry: DocumentRegistry::default(),
        }
    }

    /// Report a known departure or fresh arrival before the next refresh.
    /// Use this for a slot-specific notification even if the backend has
    /// no event counter. A generic wake-up or busy reader is insufficient.
    pub fn retire_slot(&mut self, reader: &ReaderId) {
        self.registry.retire_slot(reader);
    }

    /// The current snapshot. After an inventory error there is no evidence
    /// of absence and phone discovery is suspended.
    #[must_use]
    pub const fn registry(&self) -> &DocumentRegistry {
        &self.registry
    }

    /// Start a phone read only after a clear inventory.
    pub fn begin_remote(&mut self) -> Option<RemoteScan> {
        self.registry.begin_remote()
    }

    /// Check for physical changes during host I/O before publishing.
    /// A superseded observation returns `Ok(false)`.
    ///
    /// # Errors
    /// An inventory failure invalidates all selections.
    pub fn finish_remote(
        &mut self,
        scan: RemoteScan,
        offer: Option<&RemoteOffer>,
    ) -> Result<bool, B::Error> {
        self.inventory()?;
        Ok(self.registry.finish_remote(scan, offer))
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
        B::Transport: CardSessionTransport + DocumentSession,
    {
        self.refresh_observations(
            |backend, source| {
                let channel = backend
                    .open_session(source.reader(), ReaderAccessCap::Read)
                    .ok()?;
                Discovery::read(channel, |_| None)
            },
            |backend, source, profile| {
                let channel = backend
                    .open_session(source.reader(), ReaderAccessCap::Read)
                    .ok()?;
                channel
                    .read_document(|mut tx| profile.recheck(&mut tx))
                    .ok()?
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
        registered: impl FnMut(&ReaderId) -> bool,
        accepts: impl FnMut(&ReaderId, &B::Transport) -> bool,
    ) -> Result<&DocumentRegistry, B::Error>
    where
        B::Transport: DocumentSession + CardSessionTransport,
    {
        self.refresh_bundles_with_can(registered, accepts, |_| None)
    }

    /// As [Self::refresh_bundles], with an opt-in personal CAN lookup only
    /// for known citizen NFC profiles. A missing CAN never tries plain eID.
    ///
    /// # Errors
    /// Defer reconciliation when the inventory cannot be confirmed.
    pub fn refresh_bundles_with_can(
        &mut self,
        mut registered: impl FnMut(&ReaderId) -> bool,
        mut accepts: impl FnMut(&ReaderId, &B::Transport) -> bool,
        mut lookup: impl FnMut(refineid_atr::fineid::CitizenNfc) -> Option<refineid_pace::Can>,
    ) -> Result<&DocumentRegistry, B::Error>
    where
        B::Transport: DocumentSession + CardSessionTransport,
    {
        self.registry.clear_local_documents();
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
                Discovery::publication(channel, &mut lookup)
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
        let readers = self.inventory()?;
        let mut probed = false;
        for reader in &readers {
            let Some(source) = self.registry.insertion(&reader.id).cloned() else {
                continue;
            };
            if let Some(entry) = self.registry.source_mut(&source)
                && !matches!(entry.readiness, DocumentReadiness::Directory)
            {
                if !reader.card_mute
                    && let Some(profile) = entry.profile()
                {
                    probed = true;
                    entry.recheck(
                        recheck(&self.backend, &source, profile)
                            .unwrap_or(AuthenticationReadiness::Unavailable),
                    );
                }
                continue;
            }
            if reader.card_mute || self.registry.has_passport(&source) {
                continue;
            }
            probed = true;
            if let Some(cert) = read(&self.backend, &source) {
                self.registry.register(source, cert);
            }
        }
        // No result escapes until the insertion that supplied it is rechecked.
        if probed {
            self.inventory()?;
        }
        Ok(&self.registry)
    }

    /// Observe slot changes without opening a card.
    ///
    /// # Errors
    /// An inventory failure invalidates all selections.
    pub fn inventory(&mut self) -> Result<Vec<ReaderInfo>, B::Error> {
        let readers = self.backend.enumerate().inspect_err(|_| {
            self.registry = DocumentRegistry::default();
        })?;
        self.registry.observe(&readers);
        Ok(readers)
    }
}

#[cfg(feature = "pcsc")]
#[cfg(test)]
mod tests;
