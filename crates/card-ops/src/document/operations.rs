// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Resolve a document action once. An OS object can narrow the source,
//! but never renew an insertion or a phone offer by matching the same key.

use super::{
    AuthenticationReadiness, DocumentReadiness, DocumentRegistry, DocumentSources,
    IdentityDocument, LocalSource, RemoteSource,
};
use refineid_cms::x509::OwnedCert;
use refineid_pcsc::CardInsertion;

#[derive(Clone)]
enum Source {
    Local(CardInsertion, std::sync::Weak<()>),
    Phone(RemoteSource),
}

/// Continuity constraint of an OS token. Carries neither a certificate nor
/// permission to use a key. The registry checks both on each operation.
#[derive(Clone)]
pub struct PublishedSource(Source);

impl core::fmt::Debug for PublishedSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PublishedSource")
    }
}

impl PublishedSource {
    /// Physical insertion for a local read, never a phone offer.
    #[must_use]
    pub const fn insertion(&self) -> Option<&CardInsertion> {
        match &self.0 {
            Source::Local(card, _) => Some(card),
            Source::Phone(_) => None,
        }
    }
}

/// A single reader choice. Bind the request before releasing the catalog
/// lock. The selected reader rechecks continuity around unlocked I/O.
#[must_use]
pub struct AuthenticationOperation(PublishedSource);

impl AuthenticationOperation {
    /// Construct just the selected reader's request. Acquire local secrets
    /// inside the local arm only. Neither arm performs I/O during binding.
    pub fn bind<T>(
        self,
        local: impl FnOnce(CardInsertion) -> T,
        phone: impl FnOnce(RemoteSource) -> T,
    ) -> T {
        let PublishedSource(source) = self.0;
        match source {
            Source::Local(card, _) => local(card),
            Source::Phone(source) => phone(source),
        }
    }

    /// Keep a source constraint for a platform object. Using the object
    /// requires a fresh registry decision.
    #[must_use]
    pub fn publication(self) -> PublishedSource {
        self.0
    }
}

impl DocumentRegistry {
    /// Choose a ready source for a new request on a current catalog entry.
    /// No probe, credential acquisition or network I/O occurs here.
    #[must_use]
    pub fn authenticate(&self, document: &IdentityDocument) -> Option<AuthenticationOperation> {
        let current = self
            .documents()
            .iter()
            .find(|doc| std::ptr::eq(*doc, document))?;
        match current.origins() {
            DocumentSources::Local(sources) => sources
                .iter()
                .find_map(|source| self.local_authentication(source)),
            DocumentSources::Remote(phone) => self.phone_authentication(phone),
        }
    }

    fn local_authentication(&self, source: &LocalSource) -> Option<AuthenticationOperation> {
        let card = source.insertion();
        if !self.is_current(card) || !self.probes.contains_key(card.reader()) {
            return None;
        }
        // Directory tokens have their own PKCS#15 admission and live PIN
        // checks. A bare directory observation cannot create a FINEID offer.
        if source.authentication() != AuthenticationReadiness::Ready
            && !matches!(source.readiness, DocumentReadiness::DirectoryToken)
        {
            return None;
        }
        Some(AuthenticationOperation(PublishedSource(Source::Local(
            card.clone(),
            std::sync::Arc::downgrade(&source.presentation),
        ))))
    }

    fn phone_authentication(&self, source: &RemoteSource) -> Option<AuthenticationOperation> {
        self.resolve_remote(source)?;
        Some(AuthenticationOperation(PublishedSource(Source::Phone(
            source.clone(),
        ))))
    }

    /// Bind the pairing, consent context and parsed leaf advertised by a
    /// browser token. A slot name alone cannot identify a continuous offer.
    #[must_use]
    pub fn publish_remote_key(
        &self,
        pairing: &super::RemoteSlotId,
        context: &refineid_remote::DisplayText,
        key: &OwnedCert,
    ) -> Option<PublishedSource> {
        let phone = self.remote_source()?;
        if phone.pairing() != pairing || phone.context() != context {
            return None;
        }
        let doc = self.resolve_remote(phone)?;
        if doc.authentication_certificate() != key {
            return None;
        }
        self.authenticate(doc)
            .map(AuthenticationOperation::publication)
    }

    /// Bind an already admitted local token to the exact insertion and
    /// parsed leaf that supplied its objects. Never search another slot.
    #[must_use]
    pub fn publish_local_key(
        &self,
        card: &CardInsertion,
        key: &OwnedCert,
    ) -> Option<PublishedSource> {
        let document = self.resolve(card)?;
        if document.authentication_certificate() != key {
            return None;
        }
        let source = document.sources().iter().find(|s| s.insertion() == card)?;
        self.local_authentication(source)
            .map(AuthenticationOperation::publication)
    }

    /// Bind a browser operation to an earlier publication. A removed and
    /// reinserted card or renewed RAPP offer needs new platform handles.
    #[must_use]
    pub fn authenticate_published(
        &self,
        source: &PublishedSource,
        key: &OwnedCert,
    ) -> Option<AuthenticationOperation> {
        match &source.0 {
            Source::Local(card, presentation) => {
                let current = self.resolve(card)?;
                let live = current
                    .sources()
                    .iter()
                    .find(|source| source.insertion() == card)?;
                if current.authentication_certificate() != key
                    || !presentation.ptr_eq(&std::sync::Arc::downgrade(&live.presentation))
                {
                    return None;
                }
                self.local_authentication(live)
            }
            Source::Phone(phone) => {
                let document = self.resolve_remote(phone)?;
                if document.authentication_certificate() != key {
                    return None;
                }
                self.phone_authentication(phone)
            }
        }
    }

    /// Local PIN1 change for an existing browser token. The adapter checks
    /// its accepted profiles and the reader enforces live credential policy.
    #[must_use]
    pub fn pin_change(&self, source: &PublishedSource, key: &OwnedCert) -> Option<CardInsertion> {
        source.insertion()?;
        self.authenticate_published(source, key)?
            .bind(Some, |_| None)
    }
}
