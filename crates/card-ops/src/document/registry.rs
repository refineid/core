// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Reconcile physical insertions and public document observations.

use super::{
    AuthenticationLeaf, AuthenticationReadiness, CertBundle, Discovery, DocumentCapabilities,
    DocumentReadiness, DocumentSources, IdentityDocument, LocalSource, PassportSource,
};
use refineid_cms::x509::OwnedCert;
use refineid_pcsc::{CardInsertion, ReaderId, ReaderInfo, SmartCardAdapter};

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

/// One pending publication probe on an unmuted insertion. A newer
/// inventory, check or withdrawal retires this ticket.
#[must_use]
pub struct LocalScan {
    insertion: CardInsertion,
    ticket: Arc<()>,
}

impl LocalScan {
    pub(super) fn evidence(&self) -> Weak<()> {
        Arc::downgrade(&self.ticket)
    }
}

/// A single catalog of certificate-bearing documents and travel-only insertions.
/// Re-resolve a source after each change. Observations grant no operation.
pub struct DocumentRegistry {
    adapter: SmartCardAdapter,
    pub(super) probes: BTreeMap<ReaderId, Weak<()>>,
    pub(super) phone: super::remote::PhoneDiscovery,
    pub(super) documents: Vec<IdentityDocument>,
    passports: Vec<PassportSource>,
    unresolved: Vec<CardInsertion>,
}

impl Default for DocumentRegistry {
    fn default() -> Self {
        Self {
            adapter: SmartCardAdapter::default(),
            probes: BTreeMap::new(),
            phone: super::remote::PhoneDiscovery::Suspended,
            documents: Vec::new(),
            passports: Vec::new(),
            unresolved: Vec::new(),
        }
    }
}

impl DocumentRegistry {
    pub(super) fn clear_local_documents(&mut self) {
        self.documents
            .retain(|doc| matches!(doc.origins(), DocumentSources::Remote(_)));
        self.passports.clear();
    }

    /// Recognized travel-only insertions, separate from certificate publication.
    #[must_use]
    pub fn passports(&self) -> &[PassportSource] {
        &self.passports
    }

    pub(super) fn has_passport(&self, source: &CardInsertion) -> bool {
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
        self.adapter.has_ambiguous_slots()
    }

    /// Resolve only the original insertion, even when the same document
    /// remains present through another reader.
    #[must_use]
    pub fn resolve(&self, source: &CardInsertion) -> Option<&IdentityDocument> {
        self.documents.iter().find(|doc| {
            doc.sources()
                .iter()
                .any(|entry| entry.insertion() == source)
        })
    }

    /// Only offer a certificate through the insertion that proved readiness.
    #[must_use]
    pub fn eligible_authentication(&self, source: &CardInsertion) -> Option<&OwnedCert> {
        let document = self.resolve(source)?;
        document.sources().iter().find(|entry| {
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
            .sources()
            .iter()
            .find(|entry| entry.insertion() == source)?;
        match &entry.readiness {
            DocumentReadiness::Bundled(bundle) => Some(bundle),
            DocumentReadiness::Directory
            | DocumentReadiness::DirectoryToken
            | DocumentReadiness::Fineid { .. } => None,
        }
    }

    pub(super) fn source_mut(&mut self, insertion: &CardInsertion) -> Option<&mut LocalSource> {
        self.documents
            .iter_mut()
            .filter_map(IdentityDocument::local_mut)
            .flatten()
            .find(|entry| entry.insertion() == insertion)
    }

    /// Record a successful, complete local inventory before probing cards.
    /// Even an unidentified, busy, muted or setup-only card suspends RAPP.
    pub fn observe(&mut self, readers: &[ReaderInfo]) -> Vec<CardInsertion> {
        if readers
            .iter()
            .any(|reader| self.adapter.interrupted_empty_slot(reader))
        {
            self.suspend_remote();
        }
        let ended = self.adapter.observe(readers);
        self.probes.clear();
        for reader in readers {
            let Some(source) = self.insertion(&reader.id).cloned() else {
                continue;
            };
            if reader.card_mute {
                if let Some(entry) = self.source_mut(&source) {
                    entry.recheck(AuthenticationReadiness::Unavailable);
                }
            } else {
                self.probes.insert(reader.id.clone(), Weak::new());
            }
        }
        self.retain_current();
        self.unresolved = readers
            .iter()
            .filter_map(|reader| self.adapter.insertion(&reader.id))
            .filter(|source| self.resolve(source).is_none() && !self.has_passport(source))
            .cloned()
            .collect();
        if self.has_ambiguous_slots() || readers.iter().any(|reader| reader.card_present) {
            self.suspend_remote();
        } else {
            self.phone.allow_discovery();
        }
        ended
    }

    /// End one insertion on a hardware event. Only a fresh complete inventory
    /// can reopen remote discovery, even after the last known card left.
    pub fn retire_slot(&mut self, reader: &ReaderId) -> Option<CardInsertion> {
        self.suspend_remote();
        self.probes.remove(reader);
        let ended = self.adapter.retire_slot(reader)?;
        self.retain_current();
        self.unresolved.retain(|entry| entry != &ended);
        Some(ended)
    }

    /// The live physical insertion, including an unresolved card.
    #[must_use]
    pub fn insertion(&self, reader: &ReaderId) -> Option<&CardInsertion> {
        self.adapter.insertion(reader)
    }

    /// Is the exact local insertion still present?
    #[must_use]
    pub fn is_current(&self, insertion: &CardInsertion) -> bool {
        self.adapter.is_current(insertion)
    }

    fn retain_current(&mut self) {
        let adapter = &self.adapter;
        self.passports
            .retain(|passport| adapter.is_current(passport.insertion()));
        self.documents.retain_mut(|doc| {
            let Some(local) = doc.local_mut() else {
                return true;
            };
            local.retain(|source| adapter.is_current(source.insertion()));
            !local.is_empty()
        });
    }

    pub(super) fn register(&mut self, insertion: CardInsertion, observation: Discovery) {
        let (kind, certificate, readiness) = match observation {
            Discovery::Passport => {
                self.unresolved.retain(|other| other != &insertion);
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
        self.attach(insertion, kind, certificate, readiness);
    }

    /// Start a publication check only on a live, responsive local source.
    pub fn begin_local(&mut self, source: &CardInsertion) -> Option<LocalScan> {
        if !self.is_current(source) || self.has_passport(source) {
            return None;
        }
        let pending = self.probes.get_mut(source.reader())?;
        let ticket = Arc::new(());
        *pending = Arc::downgrade(&ticket);
        Some(LocalScan {
            insertion: source.clone(),
            ticket,
        })
    }

    fn accepts(&self, scan: &LocalScan) -> bool {
        self.probes
            .get(scan.insertion.reader())
            .is_some_and(|pending| pending.ptr_eq(&Arc::downgrade(&scan.ticket)))
    }

    /// Admit a previously probed FINEID offer without decoding the certificate
    /// again. A delayed token read cannot attach to a replacement insertion.
    pub fn record_offer(
        &mut self,
        scan: LocalScan,
        kind: super::DocumentKind,
        offer: &super::AuthenticationCertificate,
    ) {
        if self.accepts(&scan) {
            self.attach(
                scan.insertion,
                kind,
                offer.leaf().clone(),
                DocumentReadiness::Fineid {
                    profile: offer.leaf().profile(),
                    authentication: AuthenticationReadiness::Ready,
                },
            );
        }
    }

    /// Admit only a directory-discovered credential. A bare certificate
    /// identifies a document but supplies no evidence for a key operation.
    pub fn record_directory(
        &mut self,
        scan: LocalScan,
        admission: &super::DirectoryAuthentication,
    ) {
        if !admission.belongs_to(&scan) {
            self.withdraw_local(scan);
            return;
        }
        if self.accepts(&scan) {
            self.attach(
                scan.insertion,
                admission.kind(),
                admission.leaf().clone(),
                DocumentReadiness::DirectoryToken,
            );
        }
    }

    /// A failed eligibility check removes the local publication. The occupied
    /// insertion still prevents fallback to a phone.
    /// Like publication, withdrawal consumes the latest scan for this insertion.
    pub fn withdraw_local(&mut self, scan: LocalScan) {
        if self.accepts(&scan) {
            self.invalidate_local(&scan.insertion);
        }
    }

    fn invalidate_local(&mut self, insertion: &CardInsertion) {
        if !self.is_current(insertion) {
            return;
        }
        if let Some(pending) = self.probes.get_mut(insertion.reader()) {
            *pending = Weak::new();
        }
        if self.resolve(insertion).is_none() {
            return;
        }
        self.documents.retain_mut(|doc| {
            let Some(local) = doc.local_mut() else {
                return true;
            };
            local.retain(|entry| entry.insertion() != insertion);
            !local.is_empty()
        });
        self.unresolved.push(insertion.clone());
    }

    fn attach(
        &mut self,
        insertion: CardInsertion,
        kind: super::DocumentKind,
        certificate: AuthenticationLeaf,
        readiness: DocumentReadiness,
    ) {
        self.invalidate_local(&insertion);
        self.unresolved.retain(|other| other != &insertion);
        let source = LocalSource {
            insertion,
            presentation: Arc::new(()),
            readiness,
        };
        if let Some(document) = self
            .documents
            .iter_mut()
            .find(|doc| doc.kind() == kind && doc.authentication_leaf() == &certificate)
        {
            if let Some(local) = document.local_mut() {
                local.push(source);
            }
        } else {
            self.documents.push(IdentityDocument {
                capabilities: DocumentCapabilities::from_leaf(kind, &certificate),
                authentication: super::DocumentAuthentication::Local(certificate),
                sources: DocumentSources::Local(vec![source]),
            });
        }
    }
}
