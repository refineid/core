// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Stage public path discovery separately from publication to a live token.

use super::ModuleState;
use super::probe::PcscProber;
use crate::ck::{CKR_DEVICE_REMOVED, CKR_FUNCTION_FAILED, CkRv, CkSlotId};
use crate::slot_kind::SlotKind;
use crate::token::{ObjectKind, TokenObjects};
use refineid_card_ops::document::AuthenticationProfile;
use refineid_cms::x509::OwnedCert;
use refineid_pcsc::CardInsertion;
use std::sync::Arc;

enum Source {
    Phone,
    Directory(CardInsertion),
    Card(CardInsertion, AuthenticationProfile),
}

pub(crate) struct IssuerRead {
    id: CkSlotId,
    source: Source,
    candidate: TokenObjects,
    grants: Arc<[OwnedCert]>,
}

impl ModuleState {
    /// Called in registry lookup order. A changed set revokes outstanding
    /// reads and reclassifies published trust without reassigning CA handles.
    pub(crate) fn observe_grants(&mut self, grants: Vec<OwnedCert>) {
        if self.grants.as_ref() != grants.as_slice() {
            self.grants = grants.into();
        }
        for token in self.token_cache.values_mut() {
            token.refresh_grants(&self.grants);
        }
    }

    pub(crate) fn issuer_read(&mut self, id: CkSlotId) -> Result<Option<IssuerRead>, CkRv> {
        let candidate = self.ensure_token(id)?;
        let source = if candidate.pending_phone() {
            Source::Phone
        } else if candidate.pending_directory() {
            let source = candidate.insertion().cloned().ok_or(CKR_DEVICE_REMOVED)?;
            self.check_insertion(&PcscProber, &source)?;
            Source::Directory(source)
        } else if candidate.awaits_issuers() {
            let reader = self
                .slot_kind(id)
                .and_then(SlotKind::local_reader)
                .ok_or(CKR_DEVICE_REMOVED)?;
            let source = self
                .registry
                .insertion(reader)
                .cloned()
                .ok_or(CKR_DEVICE_REMOVED)?;
            let profile = self
                .local_profiles
                .iter()
                .find(|(old, _)| old == &source)
                .map(|(_, profile)| *profile)
                .ok_or(CKR_DEVICE_REMOVED)?;
            self.check_insertion(&PcscProber, &source)?;
            Source::Card(source, profile)
        } else {
            return Ok(None);
        };
        Ok(Some(IssuerRead {
            id,
            source,
            candidate,
            grants: Arc::clone(&self.grants),
        }))
    }
}

impl IssuerRead {
    pub(crate) const fn phone(&self) -> bool {
        matches!(self.source, Source::Phone)
    }

    /// The caller holds neither the registry nor the module lock here.
    pub(crate) fn read(mut self) -> CompletedRead {
        let result = match &self.source {
            Source::Phone | Source::Directory(_) => {
                self.candidate.resolve_offline(&self.grants);
                Ok(())
            }
            Source::Card(source, profile) => {
                self.candidate
                    .read_issuers(source, *profile, self.grants.to_vec())
            }
        };
        CompletedRead {
            request: self,
            result,
        }
    }
}

pub(crate) struct CompletedRead {
    request: IssuerRead,
    result: Result<(), CkRv>,
}

impl CompletedRead {
    pub(crate) fn publish(self, module: &mut ModuleState) -> Result<(), CkRv> {
        let IssuerRead {
            id,
            source,
            candidate,
            grants,
        } = self.request;
        let current = module.token_ref(id)?;
        if current.handle(ObjectKind::Certificate) != candidate.handle(ObjectKind::Certificate) {
            return Err(CKR_DEVICE_REMOVED);
        }
        if let Source::Card(source, _) | Source::Directory(source) = source {
            module.finish_read(&PcscProber, &source, self.result)?;
        } else {
            self.result?;
        }
        if !Arc::ptr_eq(&grants, &module.grants) {
            return Err(CKR_FUNCTION_FAILED);
        }
        let current = module.token_ref(id)?;
        if current.awaits_issuers() || current.pending_phone() {
            module.token_cache.insert(id, candidate);
        }
        Ok(())
    }
}
