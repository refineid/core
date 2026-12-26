// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Source-bound browser authentication (Core #88). Only the local reader
//! can take custody of a host PIN. Neither reader holds the module lock.

use crate::api::abi::lock_module;
use crate::ck::{
    CKR_CRYPTOKI_NOT_INITIALIZED, CKR_DEVICE_REMOVED, CKR_SESSION_CLOSED, CkObjectHandle, CkRv,
    CkSessionHandle,
};
use crate::remote::{Patience, read_installed};
use crate::sign::{AuthenticationSignature, CardSignInput, UnvalidatedPkcs11Input};
use crate::slot_kind::SlotKind;
use crate::state::{ModuleState, SessionOrigin};
use crate::token::{
    CardSessionProfile, ObjectKind, SelectedLogin, card_sign_with_profile,
    remote_signature_request, request_authentication,
};
use refineid_card_ops::document::{DocumentReader, ReaderOperation, RemoteSource};
use refineid_pcsc::CardInsertion;
use std::sync::{MutexGuard, Weak};

type ModuleGuard = MutexGuard<'static, Option<ModuleState>>;

struct LocalAuthenticationReader {
    insertion: CardInsertion,
    profile: CardSessionProfile,
    login: SelectedLogin,
}

impl DocumentReader for LocalAuthenticationReader {
    type Request = CardSignInput;
    type Output = AuthenticationSignature;
    type Error = CkRv;

    fn execute(&mut self, request: Self::Request) -> Result<Self::Output, CkRv> {
        card_sign_with_profile(self.insertion.reader(), &self.login, request, &self.profile)
    }
}

struct RemoteDocumentReader {
    source: RemoteSource,
}

impl DocumentReader for RemoteDocumentReader {
    type Request = refineid_remote::SignatureRequest;
    type Output = AuthenticationSignature;
    type Error = CkRv;

    fn execute(&mut self, request: Self::Request) -> Result<Self::Output, CkRv> {
        let host = crate::remote::installed().ok_or(CKR_DEVICE_REMOVED)?;
        request_authentication(host, self.source.pairing(), self.source.context(), &request)
    }
}

enum AuthenticationOperation {
    Local(ReaderOperation<LocalAuthenticationReader>),
    Remote(ReaderOperation<RemoteDocumentReader>),
}

/// Issued only for the private key selected at C_SignInit.
pub(super) struct Authentication {
    selection: Selection,
    reader: AuthenticationOperation,
}

struct Selection {
    session: CkSessionHandle,
    origin: Weak<SessionOrigin>,
    key: CkObjectHandle,
}

impl Authentication {
    pub(super) fn select(
        module: &mut ModuleState,
        session: CkSessionHandle,
        key: CkObjectHandle,
        input: UnvalidatedPkcs11Input<'_>,
    ) -> Result<Self, CkRv> {
        let active = module.session(session).ok_or(CKR_SESSION_CLOSED)?;
        let origin = active.origin();
        let slot = active.slot_id();
        let token = module.token_ref(slot)?;
        if token.kind_of(key) != Some(ObjectKind::PrivateKey) {
            return Err(CKR_DEVICE_REMOVED);
        }
        let reader = match module.slot_kind(slot).ok_or(CKR_DEVICE_REMOVED)? {
            SlotKind::Local { reader } => {
                let request = CardSignInput::parse(input)?;
                let insertion = module
                    .authentication_insertion(reader, token)
                    .cloned()
                    .ok_or(CKR_DEVICE_REMOVED)?;
                let local = LocalAuthenticationReader {
                    insertion,
                    profile: token.session_profile().clone(),
                    login: SelectedLogin::capture(module.pin_cache(slot)?, origin.clone())?,
                };
                AuthenticationOperation::Local(local.bind(request))
            }
            SlotKind::Remote {
                pair_id, context, ..
            } => {
                let source = module
                    .phone_source()
                    .filter(|source| source.pairing() == pair_id && source.context() == context)
                    .cloned()
                    .ok_or(CKR_DEVICE_REMOVED)?;
                let request = remote_signature_request(source.key(), input)?;
                AuthenticationOperation::Remote(RemoteDocumentReader { source }.bind(request))
            }
        };
        Ok(Self {
            selection: Selection {
                session,
                origin,
                key,
            },
            reader,
        })
    }

    pub(super) fn authenticate(self) -> Result<(AuthenticationSignature, ModuleGuard), CkRv> {
        match self.reader {
            AuthenticationOperation::Local(operation) => operation
                .run_checked(|local| self.selection.current(Source::Local(&local.insertion))),
            AuthenticationOperation::Remote(operation) => {
                operation.run_checked(|remote| self.selection.current(Source::Phone(remote)))
            }
        }
    }
}

enum Source<'a> {
    Local(&'a CardInsertion),
    Phone(&'a RemoteDocumentReader),
}

impl Selection {
    /// Check the same session, source and key generation before and after
    /// dispatch. Phone callbacks run outside the module lock.
    fn current(&self, source: Source<'_>) -> Result<ModuleGuard, CkRv> {
        let offer = if let Source::Phone(phone) = source {
            let mut guard = lock_module()?;
            let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
            module.check_presence()?;
            if !module
                .session(self.session)
                .is_some_and(|s| s.has_origin(&self.origin))
            {
                return Err(CKR_SESSION_CLOSED);
            }
            if module.phone_source() != Some(&phone.source) {
                return Err(CKR_DEVICE_REMOVED);
            }
            let scan = module.begin_remote().ok_or(CKR_DEVICE_REMOVED)?;
            drop(guard);
            Some((phone, scan, read_installed(Patience::AtOnce)))
        } else {
            None
        };
        let mut guard = lock_module()?;
        let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        module.check_presence()?;
        let confirmed = if let Some((phone, scan, reading)) = offer {
            module.confirm_remote(scan, &phone.source, reading)
        } else {
            true
        };
        let slot = module
            .session(self.session)
            .filter(|s| s.has_origin(&self.origin))
            .ok_or(CKR_SESSION_CLOSED)?
            .slot_id();
        let token = module.token_ref(slot).map_err(|_| CKR_DEVICE_REMOVED)?;
        if token.kind_of(self.key) != Some(ObjectKind::PrivateKey) {
            return Err(CKR_DEVICE_REMOVED);
        }
        if let Source::Local(insertion) = source
            && module.authentication_insertion(insertion.reader(), token) != Some(insertion)
        {
            return Err(CKR_DEVICE_REMOVED);
        }
        if !confirmed {
            return Err(CKR_DEVICE_REMOVED);
        }
        Ok(guard)
    }
}
