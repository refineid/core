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
use refineid_card_ops::document::RemoteSource;
use refineid_pcsc::ReaderId;
use std::sync::{MutexGuard, Weak};

type ModuleGuard = MutexGuard<'static, Option<ModuleState>>;

struct LocalAuthenticationReader {
    reader: ReaderId,
    profile: CardSessionProfile,
    login: SelectedLogin,
    request: CardSignInput,
}

struct RemoteDocumentReader {
    source: RemoteSource,
    request: refineid_remote::SignatureRequest,
}

enum DocumentReader {
    Local(LocalAuthenticationReader),
    Remote(RemoteDocumentReader),
}

/// Issued only for the private key selected at C_SignInit.
pub(super) struct Authentication {
    selection: Selection,
    reader: DocumentReader,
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
            SlotKind::Local { reader } => DocumentReader::Local(LocalAuthenticationReader {
                reader: reader.clone(),
                profile: token.session_profile().clone(),
                request: CardSignInput::parse(input)?,
                login: SelectedLogin::capture(module.pin_cache(slot)?, origin.clone())?,
            }),
            SlotKind::Remote {
                pair_id, context, ..
            } => {
                let source = module
                    .phone_source()
                    .filter(|source| source.pairing() == pair_id && source.context() == context)
                    .cloned()
                    .ok_or(CKR_DEVICE_REMOVED)?;
                DocumentReader::Remote(RemoteDocumentReader {
                    request: remote_signature_request(source.key(), input)?,
                    source,
                })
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
        let (answer, phone) = match self.reader {
            DocumentReader::Local(local) => (
                card_sign_with_profile(&local.reader, &local.login, local.request, &local.profile)?,
                None,
            ),
            DocumentReader::Remote(phone) => {
                drop(self.selection.current(Some(&phone))?);
                let source = crate::remote::installed().ok_or(CKR_DEVICE_REMOVED)?;
                let answer = request_authentication(
                    source,
                    phone.source.pairing(),
                    phone.source.context(),
                    &phone.request,
                )?;
                (answer, Some(phone))
            }
        };
        Ok((answer, self.selection.current(phone.as_ref())?))
    }
}

impl Selection {
    /// Check the same session and key generation before returning an
    /// answer. A phone reading may block, so obtain it before the lock.
    fn current(&self, phone: Option<&RemoteDocumentReader>) -> Result<ModuleGuard, CkRv> {
        let offer = if let Some(phone) = phone {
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
        let confirmed = if let Some((phone, scan, reading)) = offer {
            module.check_presence()?;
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
        if !confirmed {
            return Err(CKR_DEVICE_REMOVED);
        }
        Ok(guard)
    }
}
