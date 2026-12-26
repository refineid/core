// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Source-bound browser authentication (Core #88). Only the local reader
//! can take custody of a host PIN. Neither reader holds the module lock.

use crate::api::abi::lock_module;
use crate::ck::{
    CKR_CRYPTOKI_NOT_INITIALIZED, CKR_DEVICE_REMOVED, CKR_SESSION_CLOSED, CkObjectHandle, CkRv,
    CkSessionHandle,
};
use crate::remote::{Patience, RemoteReading, read_installed};
use crate::sign::{AuthenticationSignature, CardSignInput, UnvalidatedPkcs11Input};
use crate::slot_kind::{RemoteSlotId, SlotKind};
use crate::state::{ModuleState, SessionOrigin};
use crate::token::{
    CardSessionProfile, ObjectKind, SelectedLogin, card_sign_with_profile,
    remote_signature_request, request_authentication,
};
use refineid_pcsc::ReaderId;
use refineid_remote::DisplayText;
use std::sync::{MutexGuard, Weak};

type ModuleGuard = MutexGuard<'static, Option<ModuleState>>;

struct LocalAuthenticationReader {
    reader: ReaderId,
    profile: CardSessionProfile,
    login: SelectedLogin,
    request: CardSignInput,
}

struct RemoteDocumentReader {
    pairing: RemoteSlotId,
    request: refineid_remote::SignatureRequest,
    context: DisplayText,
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
            } => DocumentReader::Remote(RemoteDocumentReader {
                pairing: *pair_id,
                request: remote_signature_request(token.remote_key()?, input)?,
                context: context.clone(),
            }),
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
                let answer =
                    request_authentication(source, &phone.pairing, &phone.context, &phone.request)?;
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
        let offer = phone.map(|phone| (phone, read_installed(Patience::AtOnce)));
        let guard = lock_module()?;
        let module = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        let slot = module
            .session(self.session)
            .filter(|s| s.has_origin(&self.origin))
            .ok_or(CKR_SESSION_CLOSED)?
            .slot_id();
        let token = module.token_ref(slot).map_err(|_| CKR_DEVICE_REMOVED)?;
        // A reading can be older than a concurrent discovery. Never publish
        // it from an operation or use it to reverse a newer admission.
        if let Some((phone, reading)) = offer {
            let RemoteReading::Offer(Some(live)) = reading else {
                return Err(CKR_DEVICE_REMOVED);
            };
            if !matches!(module.slot_kind(slot), Some(SlotKind::Remote { pair_id, context, .. })
                    if pair_id == &phone.pairing && context == &phone.context)
                || live.pair_id() != &phone.pairing
                || live.context() != &phone.context
                || live
                    .certificate()
                    .is_none_or(|leaf| leaf.certificate() != token.auth_cert())
            {
                return Err(CKR_DEVICE_REMOVED);
            }
        }
        if token.kind_of(self.key) != Some(ObjectKind::PrivateKey) {
            return Err(CKR_DEVICE_REMOVED);
        }
        Ok(guard)
    }
}
