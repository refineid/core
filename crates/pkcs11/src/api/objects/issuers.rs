// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Resolve only the issuers required by the current search page.

use super::super::abi::{lock_module, read_phone_for_session};
use super::{FindAttribute, Predicate, SearchScope, matching_handles};
use crate::ck::{
    CKO_CERTIFICATE, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_DEVICE_REMOVED, CKR_GENERAL_ERROR,
    CKR_OPERATION_NOT_INITIALIZED, CKR_SESSION_HANDLE_INVALID, CkObjectHandle, CkRv,
    CkSessionHandle,
};
use crate::state::{ModuleState, Session, SlotRecord};
use crate::token::ObjectKind;
use std::sync::{Arc, MutexGuard};

type ModuleGuard = MutexGuard<'static, Option<ModuleState>>;

/// Never hold the process-wide module lock while verifying signed XML.
/// Recheck the module, session and insertion before publishing the result.
fn with_issuers(
    guard: ModuleGuard,
    session: CkSessionHandle,
    trust: bool,
) -> Result<ModuleGuard, CkRv> {
    let module = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let id = module
        .session(session)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?
        .slot_id();
    let token = module.token_ref(id)?;
    let phone = token.pending_phone();
    if !phone && !token.awaits_issuers() && !(trust && token.object_exists(ObjectKind::Trust(0))) {
        return Ok(guard);
    }
    let leaf = token.handle(ObjectKind::Certificate);
    let registry = Arc::clone(&module.issuers);
    drop(guard);
    // Publish the grant set in lookup order. No caller waits for the
    // registry under the module lock. Release both before device I/O.
    let mut lookup = registry.lock().map_err(|_| CKR_GENERAL_ERROR)?;
    let anchors = crate::token::registered_issuers(&mut lookup);
    let mut guard = lock_module()?;
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    if !Arc::ptr_eq(&registry, &module.issuers) {
        return Err(CKR_CRYPTOKI_NOT_INITIALIZED);
    }
    module.observe_grants(anchors);
    drop(lookup);
    let validate = |module: &ModuleState| -> Result<(), CkRv> {
        if !Arc::ptr_eq(&registry, &module.issuers)
            || module.session(session).map(Session::slot_id) != Some(id)
        {
            return Err(CKR_SESSION_HANDLE_INVALID);
        }
        if module.token_ref(id)?.handle(ObjectKind::Certificate) != leaf {
            return Err(CKR_DEVICE_REMOVED);
        }
        Ok(())
    };
    validate(module)?;
    let Some(request) = module.issuer_read(id)? else {
        return Ok(guard);
    };
    drop(guard);
    let phone = request.phone();
    let result = request.read();
    if phone {
        read_phone_for_session(session)?;
    }
    let mut guard = lock_module()?;
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    validate(module)?;
    result.publish(module)?;
    Ok(guard)
}

/// A caller can retain a trust handle beyond the search that returned it.
/// Check the active grants before returning a positive assertion again.
pub(super) fn for_attributes(
    session: CkSessionHandle,
    object: CkObjectHandle,
) -> Result<ModuleGuard, CkRv> {
    let guard = lock_module()?;
    let module = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let id = module
        .session(session)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?
        .slot_id();
    let token = module.token_ref(id)?;
    if let Some(ObjectKind::Trust(index)) = token.kind_of(object)
        && token.delegates_trust(index)
    {
        return with_issuers(guard, session, true);
    }
    Ok(guard)
}

pub(super) fn begin(session: CkSessionHandle, parsed: &[FindAttribute]) -> Result<(), CkRv> {
    let mut guard = lock_module()?;
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let id = module
        .session(session)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?
        .slot_id();
    let token = module.token_ref(id)?;
    if token.pending_phone()
        && matches!(
            parsed,
            [FindAttribute {
                predicate: Predicate::Class(CKO_CERTIFICATE),
                ..
            }]
        )
    {
        let leaf = token.handle(ObjectKind::Certificate);
        module
            .session_mut(session)
            .ok_or(CKR_SESSION_HANDLE_INVALID)?
            .begin_certificates(leaf);
        return Ok(());
    }
    if SearchScope::for_template(parsed) == SearchScope::IncludeIssuers {
        let trust = parsed
            .iter()
            .all(|attr| attr.permits_class(crate::ck::CKO_NSS_TRUST));
        guard = with_issuers(guard, session, trust)?;
    }
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let handles = matching_handles(module.token_ref(id)?, parsed);
    module
        .session_mut(session)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?
        .begin_find(handles);
    Ok(())
}

pub(super) fn next_batch(
    session: CkSessionHandle,
    max: usize,
) -> Result<Vec<CkObjectHandle>, CkRv> {
    let mut guard = lock_module()?;
    let module = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let active = module.session(session).ok_or(CKR_SESSION_HANDLE_INVALID)?;
    let id = active.slot_id();
    if let Some(search) = active.pending_issuers(max) {
        guard = with_issuers(guard, session, false)?;
        let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        let token = module.token_ref(id)?;
        if *search != token.handle(ObjectKind::Certificate) {
            return Err(CKR_OPERATION_NOT_INITIALIZED);
        }
        let issuers = token
            .all_object_kinds()
            .into_iter()
            .filter(|kind| matches!(kind, ObjectKind::Ca(_)))
            .map(|kind| token.handle(kind))
            .collect::<Vec<_>>();
        let active = module
            .session_mut(session)
            .ok_or(CKR_SESSION_HANDLE_INVALID)?;
        if !active.append_issuers(&search, issuers.into_iter()) {
            return Err(CKR_OPERATION_NOT_INITIALIZED);
        }
    }
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let withdrawn = !module.slot(id).is_some_and(SlotRecord::card_present);
    let active = module
        .session_mut(session)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?;
    if withdrawn {
        active.exhaust_find();
    }
    active
        .next_find_batch(max)
        .ok_or(CKR_OPERATION_NOT_INITIALIZED)
}
