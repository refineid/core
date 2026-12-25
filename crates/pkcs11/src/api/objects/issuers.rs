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
fn with_issuers(guard: ModuleGuard, session: CkSessionHandle) -> Result<ModuleGuard, CkRv> {
    let module = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let id = module
        .session(session)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?
        .slot_id();
    let token = module.token_ref(id)?;
    let phone = token.pending_phone();
    if !phone && !token.awaits_issuers() {
        return Ok(guard);
    }
    let leaf = token.handle(ObjectKind::Certificate);
    let registry = Arc::clone(&module.issuers);
    drop(guard);
    let anchors = {
        let mut registry = registry.lock().map_err(|_| CKR_GENERAL_ERROR)?;
        crate::token::registered_issuers(&mut registry)
    };
    if phone {
        read_phone_for_session(session)?;
    }
    let mut guard = lock_module()?;
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    if !Arc::ptr_eq(&registry, &module.issuers)
        || module.session(session).map(Session::slot_id) != Some(id)
    {
        return Err(CKR_SESSION_HANDLE_INVALID);
    }
    if module.token_ref(id)?.handle(ObjectKind::Certificate) != leaf {
        return Err(CKR_DEVICE_REMOVED);
    }
    module.resolve_issuers(id, anchors)?;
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
        guard = with_issuers(guard, session)?;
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
        guard = with_issuers(guard, session)?;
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
