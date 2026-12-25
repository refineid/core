// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 object search and attribute retrieval entry points
//! (OASIS PKCS#11 v2.40 s5.7).

use core::ptr;

use super::abi::{
    catch_ffi_panic, lock_module, read_phone_for_session, ulong_from_usize, usize_from_ulong,
};
use crate::ck::{
    CK_UNAVAILABLE_INFORMATION, CKA_CLASS, CKO_CERTIFICATE, CKO_NSS_TRUST, CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID, CKR_BUFFER_TOO_SMALL,
    CKR_CRYPTOKI_NOT_INITIALIZED, CKR_OBJECT_HANDLE_INVALID, CKR_OK, CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_HANDLE_INVALID, CkAttributePtr, CkAttributeType, CkObjectHandle, CkObjectHandlePtr,
    CkRv, CkSessionHandle, CkUlong, CkUlongPtr,
};
use crate::diag::diag;
use crate::state::{Session, SlotRecord};
use crate::token::{AttrValue, ObjectKind, TokenObjects};

/// Read one `C_FindObjects` / `C_GetAttributeValue` template into a
/// vector of `(type, value-bytes)` pairs.
///
/// # Safety
/// `template` must point to `count` valid [`CkAttribute`] entries;
/// each entry's `p_value` must point to `ul_value_len` readable bytes
/// or be NULL.
unsafe fn read_template(
    template: CkAttributePtr,
    count: CkUlong,
) -> Vec<(CkAttributeType, Vec<u8>)> {
    let entries = usize_from_ulong(count);
    let mut out = Vec::with_capacity(entries);
    for index in 0..entries {
        // SAFETY: index < count and the caller guarantees `count`
        // valid entries.
        let cell = unsafe { template.add(index) };
        // SAFETY: cell points at a valid CK_ATTRIBUTE per the caller
        // contract.
        let entry = unsafe { cell.read() };
        let length = usize_from_ulong(entry.ul_value_len);
        let value = if entry.p_value.is_null() || length == 0 {
            Vec::new()
        } else {
            // SAFETY: p_value points to `length` readable bytes per
            // the caller contract.
            unsafe { core::slice::from_raw_parts(entry.p_value.cast::<u8>(), length) }.to_vec()
        };
        out.push((entry.attr_type, value));
    }
    out
}

/// NSS reads profiles during slot initialization. Only searches that can
/// match a certificate or trust object require a complete issuer path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SearchScope {
    TokenOnly,
    IncludeIssuers,
}

impl SearchScope {
    pub(super) fn from_classes(classes: impl Iterator<Item = Option<CkUlong>>) -> Self {
        for class in classes {
            if !matches!(class, Some(CKO_CERTIFICATE | CKO_NSS_TRUST)) {
                return Self::TokenOnly;
            }
        }
        Self::IncludeIssuers
    }
}

/// `C_FindObjectsInit`: begin a search, computing the matching object
/// handles up front (v2.40 s5.7.1).
pub(super) unsafe extern "C" fn c_find_objects_init(
    session: CkSessionHandle,
    template: CkAttributePtr,
    count: CkUlong,
) -> CkRv {
    catch_ffi_panic(|| {
        // A NULL template is only legal for the match-everything search
        // (count == 0); with a nonzero count it cannot describe `count`
        // readable entries, so reject it before `read_template` walks it.
        if template.is_null() && count != 0 {
            return CKR_ARGUMENTS_BAD;
        }
        // SAFETY: caller guarantees `template`/`count` describe a valid
        // attribute array; the NULL/nonzero-count combination was
        // rejected above.
        let parsed = unsafe { read_template(template, count) };
        // Attribute types and value lengths only -- template values (an
        // object class, a CKA_ID) stay out of the log.
        diag!(
            "C_FindObjectsInit session={session} template=[{}]",
            describe_template(&parsed)
        );
        if let Err(err) = read_phone_for_session(session) {
            return err;
        }
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        let Some(slot_id) = module.session(session).map(Session::slot_id) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let classes = parsed
            .iter()
            .filter(|(attr, _)| *attr == CKA_CLASS)
            .map(|(_, value)| value.as_slice().try_into().ok().map(CkUlong::from_ne_bytes));
        if SearchScope::from_classes(classes) == SearchScope::IncludeIssuers
            && let Err(error) = module.resolve_local_issuers(slot_id)
        {
            return error;
        }
        let token = match module.ensure_token(slot_id) {
            Ok(token) => token,
            Err(err) => return err,
        };
        let matches = matching_handles(&token, &parsed);
        let Some(session_mut) = module.session_mut(session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        session_mut.begin_find(matches);
        drop(guard);
        CKR_OK
    })
}

/// Describe a find template for diagnostics: attribute types and value
/// lengths only. Values never reach the sink (`crate::diag` contract).
pub(super) fn describe_template(template: &[(CkAttributeType, Vec<u8>)]) -> String {
    template
        .iter()
        .map(|(attr, value)| format!("{attr:#06x}:len={}", value.len()))
        .collect::<Vec<_>>()
        .join(",")
}

/// Compute the object handles whose attributes satisfy a find
/// template.
fn matching_handles(
    token: &TokenObjects,
    template: &[(CkAttributeType, Vec<u8>)],
) -> Vec<CkObjectHandle> {
    token
        .all_object_kinds()
        .into_iter()
        .filter(|kind| token.matches(*kind, template))
        .map(|kind| token.handle(kind))
        .collect()
}

/// `C_FindObjects`: return the next batch of matching handles (v2.40
/// s5.7.2).
pub(super) unsafe extern "C" fn c_find_objects(
    session: CkSessionHandle,
    object: CkObjectHandlePtr,
    max_count: CkUlong,
    count: CkUlongPtr,
) -> CkRv {
    catch_ffi_panic(|| {
        if object.is_null() || count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if let Err(err) = read_phone_for_session(session) {
            return err;
        }
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        let Some(slot_id) = module.session(session).map(Session::slot_id) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        // A token withdrawn since the search began has nothing more to
        // find: its handles name nothing.
        let withdrawn = !module.slot(slot_id).is_some_and(SlotRecord::card_present);
        let Some(session_mut) = module.session_mut(session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        if withdrawn {
            session_mut.exhaust_find();
        }
        let Some(batch) = session_mut.next_find_batch(usize_from_ulong(max_count)) else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        drop(guard);
        diag!("C_FindObjects session={session} returned={}", batch.len());
        for (index, handle) in batch.iter().enumerate() {
            // SAFETY: index < wanted <= max_count, so object.add(index)
            // is within the caller's array.
            let cell = unsafe { object.add(index) };
            // SAFETY: cell is a valid, writable CK_OBJECT_HANDLE per the
            // bounds check above.
            unsafe {
                cell.write(*handle);
            }
        }
        // SAFETY: caller guarantees count is writable.
        unsafe {
            count.write(ulong_from_usize(batch.len()));
        }
        CKR_OK
    })
}

/// `C_FindObjectsFinal`: end a search (v2.40 s5.7.3).
pub(super) unsafe extern "C" fn c_find_objects_final(session: CkSessionHandle) -> CkRv {
    catch_ffi_panic(|| {
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        let Some(session_mut) = module.session_mut(session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let had_find = session_mut.take_find();
        drop(guard);
        if had_find {
            CKR_OK
        } else {
            CKR_OPERATION_NOT_INITIALIZED
        }
    })
}

/// `C_GetAttributeValue`: read object attributes with the two-call
/// length rule (v2.40 s5.7.5).
pub(super) unsafe extern "C" fn c_get_attribute_value(
    session: CkSessionHandle,
    object: CkObjectHandle,
    template: CkAttributePtr,
    count: CkUlong,
) -> CkRv {
    catch_ffi_panic(|| {
        if template.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        diag!("C_GetAttributeValue session={session} object={object} count={count}");
        if let Err(err) = read_phone_for_session(session) {
            return err;
        }
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        let Some(slot_id) = module.session(session).map(Session::slot_id) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let token = match module.ensure_token(slot_id) {
            Ok(token) => token,
            Err(err) => return err,
        };
        let Some(kind) = token.kind_of(object) else {
            return CKR_OBJECT_HANDLE_INVALID;
        };
        drop(guard);
        // SAFETY: caller guarantees `template`/`count` describe a valid,
        // writable attribute array.
        unsafe { fill_attributes(&token, kind, template, count) }
    })
}

/// Fill each template entry from the object's attributes, tracking
/// the worst outcome across entries.
///
/// # Safety
/// `template` must point to `count` writable [`CkAttribute`] entries.
unsafe fn fill_attributes(
    token: &TokenObjects,
    kind: ObjectKind,
    template: CkAttributePtr,
    count: CkUlong,
) -> CkRv {
    let entries = usize_from_ulong(count);
    let mut result = CKR_OK;
    for index in 0..entries {
        // SAFETY: index < count and the caller guarantees `count`
        // valid, writable entries.
        let entry_ptr = unsafe { template.add(index) };
        // SAFETY: entry_ptr is valid per the loop bound.
        let attr_type = unsafe { entry_ptr.read() }.attr_type;
        // SAFETY: entry_ptr is valid and writable.
        let entry_result =
            unsafe { fill_one_attribute(entry_ptr, token.attribute(kind, attr_type)) };
        if entry_result != CKR_OK {
            result = entry_result;
        }
    }
    result
}

/// Write one attribute value into a template entry.
///
/// # Safety
/// `entry` must be a valid, writable [`CkAttribute`]; when its
/// `p_value` is non-NULL it must hold `ul_value_len` writable bytes.
unsafe fn fill_one_attribute(entry: CkAttributePtr, value: Option<AttrValue<'_>>) -> CkRv {
    // SAFETY: entry is a valid, readable CK_ATTRIBUTE.
    let current = unsafe { entry.read() };
    match value {
        None => {
            // SAFETY: entry is writable.
            unsafe {
                set_value_len(entry, CK_UNAVAILABLE_INFORMATION);
            }
            CKR_ATTRIBUTE_TYPE_INVALID
        }
        Some(AttrValue::Sensitive) => {
            // SAFETY: entry is writable.
            unsafe {
                set_value_len(entry, CK_UNAVAILABLE_INFORMATION);
            }
            CKR_ATTRIBUTE_SENSITIVE
        }
        Some(val) => {
            let bytes = val.as_bytes().unwrap_or(&[]);
            if current.p_value.is_null() {
                // SAFETY: entry is writable.
                unsafe {
                    set_value_len(entry, ulong_from_usize(bytes.len()));
                }
                return CKR_OK;
            }
            if usize_from_ulong(current.ul_value_len) < bytes.len() {
                // SAFETY: entry is writable.
                unsafe {
                    set_value_len(entry, ulong_from_usize(bytes.len()));
                }
                return CKR_BUFFER_TOO_SMALL;
            }
            // SAFETY: p_value holds at least bytes.len() writable
            // bytes per the capacity check.
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), current.p_value.cast::<u8>(), bytes.len());
            }
            // SAFETY: entry is writable.
            unsafe {
                set_value_len(entry, ulong_from_usize(bytes.len()));
            }
            CKR_OK
        }
    }
}

/// Write only the `ul_value_len` field of a template entry, leaving
/// `attr_type` and `p_value` untouched.
///
/// # Safety
/// `entry` must be a valid, writable [`CkAttribute`].
unsafe fn set_value_len(entry: CkAttributePtr, length: CkUlong) {
    // SAFETY: entry is a valid, readable/writable CK_ATTRIBUTE.
    let mut current = unsafe { entry.read() };
    current.ul_value_len = length;
    // SAFETY: entry is writable.
    unsafe {
        entry.write(current);
    }
}
