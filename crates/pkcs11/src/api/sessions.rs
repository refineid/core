// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 session management and user login/logout entry points
//! (OASIS PKCS#11 v2.40 s5.6).

use super::abi::{
    caller_pin, catch_ffi_panic, classify_pin_error, lock_module, read_phone_for_session,
    read_phone_for_slot,
};
use crate::ck::{
    CKF_SERIAL_SESSION, CKR_ARGUMENTS_BAD, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_DEVICE_ERROR, CKR_OK,
    CKR_PIN_LEN_RANGE, CKR_SESSION_HANDLE_INVALID, CKR_SESSION_PARALLEL_NOT_SUPPORTED,
    CKR_SLOT_ID_INVALID, CKR_TOKEN_NOT_PRESENT, CKR_USER_ALREADY_LOGGED_IN, CKR_USER_NOT_LOGGED_IN,
    CKR_USER_TYPE_INVALID, CKU_USER, CkFlags, CkNotify, CkRv, CkSessionHandle, CkSessionHandlePtr,
    CkSessionInfo, CkSessionInfoPtr, CkSlotId, CkUlong, CkUserType, CkUtf8CharPtr, CkVoidPtr,
};
use crate::pin::PinBytes;
use crate::state::{PIN1_MAX_DIGITS, PIN1_MIN_DIGITS, SlotRecord, session_state};

/// `C_OpenSession`: open a serial session on a slot (v2.40 s5.6.1).
pub(super) unsafe extern "C" fn c_open_session(
    slot_id: CkSlotId,
    flags: CkFlags,
    _application: CkVoidPtr,
    _notify: CkNotify,
    session: CkSessionHandlePtr,
) -> CkRv {
    catch_ffi_panic(|| {
        if session.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if flags & CKF_SERIAL_SESSION == 0 {
            return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
        }
        if let Err(err) = read_phone_for_slot(slot_id) {
            return err;
        }
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        let Some(slot) = module.slot(slot_id) else {
            return CKR_SLOT_ID_INVALID;
        };
        if !slot.card_present() {
            return CKR_TOKEN_NOT_PRESENT;
        }
        let handle = module.open_session(slot_id, flags);
        drop(guard);
        crate::diag::diag!("C_OpenSession slot={slot_id} flags={flags:#06x} session={handle}");
        // SAFETY: caller guarantees session is a writable handle slot.
        unsafe {
            session.write(handle);
        }
        CKR_OK
    })
}

/// `C_CloseSession`: close one session (v2.40 s5.6.2).
pub(super) unsafe extern "C" fn c_close_session(session: CkSessionHandle) -> CkRv {
    catch_ffi_panic(|| {
        crate::diag::diag!("C_CloseSession session={session}");
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        let closed = module.close_session(session);
        drop(guard);
        if closed {
            CKR_OK
        } else {
            CKR_SESSION_HANDLE_INVALID
        }
    })
}

/// `C_CloseAllSessions`: close every session on a slot (v2.40
/// s5.6.3).
pub(super) unsafe extern "C" fn c_close_all_sessions(slot_id: CkSlotId) -> CkRv {
    catch_ffi_panic(|| {
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        if module.slot(slot_id).is_none() {
            return CKR_SLOT_ID_INVALID;
        }
        module.close_all_sessions(slot_id);
        drop(guard);
        CKR_OK
    })
}

/// `C_GetSessionInfo`: report a session's slot, state, and flags
/// (v2.40 s5.6.4).
pub(super) unsafe extern "C" fn c_get_session_info(
    session: CkSessionHandle,
    info: CkSessionInfoPtr,
) -> CkRv {
    catch_ffi_panic(|| {
        if info.is_null() {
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
        let Some(session_state_ref) = module.session(session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let slot_id = session_state_ref.slot_id();
        let flags = session_state_ref.flags();
        let logged_in = module.is_logged_in(slot_id);
        let value = CkSessionInfo {
            slot_id,
            state: session_state(flags, logged_in),
            flags,
            ul_device_error: 0,
        };
        drop(guard);
        // SAFETY: caller guarantees info is a writable CK_SESSION_INFO.
        unsafe {
            info.write(value);
        }
        CKR_OK
    })
}

/// `C_Login`: store PIN1 for the token (`CKU_USER` only) (v2.40
/// s5.6.5).
///
/// The PIN is validated as 4..=12 ASCII digits, verified once on the
/// live card, and kept only once the card accepts it. It is never logged.
pub(super) unsafe extern "C" fn c_login(
    session: CkSessionHandle,
    user_type: CkUserType,
    pin_ptr: CkUtf8CharPtr,
    pin_len: CkUlong,
) -> CkRv {
    catch_ffi_panic(|| {
        if user_type != CKU_USER {
            return CKR_USER_TYPE_INVALID;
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
        let Some(session_ref) = module.session(session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let slot_id = session_ref.slot_id();
        let Some(kind) = module.slot_kind(slot_id).cloned() else {
            return CKR_DEVICE_ERROR;
        };
        // Protected authentication path: PIN1 is never typed on or
        // transmitted by this computer, and the phone is not contacted.
        // The token requires no login and its objects are public, so the
        // login changes only the session state the caller reads back.
        // Reached only for a slot admitted from the host's source.
        if kind.is_remote() {
            if !module.slot(slot_id).is_some_and(SlotRecord::card_present) {
                return CKR_TOKEN_NOT_PRESENT;
            }
            if module.is_logged_in(slot_id) {
                return CKR_USER_ALREADY_LOGGED_IN;
            }
            module.set_remote_logged_in(slot_id, true);
            crate::diag::diag!(
                "C_Login remote reader session={session} logged in via protected auth path"
            );
            return CKR_OK;
        }
        if module.is_logged_in(slot_id) {
            return CKR_USER_ALREADY_LOGGED_IN;
        }

        if pin_ptr.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // Hard rule: neither PIN bytes nor PIN lengths are ever logged.
        crate::diag::diag!("C_Login session={session} user_type={user_type}");
        // SAFETY: pin_ptr is non-null (checked above) and the caller
        // guarantees it points to `pin_len` bytes.
        let caller_bytes = unsafe { caller_pin(pin_ptr, pin_len) };

        let pin1 = match PinBytes::new(caller_bytes) {
            Ok(pin) => pin,
            Err(error) => return classify_pin_error(error),
        };
        if let Err(_role_err) = pin1.validate_digits(PIN1_MIN_DIGITS, PIN1_MAX_DIGITS) {
            return CKR_PIN_LEN_RANGE;
        }
        let profile = match module.ensure_token(slot_id) {
            Ok(objects) => objects.session_profile().clone(),
            Err(error) => return error,
        };
        if let Some(range) = profile.pin1_length_range()
            && !range.contains(pin1.as_bytes().len())
        {
            return CKR_PIN_LEN_RANGE;
        }
        let pin_cache = match module.pin_cache(slot_id) {
            Ok(cache) => cache,
            Err(error) => return error,
        };
        drop(guard);
        let rv = match crate::token::card_login_with_profile(&kind, &pin_cache, pin1, &profile) {
            Ok(()) => CKR_OK,
            Err(error) => error,
        };
        crate::diag::diag!("C_Login rv={rv:#06x}");
        rv
    })
}

/// `C_Logout`: destroy the token's held PIN1 (v2.40 s5.6.6).
pub(super) unsafe extern "C" fn c_logout(session: CkSessionHandle) -> CkRv {
    catch_ffi_panic(|| {
        crate::diag::diag!("C_Logout session={session}");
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
        let Some(session_ref) = module.session(session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let slot_id = session_ref.slot_id();
        // A PIN1 out on an in-flight signature is the slot's login too; the
        // logout destroys it, so the signature's settlement cannot bring it
        // back.
        if !module.is_logged_in(slot_id) {
            return CKR_USER_NOT_LOGGED_IN;
        }
        module.logout(slot_id);
        drop(guard);
        CKR_OK
    })
}
