// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 general-purpose lifecycle entry points (`C_Initialize`,
//! `C_Finalize`, `C_GetInfo`, `C_GetFunctionList`, `C_WaitForSlotEvent`).

use core::ptr;

use super::FUNCTION_LIST;
use super::abi::{CRYPTOKI_VERSION, LIBRARY_VERSION, catch_ffi_panic, lock_module, padded_field};
use crate::ck::{
    CKF_DONT_BLOCK, CKF_LIBRARY_CANT_CREATE_OS_THREADS, CKR_ARGUMENTS_BAD,
    CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_FUNCTION_NOT_SUPPORTED,
    CKR_NEED_TO_CREATE_THREADS, CKR_NO_EVENT, CKR_OK, CkCInitializeArgs, CkFlags,
    CkFunctionListPtrPtr, CkInfo, CkInfoPtr, CkRv, CkSlotIdPtr, CkVoidPtr,
};
use crate::diag::diag;
use crate::remote::Patience;
use crate::state::ModuleState;

/// Notify an embedded module of a definite removal or a fresh arrival.
/// Call from the host's reader event loop, outside PKCS#11 callbacks.
/// A general reader wake-up or transient contention is insufficient.
/// The next slot poll must prove the new insertion independently.
///
/// # Errors
/// The module is uninitialized or the module lock is unavailable.
pub fn retire_local_slot(reader: &refineid_pcsc::ReaderId) -> Result<(), CkRv> {
    let mut guard = lock_module()?;
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    module.retire_local_slot(reader);
    Ok(())
}

/// `C_Initialize`: bring up module state (v2.40 s5.6.1).
///
/// Accepts a NULL argument or a [`CkCInitializeArgs`] with or without
/// [`CKF_OS_LOCKING_OK`] (the module uses a Rust `Mutex`, so either
/// is fine); rejects a non-NULL `pReserved` and returns
/// [`CKR_NEED_TO_CREATE_THREADS`] when
/// [`CKF_LIBRARY_CANT_CREATE_OS_THREADS`] is set while an installed remote
/// token source requires OS threads.
pub(super) unsafe extern "C" fn c_initialize(init_args: CkVoidPtr) -> CkRv {
    catch_ffi_panic(|| {
        if !init_args.is_null() {
            let args_ptr = init_args.cast::<CkCInitializeArgs>();
            // SAFETY: a non-NULL pInitArgs must point to a valid
            // CK_C_INITIALIZE_ARGS per the caller contract.
            let args = unsafe { args_ptr.read() };
            if !args.p_reserved.is_null() {
                return CKR_ARGUMENTS_BAD;
            }
            if (args.flags & CKF_LIBRARY_CANT_CREATE_OS_THREADS) != 0
                && crate::remote::installed()
                    .is_some_and(crate::remote::RemoteTokenSource::requires_os_threads)
            {
                return CKR_NEED_TO_CREATE_THREADS;
            }
            // Both locking modes are accepted: this module serializes all
            // state through a Rust Mutex, so it is safe whether or not the
            // caller sets CKF_OS_LOCKING_OK and whether or not it supplies
            // its own locking callbacks.
        }
        diag!("C_Initialize");
        match lock_module() {
            Ok(guard) if guard.is_some() => return CKR_CRYPTOKI_ALREADY_INITIALIZED,
            Ok(_) => {}
            Err(err) => return err,
        }
        // Initializing asks the phone for nothing: the slot listing that
        // follows is the caller's first question.
        let remote = crate::remote::read_installed(Patience::AtOnce);
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        if guard.is_some() {
            return CKR_CRYPTOKI_ALREADY_INITIALIZED;
        }
        *guard = Some(ModuleState::new(remote));
        CKR_OK
    })
}

/// `C_Finalize`: tear down module state, dropping sessions and
/// zeroizing any cached PIN1 (v2.40 s5.6.2).
pub(super) unsafe extern "C" fn c_finalize(reserved: CkVoidPtr) -> CkRv {
    catch_ffi_panic(|| {
        diag!("C_Finalize");
        if !reserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        if guard.is_none() {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        if let Some(module) = guard.as_ref() {
            module.clear_all_positive_pins();
        }
        *guard = None;
        drop(guard);
        crate::remote::reset_wake_gate();
        if let Some(source) = crate::remote::installed() {
            source.stop();
        }
        CKR_OK
    })
}

/// `C_GetInfo`: report cryptoki + library versions and identity
/// (v2.40 s5.6.3).
pub(super) unsafe extern "C" fn c_get_info(info: CkInfoPtr) -> CkRv {
    catch_ffi_panic(|| {
        if info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let value = CkInfo {
            cryptoki_version: CRYPTOKI_VERSION,
            manufacturer_id: padded_field("RefineID"),
            flags: 0,
            library_description: padded_field("RefineID FINEID PKCS11"),
            library_version: LIBRARY_VERSION,
        };
        // SAFETY: caller guarantees info is a writable CK_INFO pointer.
        unsafe {
            info.write(value);
        }
        CKR_OK
    })
}

/// `C_GetFunctionList`: hand back a pointer to the static vtable
/// (v2.40 s5.6.4). The one function callers resolve by symbol.
///
/// # Safety
/// `list` must be null or a valid, writable location for one
/// `CK_FUNCTION_LIST_PTR`, per the PKCS#11 caller contract.
pub unsafe extern "C" fn c_get_function_list(list: CkFunctionListPtrPtr) -> CkRv {
    catch_ffi_panic(|| {
        if list.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // SAFETY: caller guarantees `list` is a writable location for one
        // CK_FUNCTION_LIST_PTR; the static outlives every caller.
        unsafe {
            list.write(ptr::addr_of!(FUNCTION_LIST).cast_mut());
        }
        CKR_OK
    })
}

/// `C_WaitForSlotEvent`: non-blocking slot-event poll (v2.40 s5.5.10).
///
/// A non-blocking poll ([`CKF_DONT_BLOCK`]) refreshes the slot table
/// (the same FINEID-proven probe `C_GetSlotList` runs) and reports
/// the first slot whose card presence changed since the last
/// report -- so NSS notices card insertion and removal on its own
/// polling cadence without a browser restart. Each change is
/// reported exactly once. A blocking call would need a dedicated
/// event thread inside the host process and stays unsupported.
pub(super) unsafe extern "C" fn c_wait_for_slot_event(
    flags: CkFlags,
    slot: CkSlotIdPtr,
    reserved: CkVoidPtr,
) -> CkRv {
    catch_ffi_panic(|| {
        if !reserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if flags & CKF_DONT_BLOCK == 0 {
            return CKR_FUNCTION_NOT_SUPPORTED;
        }
        if slot.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // A non-blocking poll reads the phone without waiting for it.
        let remote = crate::remote::read_installed(Patience::AtOnce);
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        module.refresh_slots(remote);
        let event = module.take_slot_event();
        drop(guard);
        let Some(slot_id) = event else {
            return CKR_NO_EVENT;
        };
        diag!("C_WaitForSlotEvent slot={slot_id}");
        // SAFETY: caller guarantees `slot` is a writable CK_SLOT_ID
        // location (checked non-NULL above).
        unsafe {
            slot.write(slot_id);
        }
        CKR_OK
    })
}
