// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 signing and PIN-change entry points (`C_SignInit`, `C_Sign`, `C_SetPIN`).

#[cfg(feature = "pin-change")]
use super::abi::caller_pin;
use super::abi::{
    catch_ffi_panic, deliver_bytes, lock_module, read_phone_for_session, ulong_from_usize,
    usize_from_ulong,
};
#[cfg(not(feature = "pin-change"))]
use crate::ck::CKR_FUNCTION_NOT_SUPPORTED;
use crate::ck::{
    CKR_ARGUMENTS_BAD, CKR_BUFFER_TOO_SMALL, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID, CKR_OK, CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED, CKR_SESSION_HANDLE_INVALID, CkBytePtr, CkMechanismPtr,
    CkObjectHandle, CkRv, CkSessionHandle, CkUlong, CkUlongPtr, CkUtf8CharPtr,
};
#[cfg(feature = "pin-change")]
use crate::ck::{CKR_DEVICE_ERROR, CKR_FUNCTION_NOT_SUPPORTED, CKR_PIN_LEN_RANGE};
use crate::diag::diag;
use crate::sign::{Mechanism, UnvalidatedPkcs11Input};
#[cfg(feature = "pin-change")]
use refineid_auth::{CredentialInputError, Pin1, UnvalidatedSecret};
mod reader;
use crate::state::{ModuleState, Session};
use crate::token::ObjectKind;
use reader::Authentication;
#[cfg(feature = "pin-change")]
use refineid_card_ops::document::DocumentReader as _;

/// `C_SignInit`: select the sign mechanism for a session (v2.40
/// s5.9.1).
pub(super) unsafe extern "C" fn c_sign_init(
    session: CkSessionHandle,
    mechanism: CkMechanismPtr,
    key: CkObjectHandle,
) -> CkRv {
    catch_ffi_panic(|| {
        if mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // SAFETY: caller guarantees mechanism is a valid CK_MECHANISM.
        let mech = unsafe { mechanism.read() };
        let requested = mech.mechanism;
        diag!("C_SignInit session={session} mechanism={requested:#06x}");
        let Some(requested_mechanism) = Mechanism::from_ck_type(requested) else {
            return CKR_MECHANISM_INVALID;
        };
        if !mech.p_parameter.is_null() || mech.ul_parameter_len != 0 {
            return CKR_MECHANISM_PARAM_INVALID;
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
        if module
            .session(session)
            .is_some_and(Session::has_active_sign)
        {
            return CKR_OPERATION_ACTIVE;
        }
        let token = match module.ensure_token(slot_id) {
            Ok(token) => token,
            Err(err) => return err,
        };
        if token.kind_of(key) != Some(ObjectKind::PrivateKey) {
            return CKR_KEY_HANDLE_INVALID;
        }
        if token.mechanism() != requested_mechanism {
            return CKR_MECHANISM_INVALID;
        }
        let Some(session_mut) = module.session_mut(session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        session_mut.begin_sign(requested_mechanism, key);
        drop(guard);
        CKR_OK
    })
}

/// `C_Sign`: single-part sign on the card (v2.40 s5.9.2).
///
/// Supports the two-call length query (NULL signature buffer) without
/// touching the card, and only runs the card operation once the
/// caller has provided a large-enough buffer, so a size probe never
/// wastes a card round trip.
///
/// A local token's key is a private object: the held PIN1 from
/// `C_Login` is presented to the card, and without one the signature
/// is refused with [`CKR_USER_NOT_LOGGED_IN`]. A phone-served token's
/// key is a public object ([`KeyGate::Device`]): the phone verifies
/// PIN 1 and asks the holder, so the session's login state does not
/// gate the request.
pub(super) unsafe extern "C" fn c_sign(
    session: CkSessionHandle,
    data: CkBytePtr,
    data_len: CkUlong,
    signature: CkBytePtr,
    signature_len: CkUlongPtr,
) -> CkRv {
    catch_ffi_panic(|| {
        if signature_len.is_null() {
            return CKR_ARGUMENTS_BAD;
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
        let Some(sign_state) = session_ref.sign_state() else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let mechanism = sign_state.mechanism();
        if signature.is_null() {
            // SAFETY: signature_len is writable per the caller contract.
            unsafe {
                signature_len.write(ulong_from_usize(mechanism.signature_len()));
            }
            return CKR_OK;
        }
        // SAFETY: signature_len is readable per the caller contract.
        let capacity = usize_from_ulong(unsafe { signature_len.read() });
        if capacity < mechanism.signature_len() {
            // SAFETY: signature_len is writable.
            unsafe {
                signature_len.write(ulong_from_usize(mechanism.signature_len()));
            }
            return CKR_BUFFER_TOO_SMALL;
        }
        // Consume the operation before releasing the lock. A size probe
        // above neither selects a reader nor consumes the operation.
        clear_sign(module, session);
        let input_len = usize_from_ulong(data_len);
        let input: &[u8] = if data.is_null() || input_len == 0 {
            &[]
        } else {
            // SAFETY: data points to `data_len` readable bytes for the
            // duration of this synchronous `C_Sign` call per PKCS#11.
            unsafe { core::slice::from_raw_parts(data, input_len) }
        };
        diag!("C_Sign session={session} data_len={input_len}");
        let pkcs11_input = UnvalidatedPkcs11Input::for_mechanism(mechanism, input);
        let selected = match Authentication::select(module, session, sign_state.key(), pkcs11_input)
        {
            Ok(selected) => selected,
            Err(error) => return error,
        };
        drop(guard);
        let rv = match selected.authenticate() {
            Ok((answer, guard)) => {
                // Hold the checked session until the last output write.
                // SAFETY: the mechanism fixes the output width and the
                // caller supplied at least that much writable space.
                let rv = unsafe { deliver_bytes(signature, signature_len, answer.as_bytes()) };
                drop(guard);
                rv
            }
            Err(err) => err,
        };
        diag!("C_Sign rv={rv:#06x}");
        rv
    })
}

/// `C_SetPIN` (login-only build): PIN change is gated off until the
/// counter-safe path is hardware-proven on a 2026 ECC card. Matches
/// the write-protected token flag NSS sees. Build with
/// `--features pin-change` to enable the real implementation below.
#[cfg(not(feature = "pin-change"))]
pub(super) unsafe extern "C" fn c_set_pin(
    _session: CkSessionHandle,
    _old_pin: CkUtf8CharPtr,
    _old_len: CkUlong,
    _new_pin: CkUtf8CharPtr,
    _new_len: CkUlong,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[cfg(feature = "pin-change")]
const fn change_input_error(error: CredentialInputError) -> CkRv {
    match error {
        CredentialInputError::NonDigit { .. } => crate::ck::CKR_PIN_INVALID,
        CredentialInputError::Empty { .. } | CredentialInputError::WrongLength { .. } => {
            CKR_PIN_LEN_RANGE
        }
    }
}

/// `C_SetPIN`: change PIN1 via `CHANGE REFERENCE DATA` (v2.40
/// s5.6.7). The current and new PIN ride in one card command, so no
/// prior login is required (matching the card's own semantics). On
/// success the card has cleared its PIN presentation and reset the
/// retry counter; the cached login PIN1 is invalidated so later
/// signs verify a fresh `C_Login` rather than a dead value.
#[cfg(feature = "pin-change")]
pub(super) unsafe extern "C" fn c_set_pin(
    session: CkSessionHandle,
    old_pin: CkUtf8CharPtr,
    old_len: CkUlong,
    new_pin: CkUtf8CharPtr,
    new_len: CkUlong,
) -> CkRv {
    catch_ffi_panic(|| {
        if old_pin.is_null() || new_pin.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let entry = match refineid_card_ops::pin::MaintenanceEntry::start() {
            Ok(entry) => entry,
            Err(_) => return CKR_DEVICE_ERROR,
        };
        // SAFETY: old_pin is non-null (checked above) and the caller
        // guarantees it points to `old_len` octets; `caller_pin` reads at
        // most `PIN_READ_LIMIT` octets straight into zeroizing `UnvalidatedSecret`
        // without logging (PIN secrecy rule).
        let current = match Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(unsafe {
            caller_pin(old_pin, old_len)
        })) {
            Ok(pin) => pin,
            Err(error) => return change_input_error(error),
        };
        // SAFETY: new_pin is non-null (checked above) and the caller
        // guarantees it points to `new_len` octets; same bounded,
        // zeroizing, never-logged handling.
        let new = match Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(unsafe {
            caller_pin(new_pin, new_len)
        })) {
            Ok(pin) => pin,
            Err(error) => return change_input_error(error),
        };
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
        // PIN1 for a paired device lives in that device's protected
        // storage; this computer has no PIN1 to change. Reject before
        // clearing any slot login state.
        let Some(reader) = kind.local_reader().cloned() else {
            return CKR_FUNCTION_NOT_SUPPORTED;
        };
        // Invalidate the cached login PIN1 *before* the card round trip.
        // The module re-verifies the cached PIN inside every sign; once
        // CHANGE REFERENCE DATA runs, the old cached value is dead, so a
        // stale cache would make each later sign re-verify the wrong PIN
        // and burn a retry per operation -- straight to a lockout. On
        // 2026 cards that lockout is unrecoverable, so this invalidation
        // is a card-safety measure, not a nicety. Dropping the login
        // (rather than replacing it with the new value) forces a fresh
        // C_Login with the new PIN, so the module never *assumes* a PIN
        // it has not seen the card accept via a real VERIFY.
        let prompt = match entry.bind(&reader) {
            Ok(prompt) => prompt,
            Err(_) => return crate::ck::CKR_DEVICE_REMOVED,
        };
        let cache = match module.pin_cache(slot_id) {
            Ok(cache) => cache,
            Err(error) => return error,
        };
        module.logout(slot_id);
        let token = match module.token_ref(slot_id) {
            Ok(token) => token,
            Err(error) => return error,
        };
        let Some(insertion) = module.authentication_insertion(&reader, token).cloned() else {
            return crate::ck::CKR_DEVICE_REMOVED;
        };
        let profile = token.session_profile().clone();
        if let Some(range) = profile.pin1_length_range()
            && !range.contains(new.digit_count())
        {
            return CKR_PIN_LEN_RANGE;
        }
        let operation = crate::token::ChangeReader {
            cache,
            insertion,
            profile,
            chip: token.chip().cloned(),
            leaf: token.auth_cert().clone(),
        }
        .bind(crate::token::PinChange { current, new });
        drop(guard);
        match prompt.run(|| operation.run()) {
            Ok(Ok(())) => CKR_OK,
            Ok(Err(err)) => err,
            Err(_) => crate::ck::CKR_DEVICE_REMOVED,
        }
    })
}

/// Clear a session's active sign operation, ignoring an unknown
/// handle (the operation is terminated on completion or error).
fn clear_sign(module: &mut ModuleState, session: CkSessionHandle) {
    if let Some(session_mut) = module.session_mut(session) {
        session_mut.clear_sign();
    }
}
