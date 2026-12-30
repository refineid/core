// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 host-side signature verification entry points (`C_VerifyInit`, `C_Verify`).

use refineid_cms::x509::UnvalidatedSignature;

use super::abi::{catch_ffi_panic, lock_module, usize_from_ulong};
use crate::ck::{
    CKR_ARGUMENTS_BAD, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_KEY_HANDLE_INVALID, CKR_MECHANISM_INVALID,
    CKR_OK, CKR_OPERATION_ACTIVE, CKR_OPERATION_NOT_INITIALIZED, CKR_SESSION_HANDLE_INVALID,
    CkBytePtr, CkMechanismPtr, CkObjectHandle, CkRv, CkSessionHandle, CkUlong,
};
use crate::sign::UnvalidatedPkcs11Input;
use crate::state::Session;
use crate::token::ObjectKind;

/// `C_VerifyInit`: select the software-verify mechanism for a
/// session (v2.40 s5.10.1). Verification is pure host-side
/// computation against the cached certificate public key -- the
/// key handle must be the token's public-key object.
pub(super) unsafe extern "C" fn c_verify_init(
    session: CkSessionHandle,
    mechanism: CkMechanismPtr,
    key: CkObjectHandle,
) -> CkRv {
    catch_ffi_panic(|| {
        if mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // SAFETY: the Cryptoki caller supplies a readable descriptor and parameters.
        let requested_mechanism =
            match unsafe { super::mechanism::admit(mechanism.read_unaligned()) } {
                Ok(validated) => validated,
                Err(error) => return error,
            };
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
            .is_some_and(Session::has_active_verify)
        {
            return CKR_OPERATION_ACTIVE;
        }
        let token = match module.ensure_token(slot_id) {
            Ok(token) => token,
            Err(err) => return err,
        };
        if token.kind_of(key) != Some(ObjectKind::PublicKey) {
            return CKR_KEY_HANDLE_INVALID;
        }
        if !token
            .key_profile()
            .mechanisms()
            .contains(&requested_mechanism)
        {
            return CKR_MECHANISM_INVALID;
        }
        let Some(session_mut) = module.session_mut(session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        session_mut.begin_verify(requested_mechanism, key);
        drop(guard);
        CKR_OK
    })
}

/// `C_Verify`: single-part software verification (v2.40 s5.10.2).
/// No card IO and no PIN: the check runs against the cached
/// certificate public key (`CKM_RSA_PKCS`: canonical explicit-`NULL`
/// SHA-256 `DigestInfo`, CKM_RSA_PKCS_PSS: bare SHA-256, `CKM_ECDSA`: SHA-1/SHA-2 width precomputed
/// digest + raw `r || s`).
pub(super) unsafe extern "C" fn c_verify(
    session: CkSessionHandle,
    data: CkBytePtr,
    data_len: CkUlong,
    signature: CkBytePtr,
    signature_len: CkUlong,
) -> CkRv {
    catch_ffi_panic(|| {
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
        let Some(verify_state) = session_ref.verify_state() else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let mechanism = verify_state.mechanism();
        let token = match module.ensure_token(slot_id) {
            Ok(token) => token,
            Err(err) => return err,
        };
        // Single-shot: the operation terminates now, whatever the
        // outcome (v2.40 s5.10.2).
        if let Some(session_mut) = module.session_mut(session) {
            session_mut.clear_verify();
        }
        if token.kind_of(verify_state.key()) != Some(ObjectKind::PublicKey) {
            return CKR_KEY_HANDLE_INVALID;
        }
        drop(guard);
        let input_len = usize_from_ulong(data_len);
        let input: &[u8] = if data.is_null() || input_len == 0 {
            &[]
        } else {
            // SAFETY: data points to `data_len` readable bytes for the
            // duration of this synchronous `C_Verify` call per PKCS#11.
            unsafe { core::slice::from_raw_parts(data, input_len) }
        };
        let sig_len = usize_from_ulong(signature_len);
        let sig: &[u8] = if signature.is_null() || sig_len == 0 {
            &[]
        } else {
            // SAFETY: signature points to `signature_len` readable bytes
            // for the duration of this synchronous `C_Verify` call per PKCS#11.
            unsafe { core::slice::from_raw_parts(signature, sig_len) }
        };
        let rv = token.verify_signature(
            UnvalidatedPkcs11Input::for_mechanism(mechanism, input),
            UnvalidatedSignature::new(sig),
        );
        crate::diag::diag!(
            "C_Verify session={session} data_len={input_len} sig_len={sig_len} rv={rv:#06x}"
        );
        rv
    })
}
