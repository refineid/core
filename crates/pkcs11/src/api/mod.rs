// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The PKCS#11 v2.40 C entry points and the static
//! [`FUNCTION_LIST`] vtable.
//!
//! Every one of the 68 v2.40 functions has a slot in
//! [`FUNCTION_LIST`]; the implemented subset (initialise, slot /
//! token enumeration, session and login lifecycle, object find /
//! attribute read, local PIN1 change and single-part sign) does real work, and the
//! remainder return [`crate::ck::CKR_FUNCTION_NOT_SUPPORTED`]. Only
//! [`c_get_function_list`] is re-exported under the C name
//! `C_GetFunctionList` (see `crate::lib`); callers reach every other
//! function through this vtable.
//!
//! Pointer discipline: each `unsafe extern "C"` entry validates its
//! caller-supplied pointers, then delegates the real logic to small
//! safe helpers so the FFI surface stays thin and auditable.

mod abi;
mod lifecycle;
mod mechanism;
mod objects;
mod sessions;
mod sign;
mod slots;
mod stubs;
mod verify;

pub use abi::catch_ffi_panic;
pub use lifecycle::{c_get_function_list, retire_local_slot};

#[cfg(test)]
use crate::state::PIN1_MIN_DIGITS;
#[cfg(test)]
use crate::token::KeyGate;
#[cfg(test)]
use abi::{PIN_READ_LIMIT, caller_pin, padded_field};
#[cfg(test)]
use lifecycle::c_get_info;
#[cfg(test)]
pub(crate) use objects::FindAttribute;
#[cfg(test)]
use objects::describe_template;
#[cfg(test)]
use sign::c_sign;
#[cfg(test)]
pub(crate) use slots::token_info_value;
#[cfg(test)]
use slots::{TOKEN_LABEL_IDENTIFY, TOKEN_LABEL_PHONE, TOKEN_MODEL_ESTONIAN, user_pin_status_flags};

use crate::ck::CkFunctionList;
use abi::CRYPTOKI_VERSION;
use lifecycle::{c_finalize, c_get_info as vtable_get_info, c_initialize, c_wait_for_slot_event};
use objects::{c_find_objects, c_find_objects_final, c_find_objects_init, c_get_attribute_value};
use sessions::{
    c_close_all_sessions, c_close_session, c_get_session_info, c_login, c_logout, c_open_session,
};
use sign::{c_set_pin, c_sign as vtable_sign, c_sign_init};
use slots::{
    c_get_mechanism_info, c_get_mechanism_list, c_get_slot_info, c_get_slot_list, c_get_token_info,
};
use stubs::{
    c_cancel_function, c_copy_object, c_create_object, c_decrypt, c_decrypt_digest_update,
    c_decrypt_final, c_decrypt_init, c_decrypt_update, c_decrypt_verify_update, c_derive_key,
    c_destroy_object, c_digest, c_digest_encrypt_update, c_digest_final, c_digest_init,
    c_digest_key, c_digest_update, c_encrypt, c_encrypt_final, c_encrypt_init, c_encrypt_update,
    c_generate_key, c_generate_key_pair, c_generate_random, c_get_function_status,
    c_get_object_size, c_get_operation_state, c_init_pin, c_init_token, c_seed_random,
    c_set_attribute_value, c_set_operation_state, c_sign_encrypt_update, c_sign_final,
    c_sign_recover, c_sign_recover_init, c_sign_update, c_unwrap_key, c_verify_final,
    c_verify_recover, c_verify_recover_init, c_verify_update, c_wrap_key,
};
use verify::{c_verify, c_verify_init};

/// The static PKCS#11 v2.40 vtable. Every slot is non-NULL as the
/// spec requires; the implemented functions do real work and the
/// stubs return [`CKR_FUNCTION_NOT_SUPPORTED`]. Field order matches
/// the canonical `pkcs11f.h` declaration order exactly.
pub static FUNCTION_LIST: CkFunctionList = CkFunctionList {
    version: CRYPTOKI_VERSION,
    C_Initialize: c_initialize,
    C_Finalize: c_finalize,
    C_GetInfo: vtable_get_info,
    C_GetFunctionList: c_get_function_list,
    C_GetSlotList: c_get_slot_list,
    C_GetSlotInfo: c_get_slot_info,
    C_GetTokenInfo: c_get_token_info,
    C_GetMechanismList: c_get_mechanism_list,
    C_GetMechanismInfo: c_get_mechanism_info,
    C_InitToken: c_init_token,
    C_InitPIN: c_init_pin,
    C_SetPIN: c_set_pin,
    C_OpenSession: c_open_session,
    C_CloseSession: c_close_session,
    C_CloseAllSessions: c_close_all_sessions,
    C_GetSessionInfo: c_get_session_info,
    C_GetOperationState: c_get_operation_state,
    C_SetOperationState: c_set_operation_state,
    C_Login: c_login,
    C_Logout: c_logout,
    C_CreateObject: c_create_object,
    C_CopyObject: c_copy_object,
    C_DestroyObject: c_destroy_object,
    C_GetObjectSize: c_get_object_size,
    C_GetAttributeValue: c_get_attribute_value,
    C_SetAttributeValue: c_set_attribute_value,
    C_FindObjectsInit: c_find_objects_init,
    C_FindObjects: c_find_objects,
    C_FindObjectsFinal: c_find_objects_final,
    C_EncryptInit: c_encrypt_init,
    C_Encrypt: c_encrypt,
    C_EncryptUpdate: c_encrypt_update,
    C_EncryptFinal: c_encrypt_final,
    C_DecryptInit: c_decrypt_init,
    C_Decrypt: c_decrypt,
    C_DecryptUpdate: c_decrypt_update,
    C_DecryptFinal: c_decrypt_final,
    C_DigestInit: c_digest_init,
    C_Digest: c_digest,
    C_DigestUpdate: c_digest_update,
    C_DigestKey: c_digest_key,
    C_DigestFinal: c_digest_final,
    C_SignInit: c_sign_init,
    C_Sign: vtable_sign,
    C_SignUpdate: c_sign_update,
    C_SignFinal: c_sign_final,
    C_SignRecoverInit: c_sign_recover_init,
    C_SignRecover: c_sign_recover,
    C_VerifyInit: c_verify_init,
    C_Verify: c_verify,
    C_VerifyUpdate: c_verify_update,
    C_VerifyFinal: c_verify_final,
    C_VerifyRecoverInit: c_verify_recover_init,
    C_VerifyRecover: c_verify_recover,
    C_DigestEncryptUpdate: c_digest_encrypt_update,
    C_DecryptDigestUpdate: c_decrypt_digest_update,
    C_SignEncryptUpdate: c_sign_encrypt_update,
    C_DecryptVerifyUpdate: c_decrypt_verify_update,
    C_GenerateKey: c_generate_key,
    C_GenerateKeyPair: c_generate_key_pair,
    C_WrapKey: c_wrap_key,
    C_UnwrapKey: c_unwrap_key,
    C_DeriveKey: c_derive_key,
    C_SeedRandom: c_seed_random,
    C_GenerateRandom: c_generate_random,
    C_GetFunctionStatus: c_get_function_status,
    C_CancelFunction: c_cancel_function,
    C_WaitForSlotEvent: c_wait_for_slot_event,
};

#[cfg(test)]
mod tests;
