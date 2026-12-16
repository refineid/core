// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Unsupported PKCS#11 v2.40 function stubs populating [`super::FUNCTION_LIST`].

use super::abi::catch_ffi_panic;
use crate::ck::{
    CKR_FUNCTION_NOT_PARALLEL, CKR_FUNCTION_NOT_SUPPORTED, CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_INDIGESTIBLE, CKR_RANDOM_SEED_NOT_SUPPORTED, CKR_TOKEN_WRITE_PROTECTED, CkAttributePtr,
    CkBytePtr, CkMechanismPtr, CkObjectHandle, CkObjectHandlePtr, CkRv, CkSessionHandle, CkSlotId,
    CkUlong, CkUlongPtr, CkUtf8CharPtr,
};

// ---- Unsupported-function stubs ----
//
// Each remaining v2.40 slot must be non-NULL; per spec an
// unimplemented function returns CKR_FUNCTION_NOT_SUPPORTED. The
// signatures mirror the vtable field types exactly.

/// `C_InitToken` stub: token init is out of scope. The FINEID card
/// is personalised by DVV and this token is write-protected, so the
/// specific v2.40 code is [`CKR_TOKEN_WRITE_PROTECTED`], not the
/// generic not-supported.
pub(super) unsafe extern "C" fn c_init_token(
    _slot: CkSlotId,
    _pin: CkUtf8CharPtr,
    _pin_len: CkUlong,
    _label: CkUtf8CharPtr,
) -> CkRv {
    catch_ffi_panic(|| CKR_TOKEN_WRITE_PROTECTED)
}

/// `C_InitPIN` stub: PIN management is out of scope.
pub(super) unsafe extern "C" fn c_init_pin(
    _session: CkSessionHandle,
    _pin: CkUtf8CharPtr,
    _pin_len: CkUlong,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_GetOperationState` stub: operation-state save/restore is out of
/// scope.
pub(super) unsafe extern "C" fn c_get_operation_state(
    _session: CkSessionHandle,
    _state: CkBytePtr,
    _state_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_SetOperationState` stub: operation-state save/restore is out of
/// scope.
pub(super) unsafe extern "C" fn c_set_operation_state(
    _session: CkSessionHandle,
    _state: CkBytePtr,
    _state_len: CkUlong,
    _encryption_key: CkObjectHandle,
    _authentication_key: CkObjectHandle,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_CreateObject` stub: this token is read-only.
pub(super) unsafe extern "C" fn c_create_object(
    _session: CkSessionHandle,
    _template: CkAttributePtr,
    _count: CkUlong,
    _object: CkObjectHandlePtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_CopyObject` stub: this token is read-only.
pub(super) unsafe extern "C" fn c_copy_object(
    _session: CkSessionHandle,
    _object: CkObjectHandle,
    _template: CkAttributePtr,
    _count: CkUlong,
    _new_object: CkObjectHandlePtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DestroyObject` stub: this token is read-only.
pub(super) unsafe extern "C" fn c_destroy_object(
    _session: CkSessionHandle,
    _object: CkObjectHandle,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_GetObjectSize` stub: not exposed by this module.
pub(super) unsafe extern "C" fn c_get_object_size(
    _session: CkSessionHandle,
    _object: CkObjectHandle,
    _size: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_SetAttributeValue` stub: this token is read-only.
pub(super) unsafe extern "C" fn c_set_attribute_value(
    _session: CkSessionHandle,
    _object: CkObjectHandle,
    _template: CkAttributePtr,
    _count: CkUlong,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_EncryptInit` stub: encryption is out of scope (sign-only).
pub(super) unsafe extern "C" fn c_encrypt_init(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
    _key: CkObjectHandle,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_Encrypt` stub: encryption is out of scope.
pub(super) unsafe extern "C" fn c_encrypt(
    _session: CkSessionHandle,
    _data: CkBytePtr,
    _data_len: CkUlong,
    _encrypted: CkBytePtr,
    _encrypted_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_EncryptUpdate` stub: encryption is out of scope.
pub(super) unsafe extern "C" fn c_encrypt_update(
    _session: CkSessionHandle,
    _part: CkBytePtr,
    _part_len: CkUlong,
    _encrypted: CkBytePtr,
    _encrypted_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_EncryptFinal` stub: encryption is out of scope.
pub(super) unsafe extern "C" fn c_encrypt_final(
    _session: CkSessionHandle,
    _encrypted: CkBytePtr,
    _encrypted_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DecryptInit` stub: decryption is out of scope.
pub(super) unsafe extern "C" fn c_decrypt_init(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
    _key: CkObjectHandle,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_Decrypt` stub: decryption is out of scope.
pub(super) unsafe extern "C" fn c_decrypt(
    _session: CkSessionHandle,
    _encrypted: CkBytePtr,
    _encrypted_len: CkUlong,
    _data: CkBytePtr,
    _data_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DecryptUpdate` stub: decryption is out of scope.
pub(super) unsafe extern "C" fn c_decrypt_update(
    _session: CkSessionHandle,
    _encrypted: CkBytePtr,
    _encrypted_len: CkUlong,
    _data: CkBytePtr,
    _data_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DecryptFinal` stub: decryption is out of scope.
pub(super) unsafe extern "C" fn c_decrypt_final(
    _session: CkSessionHandle,
    _data: CkBytePtr,
    _data_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DigestInit` stub: digesting is done off-card by the caller.
pub(super) unsafe extern "C" fn c_digest_init(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_Digest` stub: digesting is out of scope.
pub(super) unsafe extern "C" fn c_digest(
    _session: CkSessionHandle,
    _data: CkBytePtr,
    _data_len: CkUlong,
    _digest: CkBytePtr,
    _digest_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DigestUpdate` stub: digesting is out of scope.
pub(super) unsafe extern "C" fn c_digest_update(
    _session: CkSessionHandle,
    _part: CkBytePtr,
    _part_len: CkUlong,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DigestKey` stub: no key on this token can be digested, which
/// v2.40 names [`CKR_KEY_INDIGESTIBLE`].
pub(super) unsafe extern "C" fn c_digest_key(
    _session: CkSessionHandle,
    _key: CkObjectHandle,
) -> CkRv {
    catch_ffi_panic(|| CKR_KEY_INDIGESTIBLE)
}

/// `C_DigestFinal` stub: digesting is out of scope.
pub(super) unsafe extern "C" fn c_digest_final(
    _session: CkSessionHandle,
    _digest: CkBytePtr,
    _digest_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_SignUpdate` stub: only single-part `C_Sign` is supported; NSS
/// TLS client auth uses single-part signing.
pub(super) unsafe extern "C" fn c_sign_update(
    _session: CkSessionHandle,
    _part: CkBytePtr,
    _part_len: CkUlong,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_SignFinal` stub: only single-part `C_Sign` is supported.
pub(super) unsafe extern "C" fn c_sign_final(
    _session: CkSessionHandle,
    _signature: CkBytePtr,
    _signature_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_SignRecoverInit` stub: the FINEID auth key signs without
/// message recovery, so the specific code is
/// [`CKR_KEY_FUNCTION_NOT_PERMITTED`].
pub(super) unsafe extern "C" fn c_sign_recover_init(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
    _key: CkObjectHandle,
) -> CkRv {
    catch_ffi_panic(|| CKR_KEY_FUNCTION_NOT_PERMITTED)
}

/// `C_SignRecover` stub: sign-recover is out of scope.
pub(super) unsafe extern "C" fn c_sign_recover(
    _session: CkSessionHandle,
    _data: CkBytePtr,
    _data_len: CkUlong,
    _signature: CkBytePtr,
    _signature_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_VerifyUpdate` stub: verification is out of scope.
pub(super) unsafe extern "C" fn c_verify_update(
    _session: CkSessionHandle,
    _part: CkBytePtr,
    _part_len: CkUlong,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_VerifyFinal` stub: verification is out of scope.
pub(super) unsafe extern "C" fn c_verify_final(
    _session: CkSessionHandle,
    _signature: CkBytePtr,
    _signature_len: CkUlong,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_VerifyRecoverInit` stub: verify-recover is out of scope.
pub(super) unsafe extern "C" fn c_verify_recover_init(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
    _key: CkObjectHandle,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_VerifyRecover` stub: verify-recover is out of scope.
pub(super) unsafe extern "C" fn c_verify_recover(
    _session: CkSessionHandle,
    _signature: CkBytePtr,
    _signature_len: CkUlong,
    _data: CkBytePtr,
    _data_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DigestEncryptUpdate` stub: dual-function ops are out of scope.
pub(super) unsafe extern "C" fn c_digest_encrypt_update(
    _session: CkSessionHandle,
    _part: CkBytePtr,
    _part_len: CkUlong,
    _encrypted: CkBytePtr,
    _encrypted_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DecryptDigestUpdate` stub: dual-function ops are out of scope.
pub(super) unsafe extern "C" fn c_decrypt_digest_update(
    _session: CkSessionHandle,
    _encrypted: CkBytePtr,
    _encrypted_len: CkUlong,
    _part: CkBytePtr,
    _part_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_SignEncryptUpdate` stub: dual-function ops are out of scope.
pub(super) unsafe extern "C" fn c_sign_encrypt_update(
    _session: CkSessionHandle,
    _part: CkBytePtr,
    _part_len: CkUlong,
    _encrypted: CkBytePtr,
    _encrypted_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_DecryptVerifyUpdate` stub: dual-function ops are out of scope.
pub(super) unsafe extern "C" fn c_decrypt_verify_update(
    _session: CkSessionHandle,
    _encrypted: CkBytePtr,
    _encrypted_len: CkUlong,
    _part: CkBytePtr,
    _part_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_GenerateKey` stub: key generation is out of scope.
pub(super) unsafe extern "C" fn c_generate_key(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
    _template: CkAttributePtr,
    _count: CkUlong,
    _key: CkObjectHandlePtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_GenerateKeyPair` stub: key generation is out of scope.
pub(super) unsafe extern "C" fn c_generate_key_pair(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
    _public_template: CkAttributePtr,
    _public_count: CkUlong,
    _private_template: CkAttributePtr,
    _private_count: CkUlong,
    _public_key: CkObjectHandlePtr,
    _private_key: CkObjectHandlePtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_WrapKey` stub: key wrap is out of scope.
pub(super) unsafe extern "C" fn c_wrap_key(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
    _wrapping_key: CkObjectHandle,
    _key: CkObjectHandle,
    _wrapped: CkBytePtr,
    _wrapped_len: CkUlongPtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_UnwrapKey` stub: no key on this token can unwrap
/// ([`CKR_KEY_FUNCTION_NOT_PERMITTED`]; the token is also read-only
/// so the unwrapped key could never be stored).
pub(super) unsafe extern "C" fn c_unwrap_key(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
    _unwrapping_key: CkObjectHandle,
    _wrapped: CkBytePtr,
    _wrapped_len: CkUlong,
    _template: CkAttributePtr,
    _count: CkUlong,
    _key: CkObjectHandlePtr,
) -> CkRv {
    catch_ffi_panic(|| CKR_KEY_FUNCTION_NOT_PERMITTED)
}

/// `C_DeriveKey` stub: key derivation is out of scope.
pub(super) unsafe extern "C" fn c_derive_key(
    _session: CkSessionHandle,
    _mechanism: CkMechanismPtr,
    _base_key: CkObjectHandle,
    _template: CkAttributePtr,
    _count: CkUlong,
    _key: CkObjectHandlePtr,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_SeedRandom` stub: this token accepts no seed material, which
/// v2.40 names [`CKR_RANDOM_SEED_NOT_SUPPORTED`].
pub(super) unsafe extern "C" fn c_seed_random(
    _session: CkSessionHandle,
    _seed: CkBytePtr,
    _seed_len: CkUlong,
) -> CkRv {
    catch_ffi_panic(|| CKR_RANDOM_SEED_NOT_SUPPORTED)
}

/// `C_GenerateRandom` stub: RNG services are out of scope.
pub(super) unsafe extern "C" fn c_generate_random(
    _session: CkSessionHandle,
    _random: CkBytePtr,
    _random_len: CkUlong,
) -> CkRv {
    CKR_FUNCTION_NOT_SUPPORTED
}

/// `C_GetFunctionStatus` stub: legacy parallel-function call. v2.40
/// s11.16 mandates [`CKR_FUNCTION_NOT_PARALLEL`] as its return.
pub(super) unsafe extern "C" fn c_get_function_status(_session: CkSessionHandle) -> CkRv {
    CKR_FUNCTION_NOT_PARALLEL
}

/// `C_CancelFunction` stub: legacy parallel-function call. v2.40
/// s11.16 mandates [`CKR_FUNCTION_NOT_PARALLEL`] as its return.
pub(super) unsafe extern "C" fn c_cancel_function(_session: CkSessionHandle) -> CkRv {
    CKR_FUNCTION_NOT_PARALLEL
}
