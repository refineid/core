// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 v2.40 function-list dispatch vtable (`CK_FUNCTION_LIST`).

use super::types::{
    CkAttributePtr, CkBbool, CkBytePtr, CkFlags, CkFunctionListPtrPtr, CkInfoPtr,
    CkMechanismInfoPtr, CkMechanismPtr, CkMechanismType, CkMechanismTypePtr, CkNotify,
    CkObjectHandle, CkObjectHandlePtr, CkRv, CkSessionHandle, CkSessionHandlePtr, CkSessionInfoPtr,
    CkSlotId, CkSlotIdPtr, CkSlotInfoPtr, CkTokenInfoPtr, CkUlong, CkUlongPtr, CkUserType,
    CkUtf8CharPtr, CkVersion, CkVoidPtr,
};

/// One `extern "C"` cryptoki entry point returning a [`CkRv`], with
/// its argument list erased.
///
/// The [`CkFunctionList`] vtable is a
/// table of concrete signatures; this alias documents the shared
/// shape. Every stored pointer is non-NULL for the v2.40 full list.
pub type CkEntry = unsafe extern "C" fn() -> CkRv;

/// `CK_FUNCTION_LIST`: the v2.40 dispatch vtable.
///
/// Field order is the
/// canonical `pkcs11f.h` order and MUST NOT be reordered -- callers
/// index it positionally. Every slot is populated (spec 2.40 ships a
/// complete list); unimplemented entries point at stubs returning
/// [`CKR_FUNCTION_NOT_SUPPORTED`](crate::ck::CKR_FUNCTION_NOT_SUPPORTED).
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
#[expect(
    non_snake_case,
    reason = "field names mirror the exact C identifiers from pkcs11f.h so the vtable reads 1:1 against the spec and against every other PKCS#11 module."
)]
pub struct CkFunctionList {
    /// Interface version this vtable implements (`2.40`).
    pub version: CkVersion,
    /// `C_Initialize` slot.
    pub C_Initialize: unsafe extern "C" fn(CkVoidPtr) -> CkRv,
    /// `C_Finalize` slot.
    pub C_Finalize: unsafe extern "C" fn(CkVoidPtr) -> CkRv,
    /// `C_GetInfo` slot.
    pub C_GetInfo: unsafe extern "C" fn(CkInfoPtr) -> CkRv,
    /// `C_GetFunctionList` slot.
    pub C_GetFunctionList: unsafe extern "C" fn(CkFunctionListPtrPtr) -> CkRv,
    /// `C_GetSlotList` slot.
    pub C_GetSlotList: unsafe extern "C" fn(CkBbool, CkSlotIdPtr, CkUlongPtr) -> CkRv,
    /// `C_GetSlotInfo` slot.
    pub C_GetSlotInfo: unsafe extern "C" fn(CkSlotId, CkSlotInfoPtr) -> CkRv,
    /// `C_GetTokenInfo` slot.
    pub C_GetTokenInfo: unsafe extern "C" fn(CkSlotId, CkTokenInfoPtr) -> CkRv,
    /// `C_GetMechanismList` slot.
    pub C_GetMechanismList: unsafe extern "C" fn(CkSlotId, CkMechanismTypePtr, CkUlongPtr) -> CkRv,
    /// `C_GetMechanismInfo` slot.
    pub C_GetMechanismInfo:
        unsafe extern "C" fn(CkSlotId, CkMechanismType, CkMechanismInfoPtr) -> CkRv,
    /// `C_InitToken` slot (unsupported).
    pub C_InitToken: unsafe extern "C" fn(CkSlotId, CkUtf8CharPtr, CkUlong, CkUtf8CharPtr) -> CkRv,
    /// `C_InitPIN` slot (unsupported).
    pub C_InitPIN: unsafe extern "C" fn(CkSessionHandle, CkUtf8CharPtr, CkUlong) -> CkRv,
    /// `C_SetPIN` for eligible local PIN1 profiles.
    pub C_SetPIN: unsafe extern "C" fn(
        CkSessionHandle,
        CkUtf8CharPtr,
        CkUlong,
        CkUtf8CharPtr,
        CkUlong,
    ) -> CkRv,
    /// `C_OpenSession` slot.
    pub C_OpenSession:
        unsafe extern "C" fn(CkSlotId, CkFlags, CkVoidPtr, CkNotify, CkSessionHandlePtr) -> CkRv,
    /// `C_CloseSession` slot.
    pub C_CloseSession: unsafe extern "C" fn(CkSessionHandle) -> CkRv,
    /// `C_CloseAllSessions` slot.
    pub C_CloseAllSessions: unsafe extern "C" fn(CkSlotId) -> CkRv,
    /// `C_GetSessionInfo` slot.
    pub C_GetSessionInfo: unsafe extern "C" fn(CkSessionHandle, CkSessionInfoPtr) -> CkRv,
    /// `C_GetOperationState` slot (unsupported).
    pub C_GetOperationState: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_SetOperationState` slot (unsupported).
    pub C_SetOperationState: unsafe extern "C" fn(
        CkSessionHandle,
        CkBytePtr,
        CkUlong,
        CkObjectHandle,
        CkObjectHandle,
    ) -> CkRv,
    /// `C_Login` slot.
    pub C_Login: unsafe extern "C" fn(CkSessionHandle, CkUserType, CkUtf8CharPtr, CkUlong) -> CkRv,
    /// `C_Logout` slot.
    pub C_Logout: unsafe extern "C" fn(CkSessionHandle) -> CkRv,
    /// `C_CreateObject` slot (unsupported).
    pub C_CreateObject:
        unsafe extern "C" fn(CkSessionHandle, CkAttributePtr, CkUlong, CkObjectHandlePtr) -> CkRv,
    /// `C_CopyObject` slot (unsupported).
    pub C_CopyObject: unsafe extern "C" fn(
        CkSessionHandle,
        CkObjectHandle,
        CkAttributePtr,
        CkUlong,
        CkObjectHandlePtr,
    ) -> CkRv,
    /// `C_DestroyObject` slot (unsupported).
    pub C_DestroyObject: unsafe extern "C" fn(CkSessionHandle, CkObjectHandle) -> CkRv,
    /// `C_GetObjectSize` slot (unsupported).
    pub C_GetObjectSize: unsafe extern "C" fn(CkSessionHandle, CkObjectHandle, CkUlongPtr) -> CkRv,
    /// `C_GetAttributeValue` slot.
    pub C_GetAttributeValue:
        unsafe extern "C" fn(CkSessionHandle, CkObjectHandle, CkAttributePtr, CkUlong) -> CkRv,
    /// `C_SetAttributeValue` slot (unsupported).
    pub C_SetAttributeValue:
        unsafe extern "C" fn(CkSessionHandle, CkObjectHandle, CkAttributePtr, CkUlong) -> CkRv,
    /// `C_FindObjectsInit` slot.
    pub C_FindObjectsInit: unsafe extern "C" fn(CkSessionHandle, CkAttributePtr, CkUlong) -> CkRv,
    /// `C_FindObjects` slot.
    pub C_FindObjects:
        unsafe extern "C" fn(CkSessionHandle, CkObjectHandlePtr, CkUlong, CkUlongPtr) -> CkRv,
    /// `C_FindObjectsFinal` slot.
    pub C_FindObjectsFinal: unsafe extern "C" fn(CkSessionHandle) -> CkRv,
    /// `C_EncryptInit` slot (unsupported).
    pub C_EncryptInit:
        unsafe extern "C" fn(CkSessionHandle, CkMechanismPtr, CkObjectHandle) -> CkRv,
    /// `C_Encrypt` slot (unsupported).
    pub C_Encrypt:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_EncryptUpdate` slot (unsupported).
    pub C_EncryptUpdate:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_EncryptFinal` slot (unsupported).
    pub C_EncryptFinal: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_DecryptInit` slot (unsupported).
    pub C_DecryptInit:
        unsafe extern "C" fn(CkSessionHandle, CkMechanismPtr, CkObjectHandle) -> CkRv,
    /// `C_Decrypt` slot (unsupported).
    pub C_Decrypt:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_DecryptUpdate` slot (unsupported).
    pub C_DecryptUpdate:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_DecryptFinal` slot (unsupported).
    pub C_DecryptFinal: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_DigestInit` slot (unsupported).
    pub C_DigestInit: unsafe extern "C" fn(CkSessionHandle, CkMechanismPtr) -> CkRv,
    /// `C_Digest` slot (unsupported).
    pub C_Digest:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_DigestUpdate` slot (unsupported).
    pub C_DigestUpdate: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong) -> CkRv,
    /// `C_DigestKey` slot (unsupported).
    pub C_DigestKey: unsafe extern "C" fn(CkSessionHandle, CkObjectHandle) -> CkRv,
    /// `C_DigestFinal` slot (unsupported).
    pub C_DigestFinal: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_SignInit` slot.
    pub C_SignInit: unsafe extern "C" fn(CkSessionHandle, CkMechanismPtr, CkObjectHandle) -> CkRv,
    /// `C_Sign` slot.
    pub C_Sign:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_SignUpdate` slot (unsupported: single-part only).
    pub C_SignUpdate: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong) -> CkRv,
    /// `C_SignFinal` slot (unsupported: single-part only).
    pub C_SignFinal: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_SignRecoverInit` slot (unsupported).
    pub C_SignRecoverInit:
        unsafe extern "C" fn(CkSessionHandle, CkMechanismPtr, CkObjectHandle) -> CkRv,
    /// `C_SignRecover` slot (unsupported).
    pub C_SignRecover:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_VerifyInit` slot (unsupported).
    pub C_VerifyInit: unsafe extern "C" fn(CkSessionHandle, CkMechanismPtr, CkObjectHandle) -> CkRv,
    /// `C_Verify` slot (unsupported).
    pub C_Verify:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlong) -> CkRv,
    /// `C_VerifyUpdate` slot (unsupported).
    pub C_VerifyUpdate: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong) -> CkRv,
    /// `C_VerifyFinal` slot (unsupported).
    pub C_VerifyFinal: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong) -> CkRv,
    /// `C_VerifyRecoverInit` slot (unsupported).
    pub C_VerifyRecoverInit:
        unsafe extern "C" fn(CkSessionHandle, CkMechanismPtr, CkObjectHandle) -> CkRv,
    /// `C_VerifyRecover` slot (unsupported).
    pub C_VerifyRecover:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_DigestEncryptUpdate` slot (unsupported).
    pub C_DigestEncryptUpdate:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_DecryptDigestUpdate` slot (unsupported).
    pub C_DecryptDigestUpdate:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_SignEncryptUpdate` slot (unsupported).
    pub C_SignEncryptUpdate:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_DecryptVerifyUpdate` slot (unsupported).
    pub C_DecryptVerifyUpdate:
        unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong, CkBytePtr, CkUlongPtr) -> CkRv,
    /// `C_GenerateKey` slot (unsupported).
    pub C_GenerateKey: unsafe extern "C" fn(
        CkSessionHandle,
        CkMechanismPtr,
        CkAttributePtr,
        CkUlong,
        CkObjectHandlePtr,
    ) -> CkRv,
    /// `C_GenerateKeyPair` slot (unsupported).
    pub C_GenerateKeyPair: unsafe extern "C" fn(
        CkSessionHandle,
        CkMechanismPtr,
        CkAttributePtr,
        CkUlong,
        CkAttributePtr,
        CkUlong,
        CkObjectHandlePtr,
        CkObjectHandlePtr,
    ) -> CkRv,
    /// `C_WrapKey` slot (unsupported).
    pub C_WrapKey: unsafe extern "C" fn(
        CkSessionHandle,
        CkMechanismPtr,
        CkObjectHandle,
        CkObjectHandle,
        CkBytePtr,
        CkUlongPtr,
    ) -> CkRv,
    /// `C_UnwrapKey` slot (unsupported).
    pub C_UnwrapKey: unsafe extern "C" fn(
        CkSessionHandle,
        CkMechanismPtr,
        CkObjectHandle,
        CkBytePtr,
        CkUlong,
        CkAttributePtr,
        CkUlong,
        CkObjectHandlePtr,
    ) -> CkRv,
    /// `C_DeriveKey` slot (unsupported).
    pub C_DeriveKey: unsafe extern "C" fn(
        CkSessionHandle,
        CkMechanismPtr,
        CkObjectHandle,
        CkAttributePtr,
        CkUlong,
        CkObjectHandlePtr,
    ) -> CkRv,
    /// `C_SeedRandom` slot (unsupported).
    pub C_SeedRandom: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong) -> CkRv,
    /// `C_GenerateRandom` slot (unsupported).
    pub C_GenerateRandom: unsafe extern "C" fn(CkSessionHandle, CkBytePtr, CkUlong) -> CkRv,
    /// `C_GetFunctionStatus` slot (legacy; unsupported).
    pub C_GetFunctionStatus: unsafe extern "C" fn(CkSessionHandle) -> CkRv,
    /// `C_CancelFunction` slot (legacy; unsupported).
    pub C_CancelFunction: unsafe extern "C" fn(CkSessionHandle) -> CkRv,
    /// `C_WaitForSlotEvent` slot.
    pub C_WaitForSlotEvent: unsafe extern "C" fn(CkFlags, CkSlotIdPtr, CkVoidPtr) -> CkRv,
}
