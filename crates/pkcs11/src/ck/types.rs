// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 v2.40 scalar typedefs, pointer typedefs, and `#[repr(C)]`
//! data structures (`pkcs11t.h`).

use core::ffi::{c_ulong, c_void};

use super::function_list::CkFunctionList;

// ---- Scalar typedefs (pkcs11t.h "General data types") ----

// OASIS PKCS#11 v2.40 pkcs11t.h, CK_INFO, CK_SLOT_INFO and
// CK_TOKEN_INFO. These are ABI octet counts, including space padding.
const MANUFACTURER_ID_BYTES: usize = 32;
const LIBRARY_DESCRIPTION_BYTES: usize = 32;
const SLOT_DESCRIPTION_BYTES: usize = 64;
const LABEL_BYTES: usize = 32;
const MODEL_BYTES: usize = 16;
const SERIAL_NUMBER_BYTES: usize = 16;
const UTC_TIME_BYTES: usize = 16;

/// `CK_BYTE`: an unsigned 8-bit byte.
pub type CkByte = u8;
/// `CK_CHAR`: an 8-bit character (same width as [`CkByte`]).
pub type CkChar = CkByte;
/// `CK_UTF8CHAR`: a UTF-8 code unit (same width as [`CkByte`]).
pub type CkUtf8Char = CkByte;
/// `CK_BBOOL`: a boolean, [`CK_TRUE`](crate::ck::CK_TRUE) or
/// [`CK_FALSE`](crate::ck::CK_FALSE).
pub type CkBbool = CkByte;
/// `CK_ULONG`: the platform `unsigned long`. On Unix LP64 this is
/// 64-bit; the whole ABI keys off this width.
pub type CkUlong = c_ulong;
/// `CK_FLAGS`: a bit-field, always a [`CkUlong`].
pub type CkFlags = CkUlong;
/// `CK_RV`: a return value / status code, a [`CkUlong`].
pub type CkRv = CkUlong;
/// `CK_SLOT_ID`: a slot identifier, a [`CkUlong`].
pub type CkSlotId = CkUlong;
/// `CK_SESSION_HANDLE`: an open-session handle, a [`CkUlong`].
pub type CkSessionHandle = CkUlong;
/// `CK_OBJECT_HANDLE`: a token/session object handle, a [`CkUlong`].
pub type CkObjectHandle = CkUlong;
/// `CK_USER_TYPE`: the login user type, a [`CkUlong`].
pub type CkUserType = CkUlong;
/// `CK_STATE`: a session state, a [`CkUlong`].
pub type CkState = CkUlong;
/// `CK_ATTRIBUTE_TYPE`: an object attribute selector, a [`CkUlong`].
pub type CkAttributeType = CkUlong;
/// `CK_MECHANISM_TYPE`: a mechanism selector, a [`CkUlong`].
pub type CkMechanismType = CkUlong;

/// `CK_VOID_PTR`: an untyped pointer.
pub type CkVoidPtr = *mut c_void;
/// `CK_BYTE_PTR`: pointer to [`CkByte`] data.
pub type CkBytePtr = *mut CkByte;
/// `CK_ULONG_PTR`: pointer to a [`CkUlong`].
pub type CkUlongPtr = *mut CkUlong;
/// `CK_UTF8CHAR_PTR`: pointer to UTF-8 data.
pub type CkUtf8CharPtr = *mut CkUtf8Char;
/// `CK_SLOT_ID_PTR`: pointer to a [`CkSlotId`] (array).
pub type CkSlotIdPtr = *mut CkSlotId;
/// `CK_ATTRIBUTE_PTR`: pointer to a [`CkAttribute`] (template array).
pub type CkAttributePtr = *mut CkAttribute;
/// `CK_MECHANISM_PTR`: pointer to a [`CkMechanism`].
pub type CkMechanismPtr = *mut CkMechanism;
/// `CK_OBJECT_HANDLE_PTR`: pointer to a [`CkObjectHandle`] (array).
pub type CkObjectHandlePtr = *mut CkObjectHandle;
/// `CK_SESSION_HANDLE_PTR`: pointer to a [`CkSessionHandle`].
pub type CkSessionHandlePtr = *mut CkSessionHandle;
/// `CK_INFO_PTR`: pointer to a [`CkInfo`].
pub type CkInfoPtr = *mut CkInfo;
/// `CK_SLOT_INFO_PTR`: pointer to a [`CkSlotInfo`].
pub type CkSlotInfoPtr = *mut CkSlotInfo;
/// `CK_TOKEN_INFO_PTR`: pointer to a [`CkTokenInfo`].
pub type CkTokenInfoPtr = *mut CkTokenInfo;
/// `CK_SESSION_INFO_PTR`: pointer to a [`CkSessionInfo`].
pub type CkSessionInfoPtr = *mut CkSessionInfo;
/// `CK_MECHANISM_INFO_PTR`: pointer to a [`CkMechanismInfo`].
pub type CkMechanismInfoPtr = *mut CkMechanismInfo;
/// `CK_MECHANISM_TYPE_PTR`: pointer to a [`CkMechanismType`] (array).
pub type CkMechanismTypePtr = *mut CkMechanismType;
/// `CK_FUNCTION_LIST_PTR`: pointer to a [`CkFunctionList`].
pub type CkFunctionListPtr = *mut CkFunctionList;
/// `CK_FUNCTION_LIST_PTR_PTR`: out-pointer used by
/// `C_GetFunctionList` to hand back the module's static vtable.
pub type CkFunctionListPtrPtr = *mut CkFunctionListPtr;

/// `CK_NOTIFY`: the session event callback. Modelled as an untyped
/// pointer -- it is pointer-sized (ABI-identical to the real
/// function-pointer typedef) and this module never invokes it.
pub type CkNotify = CkVoidPtr;

// ---- Structures (pkcs11t.h). Unix default alignment, no packing. ----

/// `CK_VERSION`: a two-part version number (`major.minor`, where
/// `minor` counts hundredths).
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CkVersion {
    /// Integer part of the version.
    pub major: CkByte,
    /// Hundredths part of the version (e.g. `40` for `x.40`).
    pub minor: CkByte,
}

/// `CK_INFO`: general Cryptoki library information returned by
/// `C_GetInfo`.
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
pub struct CkInfo {
    /// Cryptoki interface version implemented.
    pub cryptoki_version: CkVersion,
    /// Library manufacturer, space-padded (not NUL-terminated).
    pub manufacturer_id: [CkUtf8Char; MANUFACTURER_ID_BYTES],
    /// Reserved; must be zero per spec.
    pub flags: CkFlags,
    /// Library description, space-padded.
    pub library_description: [CkUtf8Char; LIBRARY_DESCRIPTION_BYTES],
    /// Library implementation version.
    pub library_version: CkVersion,
}

/// `CK_SLOT_INFO`: information about a slot, returned by
/// `C_GetSlotInfo`.
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
pub struct CkSlotInfo {
    /// Slot description, space-padded.
    pub slot_description: [CkUtf8Char; SLOT_DESCRIPTION_BYTES],
    /// Slot manufacturer, space-padded.
    pub manufacturer_id: [CkUtf8Char; MANUFACTURER_ID_BYTES],
    /// Slot capability flags ([`CKF_TOKEN_PRESENT`](crate::ck::CKF_TOKEN_PRESENT) etc.).
    pub flags: CkFlags,
    /// Slot hardware version.
    pub hardware_version: CkVersion,
    /// Slot firmware version.
    pub firmware_version: CkVersion,
}

/// `CK_TOKEN_INFO`: information about a token, returned by
/// `C_GetTokenInfo`. All char arrays are space-padded, never
/// NUL-terminated.
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
pub struct CkTokenInfo {
    /// Token label, space-padded.
    pub label: [CkUtf8Char; LABEL_BYTES],
    /// Token manufacturer, space-padded.
    pub manufacturer_id: [CkUtf8Char; MANUFACTURER_ID_BYTES],
    /// Token model, space-padded.
    pub model: [CkUtf8Char; MODEL_BYTES],
    /// Token serial number, space-padded.
    pub serial_number: [CkChar; SERIAL_NUMBER_BYTES],
    /// Token capability flags ([`CKF_LOGIN_REQUIRED`](crate::ck::CKF_LOGIN_REQUIRED) etc.).
    pub flags: CkFlags,
    /// Maximum number of concurrently open sessions.
    pub ul_max_session_count: CkUlong,
    /// Sessions currently open.
    pub ul_session_count: CkUlong,
    /// Maximum number of concurrently open R/W sessions.
    pub ul_max_rw_session_count: CkUlong,
    /// R/W sessions currently open.
    pub ul_rw_session_count: CkUlong,
    /// Maximum PIN length in bytes.
    pub ul_max_pin_len: CkUlong,
    /// Minimum PIN length in bytes.
    pub ul_min_pin_len: CkUlong,
    /// Total public memory in bytes.
    pub ul_total_public_memory: CkUlong,
    /// Free public memory in bytes.
    pub ul_free_public_memory: CkUlong,
    /// Total private memory in bytes.
    pub ul_total_private_memory: CkUlong,
    /// Free private memory in bytes.
    pub ul_free_private_memory: CkUlong,
    /// Token hardware version.
    pub hardware_version: CkVersion,
    /// Token firmware version.
    pub firmware_version: CkVersion,
    /// Current token time, space-padded (unused here).
    pub utc_time: [CkChar; UTC_TIME_BYTES],
}

/// `CK_SESSION_INFO`: session information returned by
/// `C_GetSessionInfo`.
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
pub struct CkSessionInfo {
    /// Slot the session is bound to.
    pub slot_id: CkSlotId,
    /// Session state ([`CKS_RO_PUBLIC_SESSION`](crate::ck::CKS_RO_PUBLIC_SESSION) etc.).
    pub state: CkState,
    /// Session flags ([`CKF_SERIAL_SESSION`](crate::ck::CKF_SERIAL_SESSION) etc.).
    pub flags: CkFlags,
    /// Device-dependent error code; always zero here.
    pub ul_device_error: CkUlong,
}

/// `CK_MECHANISM_INFO`: capability limits of a mechanism, returned
/// by `C_GetMechanismInfo`.
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
pub struct CkMechanismInfo {
    /// Minimum key size the mechanism accepts.
    pub ul_min_key_size: CkUlong,
    /// Maximum key size the mechanism accepts.
    pub ul_max_key_size: CkUlong,
    /// Mechanism capability flags ([`CKF_SIGN`](crate::ck::CKF_SIGN) etc.).
    pub flags: CkFlags,
}

/// `CK_ATTRIBUTE`: one entry of an object attribute template.
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
pub struct CkAttribute {
    /// Which attribute this entry selects ([`CKA_CLASS`](crate::ck::CKA_CLASS) etc.).
    pub attr_type: CkAttributeType,
    /// Caller buffer (in) or value source; may be NULL for a
    /// length query.
    pub p_value: CkVoidPtr,
    /// Length in bytes of the buffer at `p_value` (in/out).
    pub ul_value_len: CkUlong,
}

/// CK_RSA_PKCS_PSS_PARAMS, PKCS#11 v2.40 Current Mechanisms §2.1.9.
/// Only the FFI adapter handles this untrusted native layout.
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
pub struct CkRsaPkcsPssParams {
    /// Digest mechanism.
    pub hash_alg: CkMechanismType,
    /// Mask generation function.
    pub mgf: CkUlong,
    /// Salt size in octets.
    pub salt_len: CkUlong,
}

/// CK_MECHANISM: a mechanism plus its optional parameters.
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
pub struct CkMechanism {
    /// Mechanism selector ([`CKM_RSA_PKCS`](crate::ck::CKM_RSA_PKCS) etc.).
    pub mechanism: CkMechanismType,
    /// Optional mechanism parameter block.
    pub p_parameter: CkVoidPtr,
    /// Length in bytes of the block at `p_parameter`.
    pub ul_parameter_len: CkUlong,
}

/// `CK_C_INITIALIZE_ARGS`: the argument block optionally passed to
/// `C_Initialize`.
///
/// The four mutex callbacks are pointer-sized and
/// unused by this module (we lock with a Rust mutex), so they are
/// typed as untyped pointers.
#[repr(C)]
#[cfg_attr(windows, repr(packed))]
#[derive(Debug, Clone, Copy)]
pub struct CkCInitializeArgs {
    /// Caller-supplied mutex-create callback (ignored).
    pub create_mutex: CkVoidPtr,
    /// Caller-supplied mutex-destroy callback (ignored).
    pub destroy_mutex: CkVoidPtr,
    /// Caller-supplied mutex-lock callback (ignored).
    pub lock_mutex: CkVoidPtr,
    /// Caller-supplied mutex-unlock callback (ignored).
    pub unlock_mutex: CkVoidPtr,
    /// Threading flags ([`CKF_OS_LOCKING_OK`](crate::ck::CKF_OS_LOCKING_OK) etc.).
    pub flags: CkFlags,
    /// Reserved; must be NULL.
    pub p_reserved: CkVoidPtr,
}
