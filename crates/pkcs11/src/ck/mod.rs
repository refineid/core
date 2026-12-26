// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Hand-written PKCS#11 v2.40 C ABI: the scalar typedefs, the
//! `#[repr(C)]` structures, the function-list vtable, and the named
//! constants this module needs.
//!
//! Everything here is transcribed from the OASIS "PKCS#11
//! Cryptographic Token Interface Base Specification Version 2.40"
//! (Plus Errata 01) and its companion header `pkcs11t.h`. We do not
//! depend on a `-sys` binding crate (supply-chain gate); the layout
//! is the Unix default-alignment `pkcs11.h` -- there are no packing
//! pragmas on Unix, so plain `#[repr(C)]` is byte-compatible with
//! every consumer (`NSS`, `p11-kit`, `pkcs11-provider`).
//!
//! The NSS vendor-defined trust vocabulary in `objects` is transcribed
//! the same way from NSS's `lib/util/pkcs11n.h`.
//!
//! Per house rule "no naked hex", every hex value in this module is a
//! named constant carrying its spec origin in a doc comment.

// `ck` is the crate's transcription of the PKCS#11 v2.40 constant
// namespace and C ABI. It intentionally defines the full set of
// return values, flags, and sentinels from the specification, not
// only the subset the current entry points reference, so the header
// stays a faithful, stable reference and later functions need not
// re-derive spec values (risking a naked-hex or transcription slip).

mod constants;
mod function_list;
mod objects;
mod types;

pub use self::constants::{
    CK_EFFECTIVELY_INFINITE, CK_FALSE, CK_INVALID_HANDLE, CK_TRUE, CK_UNAVAILABLE_INFORMATION,
    CKF_DONT_BLOCK, CKF_EC_F_P, CKF_EC_NAMEDCURVE, CKF_EC_UNCOMPRESS, CKF_HW, CKF_HW_SLOT,
    CKF_LIBRARY_CANT_CREATE_OS_THREADS, CKF_LOGIN_REQUIRED, CKF_OS_LOCKING_OK,
    CKF_PROTECTED_AUTHENTICATION_PATH, CKF_REMOVABLE_DEVICE, CKF_RW_SESSION, CKF_SERIAL_SESSION,
    CKF_SIGN, CKF_TOKEN_INITIALIZED, CKF_TOKEN_PRESENT, CKF_USER_PIN_COUNT_LOW,
    CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_INITIALIZED, CKF_USER_PIN_LOCKED, CKF_VERIFY,
    CKF_WRITE_PROTECTED, CKG_MGF1_SHA256, CKM_ECDSA, CKM_RSA_PKCS, CKM_RSA_PKCS_PSS, CKM_SHA256,
    CKR_ARGUMENTS_BAD, CKR_ATTRIBUTE_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID, CKR_BUFFER_TOO_SMALL, CKR_CANCEL,
    CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE, CKR_DEVICE_ERROR, CKR_DEVICE_REMOVED, CKR_FUNCTION_CANCELED,
    CKR_FUNCTION_FAILED, CKR_FUNCTION_NOT_PARALLEL, CKR_FUNCTION_NOT_SUPPORTED, CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY, CKR_KEY_FUNCTION_NOT_PERMITTED, CKR_KEY_HANDLE_INVALID, CKR_KEY_INDIGESTIBLE,
    CKR_KEY_TYPE_INCONSISTENT, CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID,
    CKR_NEED_TO_CREATE_THREADS, CKR_NO_EVENT, CKR_OBJECT_HANDLE_INVALID, CKR_OK,
    CKR_OPERATION_ACTIVE, CKR_OPERATION_NOT_INITIALIZED, CKR_PIN_EXPIRED, CKR_PIN_INCORRECT,
    CKR_PIN_INVALID, CKR_PIN_LEN_RANGE, CKR_PIN_LOCKED, CKR_RANDOM_SEED_NOT_SUPPORTED,
    CKR_SESSION_CLOSED, CKR_SESSION_COUNT, CKR_SESSION_HANDLE_INVALID,
    CKR_SESSION_PARALLEL_NOT_SUPPORTED, CKR_SESSION_READ_ONLY, CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE, CKR_SLOT_ID_INVALID, CKR_TOKEN_NOT_PRESENT, CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_ALREADY_LOGGED_IN, CKR_USER_NOT_LOGGED_IN, CKR_USER_PIN_NOT_INITIALIZED,
    CKR_USER_TYPE_INVALID, CKS_RO_PUBLIC_SESSION, CKS_RO_USER_FUNCTIONS, CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS, CKU_SO, CKU_USER,
};
pub use self::function_list::{CkEntry, CkFunctionList};
pub use self::objects::{
    CK_CERTIFICATE_CATEGORY_AUTHORITY, CK_CERTIFICATE_CATEGORY_TOKEN_USER, CKA_ALWAYS_AUTHENTICATE,
    CKA_ALWAYS_SENSITIVE, CKA_CERTIFICATE_CATEGORY, CKA_CERTIFICATE_TYPE, CKA_CLASS, CKA_DECRYPT,
    CKA_DERIVE, CKA_EC_PARAMS, CKA_EC_POINT, CKA_ENCRYPT, CKA_EXTRACTABLE, CKA_ID, CKA_ISSUER,
    CKA_KEY_TYPE, CKA_LABEL, CKA_LOCAL, CKA_MODIFIABLE, CKA_MODULUS, CKA_MODULUS_BITS,
    CKA_NEVER_EXTRACTABLE, CKA_NSS, CKA_NSS_CERT_MD5_HASH, CKA_NSS_CERT_SHA1_HASH,
    CKA_NSS_TRUST_BASE, CKA_NSS_TRUST_CLIENT_AUTH, CKA_NSS_TRUST_CODE_SIGNING,
    CKA_NSS_TRUST_EMAIL_PROTECTION, CKA_NSS_TRUST_SERVER_AUTH, CKA_NSS_TRUST_STEP_UP_APPROVED,
    CKA_PRIVATE, CKA_PROFILE_ID, CKA_PUBLIC_EXPONENT, CKA_SENSITIVE, CKA_SERIAL_NUMBER, CKA_SIGN,
    CKA_SIGN_RECOVER, CKA_SUBJECT, CKA_TOKEN, CKA_TRUSTED, CKA_UNWRAP, CKA_VALUE,
    CKA_VENDOR_DEFINED, CKA_VERIFY, CKA_VERIFY_RECOVER, CKA_WRAP, CKC_X_509, CKK_EC, CKK_RSA,
    CKO_CERTIFICATE, CKO_NSS, CKO_NSS_TRUST, CKO_PRIVATE_KEY, CKO_PROFILE, CKO_PUBLIC_KEY,
    CKO_VENDOR_DEFINED, CKP_AUTHENTICATION_TOKEN, CKP_PUBLIC_CERTIFICATES_TOKEN, CKT_NSS,
    CKT_NSS_MUST_VERIFY_TRUST, CKT_NSS_NOT_TRUSTED, CKT_NSS_TRUST_UNKNOWN, CKT_NSS_TRUSTED,
    CKT_NSS_TRUSTED_DELEGATOR, CKT_NSS_VALID_DELEGATOR, CKT_VENDOR_DEFINED, CkProfileId, CkTrust,
    NSSCK_VENDOR_NSS,
};
pub use self::types::{
    CkAttribute, CkAttributePtr, CkAttributeType, CkBbool, CkByte, CkBytePtr, CkCInitializeArgs,
    CkChar, CkFlags, CkFunctionListPtr, CkFunctionListPtrPtr, CkInfo, CkInfoPtr, CkMechanism,
    CkMechanismInfo, CkMechanismInfoPtr, CkMechanismPtr, CkMechanismType, CkMechanismTypePtr,
    CkNotify, CkObjectHandle, CkObjectHandlePtr, CkRsaPkcsPssParams, CkRv, CkSessionHandle,
    CkSessionHandlePtr, CkSessionInfo, CkSessionInfoPtr, CkSlotId, CkSlotIdPtr, CkSlotInfo,
    CkSlotInfoPtr, CkState, CkTokenInfo, CkTokenInfoPtr, CkUlong, CkUlongPtr, CkUserType,
    CkUtf8Char, CkUtf8CharPtr, CkVersion, CkVoidPtr,
};
