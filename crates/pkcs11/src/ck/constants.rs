// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 v2.40 booleans, sentinels, return values (`CKR_*`),
//! mechanisms (`CKM_*`), user/session states (`CKU_*`, `CKS_*`), and
//! flag bits (`CKF_*`).

use super::types::{CkBbool, CkFlags, CkMechanismType, CkRv, CkState, CkUlong, CkUserType};

// ---- Boolean + sentinel constants ----

/// `CK_TRUE` (pkcs11t.h): the true value of a [`CkBbool`].
pub const CK_TRUE: CkBbool = 0x01;
/// `CK_FALSE` (pkcs11t.h): the false value of a [`CkBbool`].
pub const CK_FALSE: CkBbool = 0x00;
/// `CK_UNAVAILABLE_INFORMATION` (pkcs11t.h): `(~0UL)`, written into
/// `ulValueLen` when an attribute value cannot be revealed.
pub const CK_UNAVAILABLE_INFORMATION: CkUlong = CkUlong::MAX;
/// `CK_EFFECTIVELY_INFINITE` (pkcs11t.h): `0`, reported for an
/// unbounded token counter (e.g. max session count).
pub const CK_EFFECTIVELY_INFINITE: CkUlong = 0;
/// `CK_INVALID_HANDLE` (pkcs11t.h): `0`, the never-valid session /
/// object handle.
pub const CK_INVALID_HANDLE: CkUlong = 0;

// ---- Return values (CKR_*, pkcs11t.h) ----

/// `CKR_OK`: the call succeeded.
pub const CKR_OK: CkRv = 0x0000_0000;
/// `CKR_CANCEL`: the call was cancelled.
pub const CKR_CANCEL: CkRv = 0x0000_0001;
/// `CKR_HOST_MEMORY`: host out of memory.
pub const CKR_HOST_MEMORY: CkRv = 0x0000_0002;
/// `CKR_SLOT_ID_INVALID`: the slot id is not valid.
pub const CKR_SLOT_ID_INVALID: CkRv = 0x0000_0003;
/// `CKR_GENERAL_ERROR`: an unrecoverable error occurred.
pub const CKR_GENERAL_ERROR: CkRv = 0x0000_0005;
/// `CKR_FUNCTION_FAILED`: the function failed.
pub const CKR_FUNCTION_FAILED: CkRv = 0x0000_0006;
/// `CKR_ARGUMENTS_BAD`: bad arguments were supplied.
pub const CKR_ARGUMENTS_BAD: CkRv = 0x0000_0007;
/// `CKR_NO_EVENT`: no slot event pending (`C_WaitForSlotEvent`).
pub const CKR_NO_EVENT: CkRv = 0x0000_0008;
/// `CKR_NEED_TO_CREATE_THREADS`: `C_Initialize` was called with
/// [`CKF_LIBRARY_CANT_CREATE_OS_THREADS`] but the module requires OS
/// threads to operate (OASIS PKCS#11 v2.40 s5.4).
pub const CKR_NEED_TO_CREATE_THREADS: CkRv = 0x0000_0009;
/// `CKR_ATTRIBUTE_SENSITIVE`: attribute value is sensitive.
pub const CKR_ATTRIBUTE_SENSITIVE: CkRv = 0x0000_0011;
/// `CKR_ATTRIBUTE_TYPE_INVALID`: object lacks the attribute type.
pub const CKR_ATTRIBUTE_TYPE_INVALID: CkRv = 0x0000_0012;
/// `CKR_ATTRIBUTE_VALUE_INVALID`: attribute value is invalid.
pub const CKR_ATTRIBUTE_VALUE_INVALID: CkRv = 0x0000_0013;
/// `CKR_DATA_INVALID`: input data is invalid.
pub const CKR_DATA_INVALID: CkRv = 0x0000_0020;
/// `CKR_DATA_LEN_RANGE`: input data length is out of range.
pub const CKR_DATA_LEN_RANGE: CkRv = 0x0000_0021;
/// `CKR_DEVICE_ERROR`: the token or reader errored.
pub const CKR_DEVICE_ERROR: CkRv = 0x0000_0030;
/// `CKR_DEVICE_REMOVED`: the token was removed mid-operation.
pub const CKR_DEVICE_REMOVED: CkRv = 0x0000_0032;
/// `CKR_FUNCTION_CANCELED`: the function was cancelled mid-execution,
/// here by the holder on the phone or by the request's own expiry.
pub const CKR_FUNCTION_CANCELED: CkRv = 0x0000_0050;
/// `CKR_FUNCTION_NOT_SUPPORTED`: the function is not implemented.
pub const CKR_FUNCTION_NOT_SUPPORTED: CkRv = 0x0000_0054;
/// `CKR_FUNCTION_NOT_PARALLEL`: v2.40 s11.16 return for the legacy
/// parallel-execution calls `C_GetFunctionStatus` / `C_CancelFunction`
/// (the spec mandates this exact value for both).
pub const CKR_FUNCTION_NOT_PARALLEL: CkRv = 0x0000_0055;
/// `CKR_KEY_HANDLE_INVALID`: the key handle is not valid.
pub const CKR_KEY_HANDLE_INVALID: CkRv = 0x0000_0060;
/// `CKR_OBJECT_HANDLE_INVALID`: the object handle is not valid.
pub const CKR_OBJECT_HANDLE_INVALID: CkRv = 0x0000_0082;
/// `CKR_KEY_TYPE_INCONSISTENT`: key type does not match mechanism.
pub const CKR_KEY_TYPE_INCONSISTENT: CkRv = 0x0000_0063;
/// `CKR_KEY_INDIGESTIBLE`: the key cannot be digested (`C_DigestKey`).
pub const CKR_KEY_INDIGESTIBLE: CkRv = 0x0000_0067;
/// `CKR_KEY_FUNCTION_NOT_PERMITTED`: key cannot perform the op.
pub const CKR_KEY_FUNCTION_NOT_PERMITTED: CkRv = 0x0000_0068;
/// `CKR_MECHANISM_INVALID`: the mechanism is not valid.
pub const CKR_MECHANISM_INVALID: CkRv = 0x0000_0070;
/// `CKR_MECHANISM_PARAM_INVALID`: the mechanism parameter is bad.
pub const CKR_MECHANISM_PARAM_INVALID: CkRv = 0x0000_0071;
/// `CKR_OPERATION_ACTIVE`: an operation is already active.
pub const CKR_OPERATION_ACTIVE: CkRv = 0x0000_0090;
/// `CKR_OPERATION_NOT_INITIALIZED`: no operation is active.
pub const CKR_OPERATION_NOT_INITIALIZED: CkRv = 0x0000_0091;
/// `CKR_PIN_INCORRECT`: the supplied PIN is incorrect.
pub const CKR_PIN_INCORRECT: CkRv = 0x0000_00A0;
/// `CKR_PIN_INVALID`: the supplied PIN has invalid characters.
pub const CKR_PIN_INVALID: CkRv = 0x0000_00A1;
/// `CKR_PIN_LEN_RANGE`: the supplied PIN length is out of range.
pub const CKR_PIN_LEN_RANGE: CkRv = 0x0000_00A2;
/// `CKR_PIN_EXPIRED`: the PIN has expired and must be changed before use.
pub const CKR_PIN_EXPIRED: CkRv = 0x0000_00A3;
/// `CKR_PIN_LOCKED`: the PIN is locked (retry counter exhausted).
pub const CKR_PIN_LOCKED: CkRv = 0x0000_00A4;
/// `CKR_SESSION_CLOSED`: the session was closed mid-operation.
pub const CKR_SESSION_CLOSED: CkRv = 0x0000_00B0;
/// `CKR_SESSION_COUNT`: too many sessions open.
pub const CKR_SESSION_COUNT: CkRv = 0x0000_00B1;
/// `CKR_SESSION_HANDLE_INVALID`: the session handle is not valid.
pub const CKR_SESSION_HANDLE_INVALID: CkRv = 0x0000_00B3;
/// `CKR_SESSION_PARALLEL_NOT_SUPPORTED`: parallel sessions are not
/// supported; the caller omitted [`CKF_SERIAL_SESSION`].
pub const CKR_SESSION_PARALLEL_NOT_SUPPORTED: CkRv = 0x0000_00B4;
/// `CKR_SESSION_READ_ONLY`: the session is read-only.
pub const CKR_SESSION_READ_ONLY: CkRv = 0x0000_00B5;
/// `CKR_SIGNATURE_INVALID`: the signature is invalid.
pub const CKR_SIGNATURE_INVALID: CkRv = 0x0000_00C0;
/// `CKR_SIGNATURE_LEN_RANGE`: the signature length is wrong for
/// the mechanism/key.
pub const CKR_SIGNATURE_LEN_RANGE: CkRv = 0x0000_00C1;
/// `CKR_TOKEN_NOT_PRESENT`: no token is present in the slot.
pub const CKR_TOKEN_NOT_PRESENT: CkRv = 0x0000_00E0;
/// `CKR_TOKEN_WRITE_PROTECTED`: the operation needs a writable token
/// but the token is write-protected (`C_InitToken` here).
pub const CKR_TOKEN_WRITE_PROTECTED: CkRv = 0x0000_00E2;
/// `CKR_USER_ALREADY_LOGGED_IN`: a user is already logged in.
pub const CKR_USER_ALREADY_LOGGED_IN: CkRv = 0x0000_0100;
/// `CKR_USER_NOT_LOGGED_IN`: no user is logged in.
pub const CKR_USER_NOT_LOGGED_IN: CkRv = 0x0000_0101;
/// `CKR_USER_PIN_NOT_INITIALIZED`: the user PIN is not set.
pub const CKR_USER_PIN_NOT_INITIALIZED: CkRv = 0x0000_0102;
/// `CKR_USER_TYPE_INVALID`: the requested user type is not valid.
pub const CKR_USER_TYPE_INVALID: CkRv = 0x0000_0103;
/// `CKR_RANDOM_SEED_NOT_SUPPORTED`: the token's RNG accepts no
/// caller-supplied seed material (`C_SeedRandom`).
pub const CKR_RANDOM_SEED_NOT_SUPPORTED: CkRv = 0x0000_0120;
/// `CKR_BUFFER_TOO_SMALL`: the caller buffer is too small.
pub const CKR_BUFFER_TOO_SMALL: CkRv = 0x0000_0150;
/// `CKR_CRYPTOKI_NOT_INITIALIZED`: `C_Initialize` was not called.
pub const CKR_CRYPTOKI_NOT_INITIALIZED: CkRv = 0x0000_0190;
/// `CKR_CRYPTOKI_ALREADY_INITIALIZED`: `C_Initialize` already ran.
pub const CKR_CRYPTOKI_ALREADY_INITIALIZED: CkRv = 0x0000_0191;

// ---- Mechanism types (CKM_*) ----

/// `CKM_RSA_PKCS`: RSA PKCS#1 v1.5 sign/verify/encrypt.
pub const CKM_RSA_PKCS: CkMechanismType = 0x0000_0001;
/// Raw RSASSA-PSS, OASIS PKCS#11 v2.40 pkcs11t.h.
pub const CKM_RSA_PKCS_PSS: CkMechanismType = 0x0000_000d;
/// SHA-256 hash identifier in CK_RSA_PKCS_PSS_PARAMS (pkcs11t.h).
pub const CKM_SHA256: CkMechanismType = 0x0000_0250;
/// MGF1 with SHA-256, CK_RSA_PKCS_MGF_TYPE (pkcs11t.h).
pub const CKG_MGF1_SHA256: CkUlong = 0x0000_0002;
/// CKM_ECDSA: raw ECDSA over a pre-computed digest.
pub const CKM_ECDSA: CkMechanismType = 0x0000_1041;

// ---- User + session state ----

/// `CKU_SO`: the security-officer user type (rejected here).
pub const CKU_SO: CkUserType = 0x0000_0000;
/// `CKU_USER`: the normal-user user type.
pub const CKU_USER: CkUserType = 0x0000_0001;
/// `CKS_RO_PUBLIC_SESSION`: read-only, no user logged in.
pub const CKS_RO_PUBLIC_SESSION: CkState = 0x0000_0000;
/// `CKS_RO_USER_FUNCTIONS`: read-only, normal user logged in.
pub const CKS_RO_USER_FUNCTIONS: CkState = 0x0000_0001;
/// `CKS_RW_PUBLIC_SESSION`: read/write, no user logged in.
pub const CKS_RW_PUBLIC_SESSION: CkState = 0x0000_0002;
/// `CKS_RW_USER_FUNCTIONS`: read/write, normal user logged in.
pub const CKS_RW_USER_FUNCTIONS: CkState = 0x0000_0003;

// ---- Flag bits (CKF_*) ----

/// `CKF_TOKEN_PRESENT`: a token is present in the slot.
pub const CKF_TOKEN_PRESENT: CkFlags = 0x0000_0001;
/// `CKF_REMOVABLE_DEVICE`: the reader accepts removable tokens.
pub const CKF_REMOVABLE_DEVICE: CkFlags = 0x0000_0002;
/// `CKF_HW_SLOT`: the slot is a hardware slot.
pub const CKF_HW_SLOT: CkFlags = 0x0000_0004;
/// `CKF_WRITE_PROTECTED`: the token is write-protected.
pub const CKF_WRITE_PROTECTED: CkFlags = 0x0000_0002;
/// `CKF_LOGIN_REQUIRED`: login is required before private ops.
pub const CKF_LOGIN_REQUIRED: CkFlags = 0x0000_0004;
/// `CKF_USER_PIN_INITIALIZED`: the user PIN is initialised.
pub const CKF_USER_PIN_INITIALIZED: CkFlags = 0x0000_0008;
/// `CKF_PROTECTED_AUTHENTICATION_PATH`: authentication happens on-device; no PIN prompt on host.
pub const CKF_PROTECTED_AUTHENTICATION_PATH: CkFlags = 0x0000_0100;
/// `CKF_USER_PIN_COUNT_LOW`: at least one user-PIN attempt has failed.
pub const CKF_USER_PIN_COUNT_LOW: CkFlags = 0x0001_0000;
/// `CKF_USER_PIN_FINAL_TRY`: one wrong user-PIN attempt will lock it.
pub const CKF_USER_PIN_FINAL_TRY: CkFlags = 0x0002_0000;
/// `CKF_USER_PIN_LOCKED`: user login is not possible until PIN recovery.
pub const CKF_USER_PIN_LOCKED: CkFlags = 0x0004_0000;
/// `CKF_TOKEN_INITIALIZED`: the token is initialised.
pub const CKF_TOKEN_INITIALIZED: CkFlags = 0x0000_0400;
/// `CKF_RW_SESSION`: the session is read/write.
pub const CKF_RW_SESSION: CkFlags = 0x0000_0002;
/// `CKF_SERIAL_SESSION`: the session is serial (always set).
pub const CKF_SERIAL_SESSION: CkFlags = 0x0000_0004;
/// `CKF_HW`: the mechanism is performed by hardware.
pub const CKF_HW: CkFlags = 0x0000_0001;
/// `CKF_SIGN`: the mechanism can sign.
pub const CKF_SIGN: CkFlags = 0x0000_0800;
/// Single-part verification (PKCS#11 v2.40 pkcs11t.h).
pub const CKF_VERIFY: CkFlags = 0x0000_2000;
/// `CKF_EC_F_P`: the EC mechanism supports prime-field curves
/// (v2.40 s11.7; secp384r1 is `F_p`).
pub const CKF_EC_F_P: CkFlags = 0x0010_0000;
/// `CKF_EC_NAMEDCURVE`: the EC mechanism accepts named-curve
/// [`CKA_EC_PARAMS`](crate::ck::CKA_EC_PARAMS) (the only form this module emits).
pub const CKF_EC_NAMEDCURVE: CkFlags = 0x0080_0000;
/// `CKF_EC_UNCOMPRESS`: the EC mechanism handles uncompressed
/// points (the SEC1 form in [`CKA_EC_POINT`](crate::ck::CKA_EC_POINT) here).
pub const CKF_EC_UNCOMPRESS: CkFlags = 0x0100_0000;
/// `CKF_OS_LOCKING_OK`: the caller permits OS-native locking.
pub const CKF_OS_LOCKING_OK: CkFlags = 0x0000_0002;
/// `CKF_LIBRARY_CANT_CREATE_OS_THREADS`: the caller forbids the
/// library from spawning OS threads (we never do).
pub const CKF_LIBRARY_CANT_CREATE_OS_THREADS: CkFlags = 0x0000_0001;
/// `CKF_DONT_BLOCK`: `C_WaitForSlotEvent` must not block.
pub const CKF_DONT_BLOCK: CkFlags = 0x0000_0001;
