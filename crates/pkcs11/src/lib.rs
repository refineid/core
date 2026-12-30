// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 v2.40 authentication and local PIN1 management for FINEID.
//!
//! Local FINEID organizational cards and two citizen profiles support
//! `C_SetPIN` by default. S4-1 v3.1 requires RSA and activation-code-as-PUK
//! issuance. S4-1 v4.0 requires P-384 and preset activation PIN issuance.
//! Estonian 2025 cards with the tested directory, P-384 key and standard
//! PIN1 parameters also support changes with the standard Windows build.
//! The `pin-change` feature opts additional local profiles into PIN1
//! changes. Paired phones remain write-protected. PIN2, recovery and
//! activation stay outside the browser module.
//!
//! Purpose: let Firefox / NSS (and later OpenSSL's pkcs11-provider,
//! via p11-kit) do client-certificate TLS authentication with a
//! Finnish FINEID card on Fedora Linux. The module exposes the card's
//! authentication certificate and private key, takes PIN1 through
//! `C_Login`, and signs TLS `CertificateVerify` digests on the card.
//!
//! A thin C-ABI adapter over the shared card-edge protocol in
//! `refineid-lib-core`; it does not reimplement FINEID mechanics.
//!
//! Card access mode. This module opens the reader directly over
//! PC/SC for the moment it takes to read the certificate or run a
//! signature, then drops it -- it never holds the card open across
//! PKCS#11 calls, so the desktop CLI can share the reader.
//!
//! A paired phone holding the card is a slot too, through the
//! [`remote::RemoteTokenSource`] a host installs: the token exists
//! while the host offers a certificate the phone confirmed on a
//! session, the phone verifies PIN 1 itself, and `C_Sign` hands the
//! phone one typed signature request.
//!
//! PIN1 custody (`Documentation/security/credential-custody.md`). PIN1 lives
//! only in a zeroizing [`pin::PinBytes`] in this process's memory, is
//! never logged or rendered, and is presented to the card for every
//! signature, since the card drops its PIN1 verification after each
//! one. It is held from the card's first acceptance with no idle
//! window ([`pin_cache::PinSafetyCache`]), and destroyed on a refused,
//! blocked or malformed answer, a retry counter below pristine,
//! another card, card removal, `C_Logout`, the last `C_CloseSession`,
//! and `C_Finalize`.
//!
//! Panics. Workspaces shipping the PKCS#11 cdylib build with
//! `panic = "unwind"`, and every non-stub `extern "C"` entry point
//! wraps its body in [`catch_ffi_panic`] (`std::panic::catch_unwind`),
//! mapping any caught panic to `CKR_GENERAL_ERROR` instead of aborting
//! the consuming host process (Firefox / NSS / p11-kit). If a panic
//! occurs while holding the module mutex, the resulting poisoned lock
//! also maps to `CKR_GENERAL_ERROR` on subsequent calls.

// This crate is unsafe FFI by construction: PKCS#11 is a C function
// table the caller (NSS / p11-kit) invokes through raw pointers.
// Workspace lints deny `unsafe_code` everywhere else; this cdylib
// is one of the few places that
// legitimately needs it. Every `unsafe` block stays explicit
// (`unsafe_op_in_unsafe_fn` denied below) with a `// SAFETY:` note.
#![expect(
    unsafe_code,
    reason = "PKCS#11 is a C ABI module -- extern \"C\" FFI over caller-provided pointers is the entire point"
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![expect(
    clippy::missing_const_for_fn,
    reason = "the PKCS#11 dispatch surface is 60-plus `extern \"C\"` entry points, which cannot be `const fn` in edition 2024; const-promotion of the handful of pure helpers is a per-site judgment, not a workspace gate (see the note by this lint in the root Cargo.toml)"
)]

extern crate alloc;

mod api;
pub mod ck;
mod diag;
pub mod pin;
pub mod pin_cache;
pub mod platform;
#[cfg(unix)]
mod privilege;
pub mod remote;
mod sign;
pub mod slot_kind;
mod state;
mod token;

#[cfg(feature = "export-entry-point")]
use crate::ck::{CkFunctionListPtrPtr, CkRv};

pub use crate::api::c_get_function_list as get_function_list;
/// The function-list entry point for a host that exports the
/// `C_GetFunctionList` symbol itself (feature `export-entry-point`
/// off). The host installs its [`remote::RemoteTokenSource`] first
/// and then forwards the call here.
pub use crate::api::catch_ffi_panic;
pub use crate::api::retire_local_slot;

/// Returns the static PKCS#11 function list (OASIS PKCS#11 v2.40 s5.6.4).
///
/// `C_GetFunctionList` is the sole symbol callers resolve by name. It returns
/// a pointer to the static function list vtable through which every
/// other function is reached. p11-kit / NSS load the shared object and call
/// this first.
///
/// # Safety
/// `list` must be a valid, writable location for one
/// `CK_FUNCTION_LIST_PTR`, per the PKCS#11 caller contract.
#[cfg(feature = "export-entry-point")]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn C_GetFunctionList(list: CkFunctionListPtrPtr) -> CkRv {
    // SAFETY: `list` validity is the caller's PKCS#11 contract;
    // `c_get_function_list` null-checks it before writing.
    unsafe { api::c_get_function_list(list) }
}
