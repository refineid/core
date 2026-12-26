// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared FFI boundary helpers: version constants, pointer-safe byte
//! delivery, module lock/fork-reset discipline, and panic trapping.

use core::ptr;

use crate::ck::{
    CKR_BUFFER_TOO_SMALL, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_GENERAL_ERROR, CKR_OK, CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE, CkBytePtr, CkRv, CkSessionHandle, CkSlotId, CkSlotIdPtr, CkUlong,
    CkUlongPtr, CkUtf8Char, CkUtf8CharPtr, CkVersion,
};
use crate::pin::{PinBytes, PinRoleError};
use crate::remote::Patience;
use crate::sign::RSA3072_MODULUS_BITS;
use crate::slot_kind::SlotKind;
use crate::state::{MODULE, ModuleState, Session};

/// Cryptoki interface version this module implements (`2.40`, OASIS
/// PKCS#11 v2.40). Reported in [`CkInfo::cryptoki_version`] and the
/// vtable version.
///
/// The token's `CKO_PROFILE` object (a v3.0 object class) needs no
/// higher version: NSS reads the profile objects of every token it
/// initialises, whatever version the module reports
/// (`lib/pk11wrap/pk11slot.c`, `PK11_InitToken`,
/// `pk11_ReadProfileList`, `PK11_IsFriendly`). A `3.0` here would be
/// wrong: the same value sits in [`FUNCTION_LIST`], and NSS takes a
/// vtable version of `3.0` or later as a `CK_FUNCTION_LIST_3_0` with
/// the message-based entries after `C_WaitForSlotEvent`
/// (`lib/pk11wrap/pk11cxt.c`, `PK11_CheckPKCS11Version` with the
/// function table), which this v2.40 table does not have.
pub(super) const CRYPTOKI_VERSION: CkVersion = CkVersion {
    major: 2,
    minor: 40,
};
/// This module's own version: the `CalVer` `year.month` from the
/// Cargo compatibility version (`YY.M.D`), derived at
/// compile time by [`version_component`] so it cannot drift.
/// Reported in [`CkInfo::library_version`].
pub(super) const LIBRARY_VERSION: CkVersion = CkVersion {
    major: version_component(env!("CARGO_PKG_VERSION_MAJOR")),
    minor: version_component(env!("CARGO_PKG_VERSION_MINOR")),
};
/// Token hardware version: the `CalVer` `year.month` release stream.
/// The FINEID card exposes no hardware version through PKCS#15, so
/// this reports the middleware release instead.
pub(super) const TOKEN_HARDWARE_VERSION: CkVersion = LIBRARY_VERSION;
pub(super) const TOKEN_FIRMWARE_VERSION: CkVersion = CkVersion {
    major: version_component(env!("CARGO_PKG_VERSION_MINOR")),
    minor: version_component(env!("CARGO_PKG_VERSION_PATCH")),
};

/// Parse one decimal component of `CARGO_PKG_VERSION` into the `u8`
/// a [`CkVersion`] field carries.
///
/// Const-evaluated at build time: an empty string, a non-digit
/// byte, or a value above 255 aborts compilation, so the reported
/// module / token versions can never drift from the workspace
/// `version` in `Cargo.toml`.
const fn version_component(text: &str) -> u8 {
    let mut bytes = text.as_bytes();
    assert!(!bytes.is_empty(), "empty Cargo version component");
    let mut value: u16 = 0;
    while let [digit, rest @ ..] = bytes {
        assert!(digit.is_ascii_digit(), "non-digit Cargo version byte");
        value = value * 10 + (*digit - b'0') as u16;
        assert!(
            value <= u8::MAX as u16,
            "Cargo version component exceeds 255"
        );
        bytes = rest;
    }
    value as u8
}

/// RSA-3072 modulus size in bits, reported as the min/max key size
/// for [`crate::ck::CKM_RSA_PKCS`].
pub(super) const RSA_KEY_BITS: CkUlong = RSA3072_MODULUS_BITS;
/// secp384r1 field size in bits, reported as the min/max key size for
/// [`crate::ck::CKM_ECDSA`] (FINEID v4.0 auth key).
pub(super) const EC_KEY_BITS: CkUlong = 384;

/// Convert a `usize` length to [`CkUlong`], saturating at the maximum
/// (never truncates silently; the [`CK_UNAVAILABLE_INFORMATION`]
/// sentinel is `CkUlong::MAX`).
pub(super) fn ulong_from_usize(value: usize) -> CkUlong {
    CkUlong::try_from(value).unwrap_or(CkUlong::MAX)
}

/// Convert a [`CkUlong`] to `usize`, saturating at the maximum.
pub(super) fn usize_from_ulong(value: CkUlong) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Most octets read from a caller's PIN buffer: one past the longest
/// PIN [`PinBytes`] accepts, so an overlong PIN is still read as
/// overlong and refused, never cut down to an accepted one.
pub(super) const PIN_READ_LIMIT: usize = PinBytes::MAX_LENGTH.saturating_add(1);

/// Copy the caller's PIN at `pin_ptr`, of `pin_len` octets, reading at
/// most [`PIN_READ_LIMIT`] of them. The copy goes straight into
/// [`PinBytes::new`], which zeroizes it; it is never logged.
///
/// # Safety
/// `pin_ptr` is non-null and points to at least
/// `usize_from_ulong(pin_len).min(PIN_READ_LIMIT)` readable octets,
/// satisfied whenever `pin_ptr` points to `pin_len` octets as PKCS#11
/// v2.40 requires of the caller.
pub(super) unsafe fn caller_pin(pin_ptr: CkUtf8CharPtr, pin_len: CkUlong) -> Vec<u8> {
    let length = usize_from_ulong(pin_len).min(PIN_READ_LIMIT);
    // SAFETY: the caller guarantees at least `length` readable octets
    // at `pin_ptr`.
    unsafe { core::slice::from_raw_parts(pin_ptr, length) }.to_vec()
}

/// Space-pad `text` into a fixed-width PKCS#11 field. Fields are
/// blank-padded (0x20), never NUL-terminated; over-long text is
/// truncated to `N` bytes.
pub(super) fn padded_field<const N: usize>(text: &str) -> [CkUtf8Char; N] {
    let mut out = [b' '; N];
    for (slot, byte) in out.iter_mut().zip(text.bytes()) {
        *slot = byte;
    }
    out
}

/// Space-pad `text` into a fixed-width PKCS#11 field, keeping the
/// TAIL when over-long. Used for the token serial: the normal case
/// is the nine-character identifier printed on the card body (the
/// FINEID card serial or the Estonian document number), which fits;
/// the fallback full chip serial (17-20 chars on unrecognised shapes)
/// exceeds the 16-byte `CK_TOKEN_INFO.serialNumber` field, and on
/// those shapes the printed identifier is a SUFFIX of the chip
/// serial, so dropping leading bytes preserves the identity a
/// citizen can check against the card body; `OpenSC` truncates the
/// same way.
pub(super) fn tail_padded_field<const N: usize>(text: &str) -> [CkUtf8Char; N] {
    let mut out = [b' '; N];
    let skip = text.len().saturating_sub(N);
    for (slot, byte) in out.iter_mut().zip(text.bytes().skip(skip)) {
        *slot = byte;
    }
    out
}

/// Copy `src` into a caller output buffer following the PKCS#11
/// two-call length-negotiation rule (v2.40 s5.2): a NULL `dst`
/// reports the required length; a too-small `dst` reports the
/// required length and returns [`CKR_BUFFER_TOO_SMALL`]; otherwise
/// the bytes are copied and the exact length written.
///
/// # Safety
/// `dst_len` must be a valid, writable [`CkUlongPtr`]; when `dst` is
/// non-NULL it must point to at least `*dst_len` writable bytes.
pub(super) unsafe fn deliver_bytes(dst: CkBytePtr, dst_len: CkUlongPtr, src: &[u8]) -> CkRv {
    if dst.is_null() {
        // SAFETY: caller guarantees dst_len is writable.
        unsafe {
            dst_len.write(ulong_from_usize(src.len()));
        }
        return CKR_OK;
    }
    // SAFETY: caller guarantees dst_len is readable.
    let capacity = usize_from_ulong(unsafe { dst_len.read() });
    if capacity < src.len() {
        // SAFETY: caller guarantees dst_len is writable.
        unsafe {
            dst_len.write(ulong_from_usize(src.len()));
        }
        return CKR_BUFFER_TOO_SMALL;
    }
    // SAFETY: dst has at least src.len() writable bytes per the
    // capacity check, and src is a valid slice.
    unsafe {
        ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
    }
    // SAFETY: caller guarantees dst_len is writable.
    unsafe {
        dst_len.write(ulong_from_usize(src.len()));
    }
    CKR_OK
}

/// Acquire the module lock, discarding any state inherited across `fork(2)`
/// (OASIS PKCS#11 v2.40 s6.5). Maps a poisoned mutex to [`CKR_GENERAL_ERROR`].
pub(super) fn lock_module() -> Result<std::sync::MutexGuard<'static, Option<ModuleState>>, CkRv> {
    crate::state::register_fork_handlers();
    let mut guard = MODULE.lock().map_err(|_poisoned| CKR_GENERAL_ERROR)?;
    let current_pid = std::process::id();
    if guard
        .as_ref()
        .is_some_and(|module| module.owner_pid() != current_pid)
    {
        if let Some(module) = guard.as_ref() {
            module.clear_all_positive_pins();
        }
        *guard = None;
        crate::state::clear_all_process_pin_caches();
        crate::token::clear_card_lanes();
        crate::remote::reset_wake_gate();
        if let Some(source) = crate::remote::installed() {
            source.reset_after_fork();
        }
    }
    Ok(guard)
}

/// Before a call on `slot_id` that can tell the caller whether the
/// paired phone's token is there or what it holds, read the phone as a
/// request for its token and admit what it offers.
///
/// A slot that is not the phone's is left alone. The reading runs with
/// the module lock released, since it may wait up to
/// [`crate::remote::REMOTE_WAKE_WAIT`]; the call then reads the module
/// as that reading left it.
///
/// # Errors
/// [`CKR_GENERAL_ERROR`] for a poisoned module lock and
/// [`CKR_CRYPTOKI_NOT_INITIALIZED`] before `C_Initialize`; an unknown
/// slot is left for the call to report.
pub(super) fn read_phone_for_slot(slot_id: CkSlotId) -> Result<(), CkRv> {
    refresh_catalog(Some(slot_id), Patience::Wake)
}

/// A full slot request also probes local cards. A targeted phone call
/// needs only presence. Neither holds the module lock over host I/O.
pub(super) fn refresh_catalog(target: Option<CkSlotId>, patience: Patience) -> Result<(), CkRv> {
    let scan = {
        let mut guard = lock_module()?;
        let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        if let Some(slot) = target {
            if !module.slot_kind(slot).is_some_and(SlotKind::is_remote) {
                return Ok(());
            }
            module.check_presence()?;
        } else {
            module.refresh_slots();
        }
        if crate::remote::installed().is_none() {
            return Ok(());
        }
        let Some(scan) = module.begin_remote() else {
            return Ok(());
        };
        scan
    };
    let remote = crate::remote::read_installed(patience);
    let mut guard = lock_module()?;
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    module.check_presence()?;
    module.finish_remote(scan, remote)
}

/// [`read_phone_for_slot`] for the slot of `session`; an unknown
/// session is left for the call to report.
///
/// # Errors
/// As [`read_phone_for_slot`].
pub(super) fn read_phone_for_session(session: CkSessionHandle) -> Result<(), CkRv> {
    let slot_id = {
        let guard = lock_module()?;
        let module = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        module.session(session).map(Session::slot_id)
    };
    slot_id.map_or(Ok(()), read_phone_for_slot)
}

/// Catch any Rust panic before it crosses a PKCS#11 C ABI boundary,
/// mapping it to [`CKR_GENERAL_ERROR`] instead of aborting the host
/// process (e.g., Firefox / NSS).
///
/// Effective when the workspace builds with `panic = "unwind"`.
pub fn catch_ffi_panic<F: FnOnce() -> CkRv>(body: F) -> CkRv {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).unwrap_or(CKR_GENERAL_ERROR)
}

/// Write a slice of [`CkSlotId`] into a caller array with the
/// two-call length rule.
///
/// # Safety
/// `count` must be a valid readable/writable [`CkUlongPtr`]; when
/// `list` is non-NULL it must point to at least `*count` writable
/// [`CkSlotId`] slots.
pub(super) unsafe fn write_handle_list(
    list: CkSlotIdPtr,
    count: CkUlongPtr,
    ids: &[CkSlotId],
) -> CkRv {
    if list.is_null() {
        // SAFETY: caller guarantees count is writable.
        unsafe {
            count.write(ulong_from_usize(ids.len()));
        }
        return CKR_OK;
    }
    // SAFETY: caller guarantees count is readable.
    let capacity = usize_from_ulong(unsafe { count.read() });
    if capacity < ids.len() {
        // SAFETY: caller guarantees count is writable.
        unsafe {
            count.write(ulong_from_usize(ids.len()));
        }
        return CKR_BUFFER_TOO_SMALL;
    }
    for (index, id) in ids.iter().enumerate() {
        // SAFETY: index < ids.len() <= capacity, so list.add(index)
        // is in bounds and writable.
        let slot = unsafe { list.add(index) };
        // SAFETY: slot is a valid, writable CK_SLOT_ID cell per the
        // bounds check above.
        unsafe {
            slot.write(*id);
        }
    }
    // SAFETY: caller guarantees count is writable.
    unsafe {
        count.write(ulong_from_usize(ids.len()));
    }
    CKR_OK
}

/// Classify a rejected PIN1 without disclosing its bytes: a
/// length-policy failure is [`CKR_PIN_LEN_RANGE`]; a non-digit byte
/// is [`CKR_PIN_INVALID`], the v2.40 s11.7 code for invalid
/// characters in a PIN. The rejection is local -- the card was never
/// contacted -- so [`CKR_PIN_INCORRECT`] would falsely tell the
/// caller a retry attempt was consumed (a wrong-window paste of an
/// SSH passphrase must not read as a burned FINEID retry). Only the
/// byte length and digit-ness are inspected here.
pub(super) const fn classify_pin_error(error: PinRoleError) -> CkRv {
    match error {
        PinRoleError::NonDigit => CKR_PIN_INVALID,
        PinRoleError::Empty | PinRoleError::WrongLength { .. } => CKR_PIN_LEN_RANGE,
    }
}
