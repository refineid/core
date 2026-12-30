// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 slot, token, and mechanism discovery entry points
//! (OASIS PKCS#11 v2.40 s5.5).

use refineid_auth::{PinReferenceScheme, PinStatus};

use super::abi::{
    EC_KEY_BITS, RSA_KEY_BITS, TOKEN_FIRMWARE_VERSION, TOKEN_HARDWARE_VERSION, catch_ffi_panic,
    lock_module, padded_field, read_phone_for_slot, tail_padded_field, ulong_from_usize,
    usize_from_ulong, write_handle_list,
};
use crate::ck::{
    CK_EFFECTIVELY_INFINITE, CK_UNAVAILABLE_INFORMATION, CKF_EC_F_P, CKF_EC_NAMEDCURVE,
    CKF_EC_UNCOMPRESS, CKF_LOGIN_REQUIRED, CKF_PROTECTED_AUTHENTICATION_PATH, CKF_REMOVABLE_DEVICE,
    CKF_SIGN, CKF_TOKEN_INITIALIZED, CKF_TOKEN_PRESENT, CKF_USER_PIN_COUNT_LOW,
    CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_INITIALIZED, CKF_USER_PIN_LOCKED, CKF_VERIFY,
    CKF_WRITE_PROTECTED, CKR_ARGUMENTS_BAD, CKR_BUFFER_TOO_SMALL, CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_MECHANISM_INVALID, CKR_OK, CKR_SLOT_ID_INVALID, CKR_TOKEN_NOT_PRESENT, CkBbool, CkFlags,
    CkMechanismInfo, CkMechanismInfoPtr, CkMechanismType, CkMechanismTypePtr, CkRv, CkSlotId,
    CkSlotIdPtr, CkSlotInfo, CkSlotInfoPtr, CkTokenInfo, CkTokenInfoPtr, CkUlongPtr, CkVersion,
};
use crate::remote::Patience;
use crate::sign::{KeyProfile, Mechanism};
use crate::state::{PIN1_MAX_DIGITS, PIN1_MIN_DIGITS, SlotRecord};
use crate::token::KeyGate;

/// `C_GetSlotList`: enumerate slots, optionally only those with a
/// token present (v2.40 s5.5.5). Refreshes the reader table first,
/// and reads the paired phone as a request for its token.
pub(super) unsafe extern "C" fn c_get_slot_list(
    token_present: CkBbool,
    slot_list: CkSlotIdPtr,
    count: CkUlongPtr,
) -> CkRv {
    catch_ffi_panic(|| {
        if count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if let Err(error) = super::abi::refresh_catalog(None, Patience::Wake) {
            return error;
        }
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        let only_present = token_present != 0;
        let ids: Vec<CkSlotId> = module
            .slot_ids()
            .into_iter()
            .filter(|id| !only_present || module.slot(*id).is_some_and(SlotRecord::card_present))
            .collect();
        drop(guard);
        crate::diag::diag!(
            "C_GetSlotList token_present={only_present} slots={}",
            ids.len()
        );
        // SAFETY: caller guarantees `count` is a readable/writable
        // CK_ULONG; when slot_list is non-NULL it holds `*count` entries.
        unsafe { write_handle_list(slot_list, count, &ids) }
    })
}

/// `C_GetSlotInfo`: describe a slot / reader (v2.40 s5.5.6).
pub(super) unsafe extern "C" fn c_get_slot_info(slot_id: CkSlotId, info: CkSlotInfoPtr) -> CkRv {
    catch_ffi_panic(|| {
        if info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if let Err(err) = read_phone_for_slot(slot_id) {
            return err;
        }
        let guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_ref() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        let Some(slot) = module.slot(slot_id) else {
            return CKR_SLOT_ID_INVALID;
        };
        // Not CKF_HW_SLOT, although the reader is hardware: NSS gives a
        // hardware slot an object cache (lib/pk11wrap/dev3hack.c,
        // nssToken_CreateFromPK11SlotInfo) and answers trust lookups from
        // it, but it never caches a trust record's CKA_SERIAL_NUMBER while
        // its lookup template requires it (lib/dev/devutil.c nssTrustAttr,
        // find_objects_in_array; lib/dev/devtoken.c
        // nssToken_FindTrustForCertificate), so the trust records this
        // module presents for the card's CA certificates would never be
        // found. Without the flag NSS searches the token directly, and this
        // module answers from its own card-read cache.
        let mut flags = CKF_REMOVABLE_DEVICE;
        if slot.card_present() {
            flags |= CKF_TOKEN_PRESENT;
        }
        // The slot describes the physical reader, not this module:
        // vendor and IFD version come from the reader driver's own
        // attributes (mirrors OpenSC's init_slot_info). PC/SC exposes
        // one VENDOR_IFD_VERSION value rather than a separate hardware /
        // firmware pair, so report it in both PKCS#11 fields instead of
        // throwing away the reader firmware value as 0.0.
        let identity = slot.reader_identity();
        let manufacturer = identity.vendor_name.clone().unwrap_or_default();
        let hardware_version =
            identity
                .ifd_version
                .map_or(CkVersion { major: 0, minor: 0 }, |ifd| CkVersion {
                    major: ifd.major,
                    minor: ifd.minor,
                });
        let firmware_version = hardware_version;
        let value = CkSlotInfo {
            slot_description: padded_field(&slot.display_name()),
            manufacturer_id: padded_field(&manufacturer),
            flags,
            hardware_version,
            firmware_version,
        };
        drop(guard);
        // SAFETY: caller guarantees info is a writable CK_SLOT_INFO.
        unsafe {
            info.write(value);
        }
        CKR_OK
    })
}

/// `C_GetTokenInfo`: describe the token in a slot (v2.40 s5.5.7).
pub(super) unsafe extern "C" fn c_get_token_info(slot_id: CkSlotId, info: CkTokenInfoPtr) -> CkRv {
    catch_ffi_panic(|| {
        crate::diag::diag!("C_GetTokenInfo slot={slot_id}");
        if info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if let Err(err) = read_phone_for_slot(slot_id) {
            return err;
        }
        let mut guard = match lock_module() {
            Ok(guard) => guard,
            Err(err) => return err,
        };
        let Some(module) = guard.as_mut() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        let Some(slot) = module.slot(slot_id) else {
            return CKR_SLOT_ID_INVALID;
        };
        let rv = if slot.card_present() {
            let kind = slot.kind().clone();
            let (serial, key_gate, profile, writable) = match module.ensure_token(slot_id) {
                Ok(objects) => (
                    objects.token_serial().to_owned(),
                    objects.key_gate(),
                    objects.session_profile().clone(),
                    objects.permits_pin_change(),
                ),
                Err(error) => {
                    crate::diag::diag!(
                        "C_GetTokenInfo slot={slot_id} ensure_token error={error:#06x}"
                    );
                    return error;
                }
            };
            if matches!(key_gate, KeyGate::Platform(_)) {
                let info_value = live_token_info(
                    &serial,
                    PinStatus::NoInfo,
                    key_gate,
                    &profile,
                    profile.pin_scheme(),
                    writable,
                );
                // SAFETY: the caller supplies a writable token-info record.
                unsafe {
                    info.write(info_value);
                }
                return CKR_OK;
            }
            let cache = if kind.is_remote() {
                None
            } else {
                match module.pin_cache(slot_id) {
                    Ok(cache) => Some(cache),
                    Err(error) => return error,
                }
            };
            drop(guard);
            let probe =
                crate::token::card_pin1_status_with_profile(&kind, &profile, cache.as_ref());
            let (numbering, pin1_status) = match probe {
                Ok(status) => status,
                Err(error) => {
                    crate::diag::diag!(
                        "C_GetTokenInfo slot={slot_id} auth_status error={error:#06x}"
                    );
                    return error;
                }
            };
            // SAFETY: caller guarantees info is a writable CK_TOKEN_INFO.
            unsafe {
                info.write(live_token_info(
                    &serial,
                    pin1_status,
                    key_gate,
                    &profile,
                    numbering,
                    writable,
                ));
            }
            CKR_OK
        } else {
            CKR_TOKEN_NOT_PRESENT
        };
        crate::diag::diag!("C_GetTokenInfo slot={slot_id} rv={rv:#06x}");
        rv
    })
}

/// Fixed token label for the authentication (PIN1) credential.
///
/// `CK_TOKEN_INFO.label` is the value RFC 7512 section 2.3 gives to
/// `pkcs11:token=`, so it is a wire identifier rather than a sentence:
/// the short credential name `PIN1` keeps a URI readable at a glance.
/// The serial beside it names the physical card, and the object label
/// carries the holder's name and personal code.
///
/// The label names the credential, not the plastic: the card's own
/// EF.TokenInfo carries its product name. User-interface text keeps
/// the full term the card documents use, "Basic PIN 1", which the
/// Apple `TokenExtension` localises as "Perustunnusluku 1" and
/// "Grund PIN 1".
pub(super) const TOKEN_LABEL_IDENTIFY: &str = "PIN1";
/// Fixed token label for a card served by a paired phone, which
/// verifies PIN 1 itself: NSS shows no PIN prompt for it, and the
/// label tells the citizen which device the prompt will appear on.
/// The phone token keeps the card token's credential name with a
/// `Phone` prefix, so the two read alike in a browser's device list.
pub(super) const TOKEN_LABEL_PHONE: &str = "Phone PIN1";
/// Token model for the FINEID card families.
const TOKEN_MODEL_FINEID: &str = "FINEID";
/// Token model for the Estonian eID card profile.
pub(super) const TOKEN_MODEL_ESTONIAN: &str = "ESTeID";

/// Build the token-info payload. Fixed-width fields are space-padded;
/// unknown counters use [`CK_UNAVAILABLE_INFORMATION`].
///
/// The label is the fixed [`TOKEN_LABEL_IDENTIFY`] (see its doc);
/// `serial` is the identifier the card body prints: the Estonian
/// document number from EF.D003, or the FINEID serial EF.TokenInfo
/// reports, trimmed to its printed form. The model names the card
/// application family: FINEID for the Finnish cards, ESTeID for the
/// Estonian profile; the chip platform below it is not a PKCS#11
/// field. The manufacturer names this software, `RefineID`: the token
/// is the logical device this module presents, and the card's own
/// EF.TokenInfo `manufacturerID` carries the card application name
/// ("ESTeID"), not a hardware vendor. `C_GetInfo` carries the library
/// manufacturer in principle, but `p11-kit-proxy` masks it with its
/// own, so the token manufacturer is the producer hint that reaches
/// proxy consumers.
///
/// The login flags follow the token's [`KeyGate`], the same value
/// that sets the private key's `CKA_PRIVATE`.
#[cfg(test)]
pub(crate) fn token_info_value(
    serial: &str,
    pin1_status: PinStatus,
    key_gate: KeyGate,
    profile: &crate::token::CardSessionProfile,
) -> CkTokenInfo {
    live_token_info(
        serial,
        pin1_status,
        key_gate,
        profile,
        profile.pin_scheme(),
        crate::token::supports_pin_change(profile),
    )
}

fn live_token_info(
    serial: &str,
    pin1_status: PinStatus,
    key_gate: KeyGate,
    profile: &crate::token::CardSessionProfile,
    pin_scheme: Option<PinReferenceScheme>,
    writable: bool,
) -> CkTokenInfo {
    let pin_lengths = profile.pin1_length_range();
    // NSS uses the token flag to offer Change Password. Object writes
    // remain unsupported, and phone slots always use the device gate.
    let mut base_flags = CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED;
    if !writable {
        base_flags |= CKF_WRITE_PROTECTED;
    }
    let (flags, label) = match key_gate {
        KeyGate::Login => (
            base_flags | user_pin_status_flags(pin1_status, pin_scheme),
            padded_field(TOKEN_LABEL_IDENTIFY),
        ),
        KeyGate::Platform(_) => (
            (base_flags & !CKF_LOGIN_REQUIRED) | CKF_PROTECTED_AUTHENTICATION_PATH,
            padded_field(TOKEN_LABEL_IDENTIFY),
        ),
        // The phone verifies PIN 1 and asks the holder for each
        // signature; no function of this token needs a login on this
        // computer, so CKF_LOGIN_REQUIRED is clear and NSS asks for no
        // password. A caller that logs in anyway takes the protected
        // authentication path with no PIN.
        KeyGate::Device => (
            CKF_USER_PIN_INITIALIZED
                | CKF_TOKEN_INITIALIZED
                | CKF_WRITE_PROTECTED
                | CKF_PROTECTED_AUTHENTICATION_PATH,
            padded_field(TOKEN_LABEL_PHONE),
        ),
    };
    let (min_pin_len, max_pin_len) = match pin_lengths {
        Some(range) => {
            let max = range.max().min(PIN1_MAX_DIGITS);
            let min = range.min().max(PIN1_MIN_DIGITS).min(max);
            (min, max)
        }
        None => (PIN1_MIN_DIGITS, PIN1_MAX_DIGITS),
    };
    CkTokenInfo {
        label,
        manufacturer_id: padded_field("RefineID"),
        model: padded_field(match pin_scheme {
            Some(PinReferenceScheme::Estonian) => TOKEN_MODEL_ESTONIAN,
            _ => TOKEN_MODEL_FINEID,
        }),
        serial_number: tail_padded_field(serial),
        flags,
        ul_max_session_count: CK_EFFECTIVELY_INFINITE,
        ul_session_count: CK_UNAVAILABLE_INFORMATION,
        ul_max_rw_session_count: CK_EFFECTIVELY_INFINITE,
        ul_rw_session_count: CK_UNAVAILABLE_INFORMATION,
        ul_max_pin_len: ulong_from_usize(max_pin_len),
        ul_min_pin_len: ulong_from_usize(min_pin_len),
        ul_total_public_memory: CK_UNAVAILABLE_INFORMATION,
        ul_free_public_memory: CK_UNAVAILABLE_INFORMATION,
        ul_total_private_memory: CK_UNAVAILABLE_INFORMATION,
        ul_free_private_memory: CK_UNAVAILABLE_INFORMATION,
        hardware_version: TOKEN_HARDWARE_VERSION,
        firmware_version: TOKEN_FIRMWARE_VERSION,
        utc_time: padded_field(""),
    }
}

/// Translate the side-effect-free live PIN1 status to PKCS #11 token flags.
/// The flags describe the card's own state: `COUNT_LOW` once any attempt
/// has been spent, `FINAL_TRY` only with one attempt left, and `LOCKED`
/// only when the card reports the PIN locked or exhausted.
pub(super) const fn user_pin_status_flags(
    status: PinStatus,
    pin_scheme: Option<PinReferenceScheme>,
) -> CkFlags {
    let PinStatus::Remaining(retries) = status else {
        return if matches!(status, PinStatus::Locked) {
            CKF_USER_PIN_LOCKED
        } else {
            0
        };
    };
    let retry_limit = match pin_scheme {
        Some(scheme) => scheme.pin_retry_limit(),
        None => PinReferenceScheme::Citizen.pin_retry_limit(),
    };
    let count = retries.get();
    if count == retry_limit {
        0
    } else if count == 0 {
        CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_LOCKED
    } else if count == 1 {
        CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY
    } else {
        CKF_USER_PIN_COUNT_LOW
    }
}

/// `C_GetMechanismList`: the mechanisms this authentication key
/// supports (v2.40 s5.5.8). Reads the card to learn RSA vs ECC.
pub(super) unsafe extern "C" fn c_get_mechanism_list(
    slot_id: CkSlotId,
    mechanism_list: CkMechanismTypePtr,
    count: CkUlongPtr,
) -> CkRv {
    catch_ffi_panic(|| {
        if count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let profile = match card_key_profile(slot_id) {
            Ok(profile) => profile,
            Err(err) => return err,
        };
        let types = profile.mechanisms();
        if mechanism_list.is_null() {
            // SAFETY: caller guarantees count is writable.
            unsafe {
                count.write(ulong_from_usize(types.len()));
            }
            return CKR_OK;
        }
        // SAFETY: caller guarantees count is readable.
        let capacity = usize_from_ulong(unsafe { count.read() });
        if capacity < types.len() {
            // SAFETY: caller guarantees count is writable.
            unsafe {
                count.write(ulong_from_usize(types.len()));
            }
            return CKR_BUFFER_TOO_SMALL;
        }
        for (index, mech) in types.iter().enumerate() {
            // SAFETY: index < types.len() <= capacity.
            let cell = unsafe { mechanism_list.add(index) };
            // SAFETY: cell is a valid, writable CK_MECHANISM_TYPE per the
            // bounds check above.
            unsafe {
                cell.write(mech.ck_type());
            }
        }
        // SAFETY: caller guarantees count is writable.
        unsafe {
            count.write(ulong_from_usize(types.len()));
        }
        CKR_OK
    })
}

/// `C_GetMechanismInfo`: key-size bounds and capability flags for a
/// mechanism (v2.40 s5.5.9).
pub(super) unsafe extern "C" fn c_get_mechanism_info(
    slot_id: CkSlotId,
    mechanism: CkMechanismType,
    info: CkMechanismInfoPtr,
) -> CkRv {
    catch_ffi_panic(|| {
        if info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let profile = match card_key_profile(slot_id) {
            Ok(profile) => profile,
            Err(err) => return err,
        };
        let Some(selected) = profile
            .mechanisms()
            .iter()
            .find(|m| m.ck_type() == mechanism)
        else {
            return CKR_MECHANISM_INVALID;
        };
        // The EC capability bits (v2.40 s11.7) name the curve family,
        // parameter form, and point form this module actually emits;
        // some consumers filter on CKF_EC_NAMEDCURVE before offering an
        // EC key at all.
        let (key_bits, flags) = match selected {
            // The legacy PKCS#1 verifier accepts only canonical SHA-256
            // DigestInfo, narrower than the phone signing contract.
            Mechanism::RsaPkcs => (RSA_KEY_BITS, CKF_SIGN),
            Mechanism::RsaPssSha256 => (RSA_KEY_BITS, CKF_SIGN | CKF_VERIFY),
            Mechanism::Ecdsa => (
                EC_KEY_BITS,
                CKF_SIGN | CKF_EC_F_P | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS,
            ),
        };
        let value = CkMechanismInfo {
            ul_min_key_size: key_bits,
            ul_max_key_size: key_bits,
            flags,
        };
        // SAFETY: caller guarantees info is a writable CK_MECHANISM_INFO.
        unsafe {
            info.write(value);
        }
        CKR_OK
    })
}

/// Resolve the authentication key profile for a slot's card by reading its
/// certificate. Maps an absent card to [`CKR_TOKEN_NOT_PRESENT`].
fn card_key_profile(slot_id: CkSlotId) -> Result<KeyProfile, CkRv> {
    read_phone_for_slot(slot_id)?;
    let mut guard = lock_module()?;
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let slot = module.slot(slot_id).ok_or(CKR_SLOT_ID_INVALID)?;
    if !slot.card_present() {
        return Err(CKR_TOKEN_NOT_PRESENT);
    }
    let profile = module.ensure_token(slot_id)?.key_profile();
    drop(guard);
    Ok(profile)
}
