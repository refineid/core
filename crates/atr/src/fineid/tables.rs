// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Reference contact ATR and contactless ATS/ATR byte sequences from
//! DVV's ATR/ATS technology note (v1.0, 2024-08-12) and field
//! observation.

/// Thales `MultiApp` v5.0 (FINEID S4-1 v4.0), chip-revision v1.0.0,
/// contact ATR from DVV's ATR/ATS technote v1.0 (2024-08-12).
pub(super) const THALES_MULTIAPP_V5_0_REV_1_0_CONTACT_ATR: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x05, 0x00, 0x11, 0x12, 0x24,
    0x60, 0x82, 0x90, 0x00,
];

/// Thales `MultiApp` v5.0 (FINEID S4-1 v4.0), chip-revision v2.0.0,
/// contact ATR field-observed 2026-05-24 on a freshly-issued production
/// card (not from a published specification table).
pub(super) const THALES_MULTIAPP_V5_0_REV_2_0_CONTACT_ATR: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x05, 0x10, 0x24, 0x12, 0x24,
    0x60, 0x82, 0x90, 0x00,
];

/// Gemalto `MultiApp` v4.2 (FINEID S4-1 v3.1) contact ATR from DVV's
/// ATR/ATS technote v1.0 (2024-08-12).
pub(super) const GEMALTO_MULTIAPP_V4_2_CONTACT_ATR: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x04, 0x02, 0x1B, 0x12, 0x00,
    0xF6, 0x82, 0x90, 0x00,
];

/// Idemia Cosmo X contact ATR from DVV's technology note on ATR bytes
/// (v1.0, 2024-08-12), section "Idemia Cosmo X".
pub(super) const IDEMIA_COSMO_X_CONTACT_ATR: &[u8] = &[
    0x3B, 0xDD, 0x96, 0x00, 0x80, 0x31, 0xFE, 0x45, 0x00, 0x31, 0xB8, 0x64, 0x04, 0x29, 0xEC, 0xC1,
    0x73, 0x94, 0x01, 0x80, 0x83, 0x49,
];

/// Thales `MultiApp` v5.0 contactless ATS from DVV's ATR/ATS technote.
pub(super) const THALES_MULTIAPP_V5_0_CONTACTLESS_ATS: &[u8] = &[
    0x14, 0x78, 0x77, 0x95, 0x02, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x05, 0x00, 0x11, 0x12, 0x24,
    0x60, 0x82, 0x90, 0x00,
];

/// Gemalto `MultiApp` v4.2 contactless ATS from DVV's ATR/ATS technote.
pub(super) const GEMALTO_MULTIAPP_V4_2_CONTACTLESS_ATS: &[u8] = &[
    0x14, 0x78, 0x77, 0x95, 0x02, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x04, 0x02, 0x1B, 0x12, 0x00,
    0xF6, 0x82, 0x90, 0x00,
];

/// Idemia Cosmo X contactless byte sequence published verbatim in DVV's
/// technology note on ATR bytes (v1.0, 2024-08-12), section "Idemia Cosmo X".
///
/// The 17-byte sequence begins with direct-convention `TS`, followed by `T0`
/// declaring `TD1` present and nine historical bytes, then `TD1` (`T=0`) and
/// `TD2` (`T=1`), followed by the exact 13-byte historical tail of
/// [`IDEMIA_COSMO_X_CONTACT_ATR`] (compact-TLV category indicator, card service
/// data, pre-issuing data, card capabilities, and trailing octet). Because `T0`
/// declares nine historical bytes instead of thirteen (expecting 14 octets with
/// `TCK`, not 17) and the leading `TS` byte is not an ISO/IEC 14443-4 `TL`
/// length byte, both [`super::Ats::new`] and [`crate::Atr::new`] reject it.
/// Kept test-only to pin both rejections.
#[cfg(test)]
pub(super) const IDEMIA_COSMO_X_CONTACTLESS_NOTE_BYTES: &[u8] = &[
    0x3B, 0x89, 0x80, 0x01, 0x00, 0x31, 0xB8, 0x64, 0x04, 0x29, 0xEC, 0xC1, 0x73, 0x94, 0x01, 0x80,
    0x83,
];

/// Thales `MultiApp` v5.0 Finnish Passport (eMRTD-only, `CardServiceData`
/// `D8h` without `EF.DIR`) PC/SC contactless ATR field-observed 2026-12-19.
pub(super) const FINNISH_PASSPORT_CONTACTLESS_ATR: &[u8] = &[
    0x3B, 0x8C, 0x80, 0x01, 0x80, 0x31, 0xD8, 0x65, 0xB0, 0x85, 0x05, 0x00, 0x11, 0x82, 0x90, 0x00,
    0x32,
];

/// Known contact ATRs for [`super::FineidCardModel::ThalesMultiAppV5_0`].
pub(super) const THALES_MULTIAPP_V5_0_CONTACT_ATRS: &[&[u8]] = &[
    THALES_MULTIAPP_V5_0_REV_1_0_CONTACT_ATR,
    THALES_MULTIAPP_V5_0_REV_2_0_CONTACT_ATR,
];

/// Known contact ATRs for [`super::FineidCardModel::GemaltoMultiAppV4_2`].
pub(super) const GEMALTO_MULTIAPP_V4_2_CONTACT_ATRS: &[&[u8]] =
    &[GEMALTO_MULTIAPP_V4_2_CONTACT_ATR];

/// Known contact ATRs for [`super::FineidCardModel::IdemiaCosmoX`].
pub(super) const IDEMIA_COSMO_X_CONTACT_ATRS: &[&[u8]] = &[IDEMIA_COSMO_X_CONTACT_ATR];

/// Known contactless ATSs for [`super::FineidCardModel::ThalesMultiAppV5_0`].
pub(super) const THALES_MULTIAPP_V5_0_CONTACTLESS_ATSS: &[&[u8]] =
    &[THALES_MULTIAPP_V5_0_CONTACTLESS_ATS];

/// Known contactless ATSs for [`super::FineidCardModel::GemaltoMultiAppV4_2`].
pub(super) const GEMALTO_MULTIAPP_V4_2_CONTACTLESS_ATSS: &[&[u8]] =
    &[GEMALTO_MULTIAPP_V4_2_CONTACTLESS_ATS];
