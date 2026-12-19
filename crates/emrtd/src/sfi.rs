// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Short File Identifier (SFI) definitions for ICAO Doc 9303 elementary files.

pub use refineid_apdu::Sfi;

/// EF.COM: Common data and list of available data groups (ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_COM: Sfi = Sfi::const_new(0x1E);

/// EF.DG1: Machine Readable Zone (MRZ) data (ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_DG1: Sfi = Sfi::const_new(0x01);

/// EF.DG2: Biometric template for facial photograph (ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_DG2: Sfi = Sfi::const_new(0x02);

/// EF.DG3: Additional biometric fingerprints, EAC protected (ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_DG3: Sfi = Sfi::const_new(0x03);

/// EF.DG7: Displayed signature or usual mark (ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_DG7: Sfi = Sfi::const_new(0x07);

/// EF.DG11: Additional personal detail(s) (ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_DG11: Sfi = Sfi::const_new(0x0B);

/// EF.DG12: Additional document detail(s) (ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_DG12: Sfi = Sfi::const_new(0x0C);

/// EF.DG13: Optional detail(s) (ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_DG13: Sfi = Sfi::const_new(0x0D);

/// EF.DG14: Security options (Chip / Terminal Authentication, PACE; ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_DG14: Sfi = Sfi::const_new(0x0E);

/// EF.DG15: Active Authentication public key info (ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_DG15: Sfi = Sfi::const_new(0x0F);

/// EF.SOD: Document Security Object (`LDSSecurityObject`; ICAO Doc 9303-10 section 4.2).
pub const SFI_EF_SOD: Sfi = Sfi::const_new(0x1D);

#[cfg(test)]
mod tests;
