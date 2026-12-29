// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#15 file-system access on FINEID and Estonian eID cards.
//!
//! The operations layer on any [`refineid_apdu::CardTransport`]: a
//! plain transport on the contact interface, or a secure-messaging
//! transport once PACE has produced session keys. Certificate files
//! are not PIN-protected; every command issued here is replay-safe.

mod discovery;
mod objects;
mod ops;
mod read;
mod select;
mod types;

pub use objects::read_certificate_with_progress;
pub use ops::Pkcs15Ops;
pub use read::CertificateProgress;
pub use select::master_file_selects;
pub use types::{
    CertSlot, DF_ESIGN_FID, DF_ESTONIAN_AWP_FID, DF_ESTONIAN_PERSONAL_DATA_FID,
    DF_ESTONIAN_QSCD_FID, EF_AUTH_CERT_ALT_FID, EF_AUTH_CERT_FID, EF_ESTONIAN_2025_AUTH_CERT_FID,
    EF_ESTONIAN_2025_SIGN_CERT_FID, EF_ESTONIAN_DOCUMENT_NUMBER_FID,
    EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID, EF_ISSUING_CA_ECC_FID, EF_ROOT_CA_FID,
    EF_SIGN_CERT_ALT_FID, EF_SIGN_CERT_FID, EF_TOKEN_INFO_FID, ESIGN_AID, MAX_OBJECT_BYTES,
    PKCS15_AID, Pkcs15Error,
};
