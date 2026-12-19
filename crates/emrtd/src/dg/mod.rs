// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ICAO Doc 9303 eMRTD Data Group parsers (DG1 typed MRZ, DG7/DG11/DG12
//! images & metadata, DG14 `SecurityInfos`, DG15 Active Authentication SPKI)
//! and cross-source identity consistency verification (certificate DN vs DG11
//! vs DG1 MRZ).

mod consistency;
mod fields;
mod metadata;
mod mrz_names;
mod security;
mod td1;
mod td3;

pub use consistency::{EmrtdConsistency, EmrtdConsistencyInputs, verify_emrtd_consistency};
pub use fields::{
    CustodyInformation, Dg11FullName, DgText, DocumentImage, Endorsements, IssuingAuthority,
    OtherName, OtherPerson, OtherTdNumber, PermanentAddress, PersonalNumber, PersonalSummary,
    PersonalisationDeviceSerial, PlaceOfBirth, Profession, TaxExit, Telephone, Title, field_kind,
};
pub use metadata::{
    AdditionalDocumentData, AdditionalPersonalData, extract_dg1_mrz_string, parse_dg11, parse_dg12,
};
pub use mrz_names::{MRZ_NAME_MAX_BYTES, MrzGivenName, MrzNameError, MrzSurname};
pub use security::{
    CaEcdhAes256Inputs, ChipAuthPublicKey, Dg14Bytes, Dg14SecurityInfo, Dg15Bytes, parse_dg14,
    parse_dg15_spki, pick_ca_ecdh_aes256_inputs,
};
pub(crate) use td1::verify_td1_check_digits;
pub use td1::{MrzFormat, MrzSex, ParsedMrz, TypedMrzError};

#[cfg(test)]
mod tests;
