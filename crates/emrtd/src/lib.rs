// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ICAO 9303 eMRTD application file reading and data parsing for FINEID cards.
//!
//! The operations layer on any [`refineid_apdu::CardTransport`], typically
//! a secure-messaging transport after establishing a PACE secure channel with
//! the Card Access Number (CAN).

pub mod aa;
pub mod applet;
pub mod country;
pub mod dg;
pub mod error;
pub mod inventory;
pub mod iso8601;
pub mod mrz;
pub mod ops;
pub mod personal;
pub mod portrait;
pub mod preview;
pub mod reader;
pub mod sfi;
pub mod sod;

pub use aa::{AaError, AaOutcome, run_active_authentication};
pub use applet::{EMRTD_AID_LEN, EMRTD_APPLET_AID, select_emrtd_application};
pub use country::{CountryError, IcaoCountry, IsoAlpha2, name_country};
pub use dg::{
    AdditionalDocumentData, AdditionalPersonalData, CaEcdhAes256Inputs, ChipAuthPublicKey,
    CustodyInformation, Dg11FullName, Dg14Bytes, Dg14SecurityInfo, Dg15Bytes, DgText,
    DocumentImage, EmrtdConsistency, EmrtdConsistencyInputs, Endorsements, IssuingAuthority,
    MRZ_NAME_MAX_BYTES, MrzFormat, MrzGivenName, MrzNameError, MrzSex, MrzSurname, OtherName,
    OtherPerson, OtherTdNumber, ParsedMrz, PermanentAddress, PersonalNumber, PersonalSummary,
    PersonalisationDeviceSerial, PlaceOfBirth, Profession, TaxExit, Telephone, Title,
    TypedMrzError, extract_dg1_mrz_string, parse_dg11, parse_dg12, parse_dg14, parse_dg15_spki,
    pick_ca_ecdh_aes256_inputs, verify_emrtd_consistency,
};
pub use error::EmrtdError;
pub use inventory::DataGroupInventory;
pub use iso8601::{
    Date, DateOfBirth, DateTime, Iso8601, Iso8601Error, IssueDate, MRZ_YYMMDD_LEN, MrzDate,
    PersonalisationTime, TimeOffset, YEAR_MAX, YEAR_MIN, YYYYMMDD_LEN, YYYYMMDDHHMMSS_LEN,
};
pub use mrz::ParsedMrzTd1;
pub use ops::{EmrtdCardProfile, EmrtdOps};
pub use personal::{EmrtdPersonalData, PersonalDataError, read_personal_data};
pub use portrait::{CardFaceImage, ImageFormat, parse_card_face_image};
pub use reader::{decode_outer_total_length, read_emrtd_file};
pub use refineid_pace::chip_auth::{CaError, CaOutcome, run_chip_authentication_brainpool_p384};
pub use sfi::{
    SFI_EF_COM, SFI_EF_DG1, SFI_EF_DG2, SFI_EF_DG3, SFI_EF_DG7, SFI_EF_DG11, SFI_EF_DG12,
    SFI_EF_DG13, SFI_EF_DG14, SFI_EF_DG15, SFI_EF_SOD, Sfi,
};
pub use sod::{
    DataGroupHashStatus, DataGroupNumber, EfSod, LdsSecurityObject, SodError, SodHashVerification,
    verify_sod_hashes,
};

#[cfg(kani)]
mod proofs;

mod travel;
pub use travel::{
    ForegroundDocument, TravelDocument, TravelProgress, TravelSelection, read_foreground_document,
    read_local_identity, read_travel_document,
};
