// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! End-to-end ICAO Doc 9303 eMRTD personal-data read over PACE Secure
//! Messaging: `EF.CardAccess` -> `PACE(CAN)` -> `SELECT eMRTD` -> `DG1` /
//! `DG2` -> `EF.SOD` inventory -> optional `DG7`/`DG11`/`DG12`/`DG14`/`DG15` ->
//! Chip Authentication (BSI TR-03110-3) and Active Authentication (ICAO
//! 9303-11).

use core::fmt;

use refineid_apdu::{CardTransport, StatusWord, TransportOutcome};
use refineid_cms::x509::extract_rsa_public_key;
use refineid_pace::chip_auth::{CaOutcome, run_chip_authentication_brainpool_p384};
use refineid_pace::{PaceError, PacePassword, SmError, SmTransport, read_card_access, run_pace};
use refineid_pkcs15::Pkcs15Error;

use crate::aa::{AaOutcome, run_active_authentication};
use crate::applet::select_emrtd_application;
use crate::dg::{
    AdditionalDocumentData, AdditionalPersonalData, Dg14Bytes, Dg15Bytes, DocumentImage, ParsedMrz,
    extract_dg1_mrz_string, parse_dg11, parse_dg12, parse_dg14, parse_dg15_spki,
    pick_ca_ecdh_aes256_inputs,
};
use crate::error::EmrtdError;
use crate::reader::read_emrtd_file;
use crate::sfi::{
    SFI_EF_DG1, SFI_EF_DG2, SFI_EF_DG7, SFI_EF_DG11, SFI_EF_DG12, SFI_EF_DG14, SFI_EF_DG15,
    SFI_EF_SOD, Sfi,
};
use crate::sod::{
    DataGroupNumber, EfSod, LdsSecurityObject, SodHashVerification, verify_sod_hashes,
};

/// ISO/IEC 7816-4 section 5.1.3 Table 5 status word "incorrect parameters
/// P1-P2", returned by EstEID 2025 when `SELECT eMRTD` is issued right after
/// PACE on a card without an ICAO eMRTD application.
const SW_INCORRECT_P1_P2: u16 = 0x6A86;

/// Aggregate of personal data, security objects, and anti-cloning results read
/// from an eMRTD application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmrtdPersonalData {
    /// Parsed TD1 (ID card) or TD3 (passport) MRZ from `EF.DG1`.
    pub mrz: ParsedMrz,
    /// Facial image extracted from `EF.DG2`, if recognized.
    pub face: Option<DocumentImage>,
    /// Decoded `EF.DG11` additional personal data, when provisioned.
    pub additional_personal: Option<AdditionalPersonalData>,
    /// Decoded `EF.DG12` additional document data, when provisioned.
    pub additional_document: Option<AdditionalDocumentData>,
    /// Displayed signature image extracted from `EF.DG7`, if recognized.
    pub signature_image: Option<DocumentImage>,
    /// Raw `EF.DG7` wire bytes, when provisioned.
    pub dg7_der: Option<Vec<u8>>,
    /// Raw `EF.SOD` wire bytes, when provisioned.
    pub sod_der: Option<Vec<u8>>,
    /// Sorted ICAO data-group numbers listed by `EF.SOD`'s `LDSSecurityObject`.
    pub data_groups: Vec<DataGroupNumber>,
    /// Raw `EF.DG14` wire bytes, when provisioned.
    pub dg14_der: Option<Vec<u8>>,
    /// Raw `EF.DG15` wire bytes, when provisioned.
    pub dg15_der: Option<Vec<u8>>,
    /// Active Authentication round-trip outcome, when DG15 carried an RSA key.
    pub aa_result: Option<AaOutcome>,
    /// Chip Authentication round-trip outcome, when DG14 advertised a
    /// supported CA suite and key.
    pub ca_result: Option<CaOutcome>,
    /// Data-group hash integrity check against `EF.SOD`, when `EF.SOD` parsed.
    pub sod_verification: Option<SodHashVerification>,
}

/// Failure during [`read_personal_data`].
#[derive(Debug)]
pub enum PersonalDataError<E> {
    /// PACE failed with the signature of a wrong CAN (`6300` or auth-token
    /// mismatch).
    BadCan,
    /// Card reset mid-flow; operator should remove and reinsert the card.
    CardReset,
    /// Reading `EF.CardAccess` or driving PACE failed.
    Pace(String),
    /// The card does not host an ICAO Doc 9303 eMRTD application (e.g.
    /// `EstEID 2025` non-travel cards).
    EmrtdNotPresent,
    /// Lower-level eMRTD APDU or secure-messaging error.
    Emrtd(EmrtdError<SmError<E>>),
    /// `EF.DG1` MRZ could not be parsed.
    ParseFailure {
        /// Element that failed parsing.
        what: &'static str,
        /// Human-readable diagnostic detail.
        detail: String,
    },
}

impl<E: fmt::Display> fmt::Display for PersonalDataError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadCan => f.write_str("CAN did not match the card"),
            Self::CardReset => f.write_str("card was reset mid-operation"),
            Self::Pace(detail) => write!(f, "PACE failed: {detail}"),
            Self::EmrtdNotPresent => {
                f.write_str("this card does not carry an ICAO eMRTD application")
            }
            Self::Emrtd(err) => write!(f, "eMRTD: {err}"),
            Self::ParseFailure { what, detail } => write!(f, "could not parse {what}: {detail}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display + 'static> core::error::Error for PersonalDataError<E> {}

fn read_optional_dg<T: CardTransport, O>(
    sm: &mut SmTransport<T, O>,
    sfi: Sfi,
) -> Result<Option<Vec<u8>>, PersonalDataError<T::Error>> {
    match read_emrtd_file(sm, sfi) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(EmrtdError::Status { .. } | EmrtdError::EmptyFile) => Ok(None),
        Err(EmrtdError::CardReset) => Err(PersonalDataError::CardReset),
        Err(other) => Err(PersonalDataError::Emrtd(other)),
    }
}

fn map_emrtd_error<E>(err: EmrtdError<SmError<E>>) -> PersonalDataError<E> {
    match err {
        EmrtdError::CardReset => PersonalDataError::CardReset,
        other => PersonalDataError::Emrtd(other),
    }
}

/// Drive the full eMRTD personal-data read against a raw [`CardTransport`]
/// using any PACE password (`&Can` or `&MrzKey`).
///
/// Consumes `transport` because PACE + Secure Messaging (and optional Chip
/// Authentication rekeying) alter the card's security state.
///
/// # Errors
/// Returns [`PersonalDataError`] on wrong CAN/MRZ, card reset, PACE failure,
/// eMRTD select/read failure, or malformed DG1 MRZ.
pub fn read_personal_data<T: CardTransport, P: PacePassword>(
    mut transport: T,
    password: &P,
) -> Result<EmrtdPersonalData, PersonalDataError<T::Error>>
where
    T::Error: fmt::Display,
{
    let card_access = read_card_access(&mut transport).map_err(|err| match err {
        PaceError::CardAccessRead(Pkcs15Error::Outcome(TransportOutcome::CardReset))
        | PaceError::Outcome(TransportOutcome::CardReset) => PersonalDataError::CardReset,
        other => PersonalDataError::Pace(format!("EF.CardAccess: {other}")),
    })?;
    let session = run_pace(&mut transport, &card_access, password).map_err(|err| match err {
        PaceError::Status(_, StatusWord::AuthenticationFailed) | PaceError::AuthMismatch => {
            PersonalDataError::BadCan
        }
        PaceError::Outcome(TransportOutcome::CardReset) => PersonalDataError::CardReset,
        other => PersonalDataError::Pace(format!("{other}")),
    })?;
    let mut sm = SmTransport::new(transport, session);

    select_emrtd_application(&mut sm).map_err(|err| match err {
        EmrtdError::Status { sw, .. }
            if sw == StatusWord::FileNotFound || sw.as_u16() == SW_INCORRECT_P1_P2 =>
        {
            PersonalDataError::EmrtdNotPresent
        }
        other => map_emrtd_error(other),
    })?;

    let dg1 = read_emrtd_file(&mut sm, SFI_EF_DG1).map_err(map_emrtd_error)?;
    let mrz_str = extract_dg1_mrz_string(&dg1).ok_or_else(|| PersonalDataError::ParseFailure {
        what: "DG1 MRZ",
        detail: "missing 5F 1F MRZ element".to_owned(),
    })?;
    let mrz =
        ParsedMrz::parse_dg1_mrz(&mrz_str).map_err(|err| PersonalDataError::ParseFailure {
            what: "MRZ",
            detail: err.to_string(),
        })?;

    let dg2 = read_emrtd_file(&mut sm, SFI_EF_DG2).map_err(map_emrtd_error)?;
    let face = DocumentImage::extract(&dg2);

    // Read EF.SOD first so optional DGs are requested only when listed in the
    // SOD inventory (avoids non-provisioned reads that can desync card SM).
    let sod_der = read_optional_dg(&mut sm, SFI_EF_SOD)?;
    let mut data_groups: Vec<DataGroupNumber> = sod_der
        .as_deref()
        .and_then(|s| EfSod::parse(s).ok())
        .and_then(|sod| sod.econtent_der)
        .and_then(|lds| LdsSecurityObject::parse(lds).ok())
        .map(|lds| lds.data_group_hashes.iter().map(|(n, _)| *n).collect())
        .unwrap_or_default();
    data_groups.sort_unstable_by_key(|dg| dg.as_u8());

    let dg7_der = if data_groups.contains(&DataGroupNumber::Dg7) {
        read_optional_dg(&mut sm, SFI_EF_DG7)?
    } else {
        None
    };
    let signature_image = dg7_der.as_deref().and_then(DocumentImage::extract);

    let dg11_der = if data_groups.contains(&DataGroupNumber::Dg11) {
        read_optional_dg(&mut sm, SFI_EF_DG11)?
    } else {
        None
    };
    let additional_personal = dg11_der.as_deref().and_then(|d| parse_dg11(d).ok());

    let dg12_der = if data_groups.contains(&DataGroupNumber::Dg12) {
        read_optional_dg(&mut sm, SFI_EF_DG12)?
    } else {
        None
    };
    let additional_document = dg12_der.as_deref().and_then(|d| parse_dg12(d).ok());

    let dg14_der = if data_groups.contains(&DataGroupNumber::Dg14) {
        read_optional_dg(&mut sm, SFI_EF_DG14)?
    } else {
        None
    };
    let ca_result = dg14_der.as_deref().and_then(|dg14| {
        let parsed = Dg14Bytes::try_from(dg14).ok()?;
        let entries = parse_dg14(parsed);
        let Some(inputs) = pick_ca_ecdh_aes256_inputs(&entries) else {
            return Some(CaOutcome::NoSupportedProtocol);
        };
        run_chip_authentication_brainpool_p384(
            &mut sm,
            inputs.protocol_oid.as_bytes(),
            inputs.protocol_label,
            &inputs.public_key_point,
            inputs.key_id,
            SFI_EF_DG1.value(),
        )
        .ok()
    });

    let dg15_der = if data_groups.contains(&DataGroupNumber::Dg15) {
        read_optional_dg(&mut sm, SFI_EF_DG15)?
    } else {
        None
    };
    let aa_result = dg15_der.as_deref().and_then(|dg15| {
        let parsed = Dg15Bytes::try_from(dg15).ok()?;
        let spki = parse_dg15_spki(parsed).ok()?;
        let pubkey = extract_rsa_public_key(&spki.to_der())?;
        run_active_authentication(&mut sm, &pubkey).ok()
    });

    let sod_verification = sod_der
        .as_deref()
        .and_then(|s| EfSod::parse(s).ok())
        .and_then(|sod| sod.econtent_der)
        .and_then(|lds| LdsSecurityObject::parse(lds).ok())
        .map(|lds| {
            let mut read_groups: Vec<(DataGroupNumber, &[u8])> = vec![
                (DataGroupNumber::Dg1, dg1.as_slice()),
                (DataGroupNumber::Dg2, dg2.as_slice()),
            ];
            if let Some(bytes) = dg7_der.as_deref() {
                read_groups.push((DataGroupNumber::Dg7, bytes));
            }
            if let Some(bytes) = dg11_der.as_deref() {
                read_groups.push((DataGroupNumber::Dg11, bytes));
            }
            if let Some(bytes) = dg12_der.as_deref() {
                read_groups.push((DataGroupNumber::Dg12, bytes));
            }
            if let Some(bytes) = dg14_der.as_deref() {
                read_groups.push((DataGroupNumber::Dg14, bytes));
            }
            if let Some(bytes) = dg15_der.as_deref() {
                read_groups.push((DataGroupNumber::Dg15, bytes));
            }
            verify_sod_hashes(&lds, &read_groups)
        });

    Ok(EmrtdPersonalData {
        mrz,
        face,
        additional_personal,
        additional_document,
        signature_image,
        dg7_der,
        sod_der,
        data_groups,
        dg14_der,
        dg15_der,
        aa_result,
        ca_result,
        sod_verification,
    })
}
