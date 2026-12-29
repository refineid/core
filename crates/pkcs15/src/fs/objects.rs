// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed PKCS#15 object and directory file readers.

use refineid_apdu::iso7816::AbsolutePath;
use refineid_apdu::{Aid, CardTransport, StatusWord};
use refineid_x509::UnvalidatedCertificate;

use crate::aod::{AuthenticationObjects, AuthenticationObjectsRead};
use crate::directory::{
    ApplicationDirectory, ApplicationDirectoryRead, CertificateDirectory, CertificateDirectoryRead,
    CertificateRead, DerCertificate, EF_DIR_FID, EF_ODF_FID, FileContent, ObjectClass,
    ObjectDirectory, ObjectDirectoryRead, Pkcs15Path, PrivateKeyDirectory, PrivateKeyDirectoryRead,
};

use super::ops::Pkcs15Ops;
use super::types::{
    CertSlot, DF_ESTONIAN_PERSONAL_DATA_FID, EF_ESTONIAN_DOCUMENT_NUMBER_FID,
    EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID, EF_TOKEN_INFO_FID, PKCS15_AID, Pkcs15Error, SlotPath,
};

/// One extra byte requested past a valid document number so an overlong
/// EF.5007 is observed and rejected rather than truncated.
const OVERLONG_PROBE_SLACK: usize = 1;
/// Read cap for plain-ASCII EF.5007: one byte past a valid document number.
const DOCUMENT_NUMBER_PROBE_CAP: usize = crate::DOCUMENT_NUMBER_CHARS + OVERLONG_PROBE_SLACK;

/// Read one certificate slot, routing through the SELECT chain its
/// directory position requires.
/// Report distinct DER bytes as the file arrives. Transfer completion
/// says nothing about certificate validity.
///
/// # Errors
///
/// The same selection and file errors as [`Pkcs15Ops::read_certificate`].
pub fn read_certificate_with_progress<T: CardTransport>(
    ops: &mut T,
    slot: CertSlot,
    progress: impl FnMut(super::CertificateProgress),
) -> Result<UnvalidatedCertificate, Pkcs15Error<T::Error>> {
    match slot.path() {
        SlotPath::UnderPkcs15App => ops.select_pkcs15_application()?,
        SlotPath::UnderEsignDirectory => ops.select_esign_directory()?,
        SlotPath::UnderMf => ops.select_mf()?,
    }
    ops.select_ef(slot.fid())?;
    let bytes = super::read::read_binary_der_object(ops, slot.label(), progress)?;
    Ok(UnvalidatedCertificate::new(bytes))
}

/// Select and read a file named by `path`, applying any PKCS#15
/// `(index, length)` byte slice carried by the path.
pub(super) fn read_pkcs15_path<T: CardTransport>(
    ops: &mut T,
    path: &Pkcs15Path,
) -> Result<FileContent, Pkcs15Error<T::Error>> {
    ops.select_pkcs15_path(path)?;
    let content = ops.read_binary_confirmed()?;
    content
        .apply_path_slice(path.slice())
        .ok_or(Pkcs15Error::InvalidData("PKCS#15 path slice"))
}

/// Read and validate EF.DIR (`3F00/2F00`).
pub(super) fn read_application_directory<T: CardTransport>(
    ops: &mut T,
) -> Result<ApplicationDirectory, Pkcs15Error<T::Error>> {
    ops.select_mf()?;
    ops.select_ef(EF_DIR_FID)?;
    let content = ops.read_binary_confirmed()?;
    match ApplicationDirectory::of(content) {
        ApplicationDirectoryRead::Parsed(directory) => Ok(directory),
        ApplicationDirectoryRead::Incomplete | ApplicationDirectoryRead::Malformed => {
            Err(Pkcs15Error::InvalidData("EF.DIR"))
        }
    }
}

/// Read and validate EF.ODF (`5031`) under `aid`.
pub(super) fn read_object_directory<T: CardTransport>(
    ops: &mut T,
    aid: &Aid,
) -> Result<ObjectDirectory, Pkcs15Error<T::Error>> {
    ops.select_application(aid)?;
    ops.select_ef(EF_ODF_FID)?;
    let content = ops.read_binary_confirmed()?;
    match ObjectDirectory::of(content) {
        ObjectDirectoryRead::Parsed(directory) => Ok(directory),
        ObjectDirectoryRead::Incomplete | ObjectDirectoryRead::Malformed => {
            Err(Pkcs15Error::InvalidData("EF.ODF"))
        }
    }
}

/// Read and validate an EF.CDF file at `path`.
pub(super) fn read_certificate_directory_at<T: CardTransport>(
    ops: &mut T,
    path: &Pkcs15Path,
) -> Result<CertificateDirectory, Pkcs15Error<T::Error>> {
    let content = ops.read_pkcs15_path(path)?;
    match CertificateDirectory::of(content) {
        CertificateDirectoryRead::Parsed(directory) => Ok(directory),
        CertificateDirectoryRead::Incomplete | CertificateDirectoryRead::Malformed => {
            Err(Pkcs15Error::InvalidData("EF.CDF"))
        }
    }
}

/// Read and validate an EF.PrKDF file at `path`.
pub(super) fn read_private_key_directory_at<T: CardTransport>(
    ops: &mut T,
    path: &Pkcs15Path,
) -> Result<PrivateKeyDirectory, Pkcs15Error<T::Error>> {
    let content = ops.read_pkcs15_path(path)?;
    match PrivateKeyDirectory::of(content) {
        PrivateKeyDirectoryRead::Parsed(directory) => Ok(directory),
        PrivateKeyDirectoryRead::Incomplete | PrivateKeyDirectoryRead::Malformed => {
            Err(Pkcs15Error::InvalidData("EF.PrKDF"))
        }
    }
}

/// Read and validate an EF.AOD file at `path`.
pub(super) fn read_authentication_objects_at<T: CardTransport>(
    ops: &mut T,
    path: &Pkcs15Path,
) -> Result<AuthenticationObjects, Pkcs15Error<T::Error>> {
    let content = ops.read_pkcs15_path(path)?;
    match AuthenticationObjects::of(content) {
        AuthenticationObjectsRead::Parsed(objects) => Ok(objects),
        AuthenticationObjectsRead::Incomplete | AuthenticationObjectsRead::Malformed(_) => {
            Err(Pkcs15Error::InvalidData("EF.AOD"))
        }
    }
}

/// Read and validate a complete single-SEQUENCE DER certificate at
/// `path`.
pub(super) fn read_certificate_at<T: CardTransport>(
    ops: &mut T,
    path: &Pkcs15Path,
) -> Result<DerCertificate, Pkcs15Error<T::Error>> {
    let content = ops.read_pkcs15_path(path)?;
    match DerCertificate::of(content) {
        CertificateRead::Complete(certificate) => Ok(certificate),
        CertificateRead::Incomplete | CertificateRead::NotOneObject => {
            Err(Pkcs15Error::InvalidData("certificate"))
        }
    }
}

/// Read and parse EF.AOD under the PKCS#15 application.
///
/// Tries the FINEID identifier (EF.4401) first; when EF.4401 answers
/// [`StatusWord::FileNotFound`], reads EF.ODF (`5031`) and follows the
/// `AuthObjects` path(s) the card publishes there. Leaves the PKCS#15
/// application DF active on success.
pub(super) fn read_authentication_objects<T: CardTransport>(
    ops: &mut T,
) -> Result<AuthenticationObjects, Pkcs15Error<T::Error>> {
    let aid = Aid::from_slice(PKCS15_AID).map_err(Pkcs15Error::Aid)?;
    ops.select_application(&aid)?;
    match ops.select_ef(crate::EF_AOD_FID) {
        Ok(()) => {
            let content = ops.read_binary_confirmed()?;
            return match AuthenticationObjects::of(content) {
                AuthenticationObjectsRead::Parsed(objects) => Ok(objects),
                AuthenticationObjectsRead::Incomplete | AuthenticationObjectsRead::Malformed(_) => {
                    Err(Pkcs15Error::InvalidData("EF.AOD"))
                }
            };
        }
        Err(Pkcs15Error::Status(StatusWord::FileNotFound)) => {}
        Err(error) => return Err(error),
    }
    let odf = ops.read_object_directory(&aid)?;
    let Some(paths) = odf.plain_file_paths(ObjectClass::AuthObjects) else {
        return Err(Pkcs15Error::Status(StatusWord::FileNotFound));
    };
    let owned_paths: Vec<Pkcs15Path> = paths.into_iter().cloned().collect();
    let mut aod_list = Vec::with_capacity(owned_paths.len());
    for path in &owned_paths {
        if !path.is_absolute_from_mf() {
            ops.select_application(&aid)?;
        }
        aod_list.push(ops.read_authentication_objects_at(path)?);
    }
    ops.select_application(&aid)?;
    Ok(AuthenticationObjects::merge(aod_list))
}

/// Read and parse EF.TokenInfo under `aid`.
pub(super) fn read_token_info_in_application<T: CardTransport>(
    ops: &mut T,
    aid: &Aid,
) -> Result<crate::TokenInfo, Pkcs15Error<T::Error>> {
    ops.select_application(aid)?;
    ops.select_ef(EF_TOKEN_INFO_FID)?;
    let bytes = ops.read_binary_der_object("EF.TokenInfo")?;
    crate::TokenInfo::parse(&bytes).map_err(|_parse_error| Pkcs15Error::InvalidData("EF.TokenInfo"))
}

/// Read and parse EF.TokenInfo under the standard [`PKCS15_AID`].
pub(super) fn read_token_info<T: CardTransport>(
    ops: &mut T,
) -> Result<crate::TokenInfo, Pkcs15Error<T::Error>> {
    let aid = Aid::from_slice(PKCS15_AID).map_err(Pkcs15Error::Aid)?;
    ops.read_token_info_in_application(&aid)
}

/// Read the Estonian document number from EF.5007 (2025) or EF.D003
/// (earlier platforms).
pub(super) fn read_document_number<T: CardTransport>(
    ops: &mut T,
) -> Result<crate::DocumentNumber, Pkcs15Error<T::Error>> {
    let current = AbsolutePath::new(vec![
        DF_ESTONIAN_PERSONAL_DATA_FID,
        EF_ESTONIAN_DOCUMENT_NUMBER_FID,
    ])
    .map_err(|_path_err| Pkcs15Error::InvalidData("EF.5007"))?;
    match ops.select_path(&current) {
        Ok(()) => {
            let bytes = ops.read_binary_to_end(Some(DOCUMENT_NUMBER_PROBE_CAP))?;
            return crate::DocumentNumber::from_ascii(&bytes)
                .map_err(|_parse_error| Pkcs15Error::InvalidData("EF.5007"));
        }
        Err(Pkcs15Error::Status(StatusWord::FileNotFound | StatusWord::WrongParametersP1P2)) => {}
        Err(error) => return Err(error),
    }
    ops.select_mf()?;
    ops.select_ef(EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID)?;
    let bytes = ops.read_binary_der_object("EF.D003")?;
    crate::DocumentNumber::parse_tlv(&bytes)
        .map_err(|_parse_error| Pkcs15Error::InvalidData("EF.D003"))
}
