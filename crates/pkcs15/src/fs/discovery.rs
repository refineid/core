// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Application and credential-profile discovery over ISO/IEC 7816-15 directories.

use refineid_apdu::{Aid, CardTransport, StatusWord};

use crate::aod::{AuthenticationObjects, PasswordObject};
use crate::directory::{
    ApplicationLabel, AuthenticationCredentialLookup, AuthenticationKeyReference,
    CertificateDirectory, CredentialDirectory, DirectoryLookup, DiscoveredAuthenticationProfile,
    DiscoveredQualifiedSignatureProfile, ESTONIAN_EID_APPLICATION_LABEL, ObjectClass,
    ObjectDirectory, ObjectIdentifier, Pkcs15Path, PrivateKeyDirectory, QualifiedKeyReference,
    QualifiedSignatureCredentialLookup,
};

use super::ops::Pkcs15Ops;
use super::types::Pkcs15Error;

/// Look up the single AID published in EF.DIR under `label`.
pub(super) fn discover_application_by_label<T: CardTransport>(
    ops: &mut T,
    label: &ApplicationLabel,
) -> Result<Aid, Pkcs15Error<T::Error>> {
    let directory = ops.read_application_directory()?;
    match directory.identifier_labelled(label) {
        DirectoryLookup::Identified(aid) => Ok(aid),
        DirectoryLookup::Absent => Err(Pkcs15Error::Status(StatusWord::FileNotFound)),
        DirectoryLookup::Ambiguous => Err(Pkcs15Error::InvalidData("EF.DIR")),
    }
}

/// Extract plain-file paths for `class` from `odf`, rejecting any
/// non-plain or absent path encoding as malformed EF.ODF.
fn odf_plain_paths<E>(
    odf: &ObjectDirectory,
    class: ObjectClass,
) -> Result<Vec<Pkcs15Path>, Pkcs15Error<E>> {
    odf.plain_file_paths(class)
        .ok_or(Pkcs15Error::InvalidData("EF.ODF"))
        .map(|paths| paths.into_iter().cloned().collect())
}

/// Read EF.ODF, EF.CDF, and EF.PrKDF under `aid` and pair them into a
/// [`CredentialDirectory`], returning the `AuthObjects` paths as well.
fn load_credential_directory<T: CardTransport>(
    ops: &mut T,
    aid: &Aid,
) -> Result<(CredentialDirectory, Vec<Pkcs15Path>), Pkcs15Error<T::Error>> {
    let odf = ops.read_object_directory(aid)?;
    let cdf_paths = odf_plain_paths(&odf, ObjectClass::Certificates)?;
    let prkdf_paths = odf_plain_paths(&odf, ObjectClass::PrivateKeys)?;
    let aod_paths = odf_plain_paths(&odf, ObjectClass::AuthObjects)?;

    let mut cdfs = Vec::with_capacity(cdf_paths.len());
    for path in &cdf_paths {
        if !path.is_absolute_from_mf() {
            ops.select_application(aid)?;
        }
        cdfs.push(ops.read_certificate_directory_at(path)?);
    }
    let certificates = CertificateDirectory::merge(cdfs);

    let mut prkdfs = Vec::with_capacity(prkdf_paths.len());
    for path in &prkdf_paths {
        if !path.is_absolute_from_mf() {
            ops.select_application(aid)?;
        }
        prkdfs.push(ops.read_private_key_directory_at(path)?);
    }
    let private_keys = PrivateKeyDirectory::merge(prkdfs);

    let credentials = CredentialDirectory::of(&certificates, &private_keys)
        .map_err(|_pair_err| Pkcs15Error::InvalidData("credential directory"))?;
    Ok((credentials, aod_paths))
}

/// Read every `EF.AOD` in `aod_paths`, locate the unique non-unblocking
/// PIN matching `pin_auth_id`, its declaring `EF.AOD` path, and any
/// protecting unblocking PUK.
fn resolve_pin_and_puk<T: CardTransport>(
    ops: &mut T,
    aid: &Aid,
    aod_paths: &[Pkcs15Path],
    pin_auth_id: &ObjectIdentifier,
) -> Result<(Pkcs15Path, PasswordObject, Option<PasswordObject>), Pkcs15Error<T::Error>> {
    let mut aod_files = Vec::with_capacity(aod_paths.len());
    let mut aod_list = Vec::with_capacity(aod_paths.len());
    for path in aod_paths {
        if !path.is_absolute_from_mf() {
            ops.select_application(aid)?;
        }
        let objects = ops.read_authentication_objects_at(path)?;
        aod_files.push((path.clone(), objects.clone()));
        aod_list.push(objects);
    }
    let all_aod = AuthenticationObjects::merge(aod_list);
    let pin = all_aod
        .unique_by_auth_id(pin_auth_id)
        .cloned()
        .ok_or(Pkcs15Error::InvalidData("EF.AOD"))?;
    if pin.flags().unblocking_password() {
        return Err(Pkcs15Error::InvalidData("EF.AOD"));
    }
    let aod_path = aod_files
        .into_iter()
        .find_map(|(path, objects)| objects.unique_by_auth_id(pin_auth_id).map(|_| path))
        .ok_or(Pkcs15Error::InvalidData("EF.AOD"))?;
    let puk = pin.protecting_auth_id().and_then(|puk_id| {
        all_aod
            .unique_by_auth_id(puk_id)
            .filter(|object| object.flags().unblocking_password())
            .cloned()
    });
    Ok((aod_path, pin, puk))
}

/// Look up the Estonian eID application AID in EF.DIR.
pub(super) fn estonian_application_aid<T: CardTransport>(
    ops: &mut T,
) -> Result<Aid, Pkcs15Error<T::Error>> {
    let label = ESTONIAN_EID_APPLICATION_LABEL
        .parse::<ApplicationLabel>()
        .map_err(|_empty| Pkcs15Error::InvalidData("EF.DIR"))?;
    ops.discover_application_by_label(&label)
}

/// Discover the authentication profile for any ISO/IEC 7816-15
/// application identified by `aid`.
pub(super) fn discover_authentication_profile<T: CardTransport>(
    ops: &mut T,
    aid: &Aid,
) -> Result<DiscoveredAuthenticationProfile, Pkcs15Error<T::Error>> {
    let (credentials, aod_paths) = load_credential_directory(ops, aid)?;
    let AuthenticationCredentialLookup::Unique(auth_cred) =
        credentials.unique_authentication_credential()
    else {
        return Err(Pkcs15Error::InvalidData("authentication credential"));
    };
    if !auth_cred.certificate().is_x509() {
        return Err(Pkcs15Error::InvalidData("authentication certificate"));
    }
    let auth_cert_path = auth_cred
        .path()
        .cloned()
        .ok_or(Pkcs15Error::InvalidData("authentication certificate path"))?;
    let auth_key_reference = auth_cred
        .key_reference()
        .ok_or(Pkcs15Error::InvalidData("authentication key reference"))?;
    let pin1_auth_id = auth_cred
        .key()
        .auth_id()
        .cloned()
        .ok_or(Pkcs15Error::InvalidData("authentication key authId"))?;

    let (aod_path, pin1, puk) = resolve_pin_and_puk(ops, aid, &aod_paths, &pin1_auth_id)?;
    ops.select_application(aid)?;
    Ok(DiscoveredAuthenticationProfile::new(
        aid.clone(),
        auth_cert_path,
        AuthenticationKeyReference::of(auth_key_reference),
        aod_path,
        pin1_auth_id,
        pin1,
        puk,
    ))
}

/// Discover the Estonian eID authentication profile via EF.DIR
/// (`"Estonian eID"`).
pub(super) fn discover_estonian_authentication_profile<T: CardTransport>(
    ops: &mut T,
) -> Result<DiscoveredAuthenticationProfile, Pkcs15Error<T::Error>> {
    let aid = estonian_application_aid(ops)?;
    ops.discover_authentication_profile(&aid)
}

/// Discover the qualified-signature profile for any ISO/IEC 7816-15
/// application identified by `aid`.
pub(super) fn discover_qualified_signature_profile<T: CardTransport>(
    ops: &mut T,
    aid: &Aid,
) -> Result<DiscoveredQualifiedSignatureProfile, Pkcs15Error<T::Error>> {
    let (credentials, aod_paths) = load_credential_directory(ops, aid)?;
    let QualifiedSignatureCredentialLookup::Unique(sign_cred) =
        credentials.unique_qualified_signature_credential()
    else {
        return Err(Pkcs15Error::InvalidData("qualified signature credential"));
    };
    if !sign_cred.certificate().is_x509() {
        return Err(Pkcs15Error::InvalidData("qualified signature certificate"));
    }
    let sign_cert_path = sign_cred.path().cloned().ok_or(Pkcs15Error::InvalidData(
        "qualified signature certificate path",
    ))?;
    let sign_key_reference = sign_cred.key_reference().ok_or(Pkcs15Error::InvalidData(
        "qualified signature key reference",
    ))?;
    let pin2_auth_id = sign_cred
        .key()
        .auth_id()
        .cloned()
        .ok_or(Pkcs15Error::InvalidData("qualified signature key authId"))?;

    let (aod_path, pin2, puk) = resolve_pin_and_puk(ops, aid, &aod_paths, &pin2_auth_id)?;
    ops.select_application(aid)?;
    Ok(DiscoveredQualifiedSignatureProfile::new(
        aid.clone(),
        sign_cert_path,
        QualifiedKeyReference::of(sign_key_reference),
        aod_path,
        pin2_auth_id,
        pin2,
        puk,
    ))
}

/// Discover the Estonian eID qualified-signature profile via EF.DIR
/// (`"Estonian eID"`).
pub(super) fn discover_estonian_qualified_signature_profile<T: CardTransport>(
    ops: &mut T,
) -> Result<DiscoveredQualifiedSignatureProfile, Pkcs15Error<T::Error>> {
    let aid = estonian_application_aid(ops)?;
    ops.discover_qualified_signature_profile(&aid)
}
