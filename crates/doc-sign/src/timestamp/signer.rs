// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! TSA signer selection, certificate profile, and CMS authentication.

use super::TimestampError;
use super::ess::verify_signing_certificate_attribute;
use super::extensions::parse_extensions;
use super::tst_info::{TsaName, TstInfo};
use crate::cms::{RevocationInfoChoice, SignedData, SignerIdentifier};
use crate::validation::ValidationMaterial;
use refineid_cms::oid::known;
use refineid_cms::x509::{Certificate, DateTime, OwnedCert};

/// Authenticated fields recovered while checking one timestamp token.
pub(super) struct VerifiedBinding {
    /// The CMS signer certificate.
    pub(super) signer_certificate: OwnedCert,
    /// Distinct parseable certificates carried by CMS.
    pub(super) embedded_certificates: Vec<OwnedCert>,
    /// The revocation answers carried by CMS.
    pub(super) embedded_revocation: ValidationMaterial,
    /// Authenticated `TSTInfo.genTime`.
    pub(super) generated_at: DateTime,
}

/// Select the signer the token names, check that it signed the token,
/// that the ESS attribute binds it, and that it was fit to timestamp
/// at `genTime`.
pub(super) fn authenticate_signer(
    signed_data: &SignedData<'_>,
    tst_info: &TstInfo<'_>,
) -> Result<VerifiedBinding, TimestampError> {
    let signer = select_signer_certificate(signed_data)?;
    {
        let certificate = signer.view();
        if let Some(tsa) = tst_info.tsa
            && !tsa_name_matches_certificate(tsa, certificate)?
        {
            return Err(TimestampError::TsaNameMismatch);
        }
        signed_data
            .verify(certificate.spki)
            .map_err(|_ignored| TimestampError::TokenSignatureInvalid)?;
        verify_signing_certificate_attribute(signed_data, &certificate)?;
        tsa_certificate_is_usable(&certificate, tst_info.gen_time)?;
    }
    let mut embedded_revocation = ValidationMaterial::default();
    for choice in signed_data.revocation_info() {
        match choice.choice() {
            RevocationInfoChoice::Crl(der) => embedded_revocation.crls.push(der.to_vec()),
            RevocationInfoChoice::OcspResponse(der) => {
                embedded_revocation.ocsp_responses.push(der.to_vec());
            }
            RevocationInfoChoice::Other { .. } => {}
        }
    }
    Ok(VerifiedBinding {
        signer_certificate: signer,
        embedded_certificates: parseable_embedded_certificates(signed_data),
        embedded_revocation,
        generated_at: tst_info.gen_time,
    })
}

/// Retain parseable CMS certificates while removing byte-identical repeats.
fn parseable_embedded_certificates(signed_data: &SignedData<'_>) -> Vec<OwnedCert> {
    let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    signed_data
        .certificates()
        .iter()
        .filter(|der| seen.insert(der))
        .filter_map(|der| OwnedCert::from_der(der).ok())
        .collect()
}

/// Select exactly one distinct embedded certificate by CMS SID.
///
/// Returns the owned certificate; callers bind its borrowed view
/// (`owned.view()`) once.
pub(crate) fn select_signer_certificate(
    signed_data: &SignedData<'_>,
) -> Result<OwnedCert, TimestampError> {
    let mut matches = Vec::new();
    for cert_der in signed_data.certificates() {
        let Ok(owned) = OwnedCert::from_der(cert_der) else {
            continue;
        };
        let certificate = owned.view();
        if !certificate_matches_sid(&certificate, signed_data.signer().signer_identifier())? {
            continue;
        }
        if !matches
            .iter()
            .any(|existing: &OwnedCert| existing.to_der() == *cert_der)
        {
            matches.push(owned);
        }
    }
    if matches.len() > 1 {
        return Err(TimestampError::AmbiguousTsaCertificate);
    }
    matches
        .pop()
        .ok_or(TimestampError::NoMatchingTsaCertificate)
}

/// Match the two CMS `SignerIdentifier` alternatives.
fn certificate_matches_sid(
    certificate: &Certificate<'_>,
    sid: SignerIdentifier<'_>,
) -> Result<bool, TimestampError> {
    match sid {
        SignerIdentifier::IssuerAndSerialNumber {
            issuer_der,
            serial_number,
        } => Ok(certificate.issuer.to_der() == issuer_der
            && certificate.serial_der.as_bytes() == serial_number),
        SignerIdentifier::SubjectKeyIdentifier(wanted) => {
            let encoded = certificate.extensions_der();
            let Some(extensions) = encoded.as_deref() else {
                return Ok(false);
            };
            let parsed = parse_extensions(extensions)?;
            Ok(parsed.subject_key_identifier == Some(wanted))
        }
    }
}

/// Enforce the RFC 3161 TSA certificate profile at authenticated genTime.
pub(super) fn tsa_certificate_is_usable(
    certificate: &Certificate<'_>,
    gen_time: DateTime,
) -> Result<(), TimestampError> {
    if gen_time < certificate.not_before || certificate.not_after < gen_time {
        return Err(TimestampError::NoUsableTsaCertificate);
    }
    let encoded = certificate.extensions_der();
    let extensions = encoded
        .as_deref()
        .ok_or(TimestampError::NoUsableTsaCertificate)?;
    let extensions =
        parse_extensions(extensions).map_err(|_ignored| TimestampError::NoUsableTsaCertificate)?;
    if extensions.basic_constraints_ca {
        return Err(TimestampError::NoUsableTsaCertificate);
    }
    let eku = extensions
        .extended_key_usage
        .ok_or(TimestampError::NoUsableTsaCertificate)?;
    if !eku.critical || eku.oids.as_slice() != [known::KP_TIME_STAMPING] {
        return Err(TimestampError::NoUsableTsaCertificate);
    }
    if let Some(usage) = extensions.key_usage
        && (!usage.allows_timestamp_signature || usage.allows_ca_signing)
    {
        return Err(TimestampError::NoUsableTsaCertificate);
    }
    Ok(())
}

/// Compare a retained `TSTInfo.tsa` name to the selected CMS signer.
/// Only name forms with an exact comparison are retained by the parser.
pub(super) fn tsa_name_matches_certificate(
    tsa: TsaName<'_>,
    certificate: Certificate<'_>,
) -> Result<bool, TimestampError> {
    match tsa {
        TsaName::DirectoryName(name_der) => Ok(name_der == certificate.subject.to_der()),
        TsaName::Rfc822Name(mailbox) => {
            let encoded = certificate.extensions_der();
            let Some(extensions) = encoded.as_deref() else {
                return Ok(false);
            };
            let parsed = parse_extensions(extensions)?;
            Ok(parsed.subject_alt_rfc822_names.contains(&mailbox))
        }
    }
}
