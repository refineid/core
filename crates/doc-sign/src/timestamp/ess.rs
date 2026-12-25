// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! ESS `signingCertificate` and `signingCertificateV2` attribute verification.

use super::TimestampError;
use super::asn1::{
    TAG_DIRECTORY_NAME, nonnegative_der_integer, parse_algorithm_identifier, parse_exact,
};
use crate::ber::{BerTag, BerTlvIter, Integer, OctetString, Sequence};
use crate::cms::{CmsAttribute, SignedData};
use refineid_cms::oid::known;
use refineid_cms::x509::Certificate;
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha384, Sha512};

/// ESS certificate-hash algorithm.
#[derive(Debug, Clone, Copy)]
enum EssHashAlgorithm {
    /// SHA-1, fixed by `ESSCertID`.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl EssHashAlgorithm {
    /// Digest a complete certificate DER value.
    fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            // ESSCertID (RFC 5035 s4) fixes SHA-1 as the
            // signer-cert identifier; verifiers must implement it
            // to check existing signatures. New signatures use
            // SHA-256 (see `cades` ESSCertIDv2).
            // codeql[rust/weak-sensitive-data-hashing]: RFC 5035 s4 ESSCertID verifies legacy public-certificate hashes.
            Self::Sha1 => Sha1::digest(input).to_vec(),
            Self::Sha256 => Sha256::digest(input).to_vec(),
            Self::Sha384 => Sha384::digest(input).to_vec(),
            Self::Sha512 => Sha512::digest(input).to_vec(),
        }
    }
}

/// Parsed ESS certificate reference.
struct EssCertificateReference<'a> {
    /// Certificate digest algorithm.
    hash_algorithm: EssHashAlgorithm,
    /// Certificate digest bytes.
    cert_hash: &'a [u8],
    /// Optional `IssuerSerial` SEQUENCE body.
    issuer_serial: Option<&'a [u8]>,
}

/// Verify the unique signed `signingCertificate` or
/// `signingCertificateV2` attribute against the selected signer.
pub(crate) fn verify_signing_certificate_attribute(
    signed_data: &SignedData<'_>,
    certificate: &Certificate<'_>,
) -> Result<(), TimestampError> {
    let v1: Vec<&CmsAttribute<'_>> = signed_data
        .signer()
        .signed_attributes()
        .iter()
        .filter(|attribute| attribute.oid == crate::oids::SIGNING_CERTIFICATE)
        .collect();
    let v2: Vec<&CmsAttribute<'_>> = signed_data
        .signer()
        .signed_attributes()
        .iter()
        .filter(|attribute| attribute.oid == crate::oids::SIGNING_CERTIFICATE_V2)
        .collect();
    let (attribute, v2) = match (v1.as_slice(), v2.as_slice()) {
        ([attribute], []) => (*attribute, false),
        ([], [attribute]) => (*attribute, true),
        _ => return Err(TimestampError::SigningCertificateAttributeInvalid),
    };

    let value = parse_exact::<Sequence>(
        attribute.values_der,
        "ESS attribute must have exactly one value",
    )
    .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let mut fields = value.iter_children();
    let certs = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;

    let mut references = certs.iter_children();
    let first = references
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let first = parse_ess_certificate_reference(first.value(), v2)?;
    if first.hash_algorithm.digest(&certificate.to_der()) != first.cert_hash {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    if let Some(issuer_serial) = first.issuer_serial
        && !issuer_serial_matches(issuer_serial, certificate)?
    {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    for reference in references {
        let reference = reference
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        parse_ess_certificate_reference(reference.value(), v2)?;
    }

    if let Some(policies) = fields.next() {
        let policies = policies
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        let mut count = 0_usize;
        for policy in policies.iter_children() {
            policy
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
                .expect::<Sequence>()
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
            count = count.saturating_add(1);
        }
        if count == 0 {
            return Err(TimestampError::SigningCertificateAttributeInvalid);
        }
    }
    if fields.next().is_some() {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    Ok(())
}

/// Parse one `ESSCertID` or `ESSCertIDv2`.
fn parse_ess_certificate_reference(
    body: &[u8],
    v2: bool,
) -> Result<EssCertificateReference<'_>, TimestampError> {
    let mut fields = BerTlvIter::new(body);
    let first = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let (hash_algorithm, cert_hash) = if v2 && first.tag() == <Sequence as BerTag>::TAG {
        let algorithm = first
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        let oid = parse_algorithm_identifier(algorithm.value())
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        let algorithm = match oid.value() {
            value if value == known::SHA256.as_bytes() => EssHashAlgorithm::Sha256,
            value if value == known::SHA384.as_bytes() => EssHashAlgorithm::Sha384,
            value if value == known::SHA512.as_bytes() => EssHashAlgorithm::Sha512,
            _ => return Err(TimestampError::SigningCertificateAttributeInvalid),
        };
        let hash = fields
            .next()
            .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
            .expect::<OctetString>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        (algorithm, hash.value())
    } else {
        let hash = first
            .expect::<OctetString>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        (
            if v2 {
                EssHashAlgorithm::Sha256
            } else {
                EssHashAlgorithm::Sha1
            },
            hash.value(),
        )
    };
    if cert_hash.is_empty() {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    let issuer_serial = match fields.next() {
        None => None,
        Some(issuer_serial) => Some(
            issuer_serial
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
                .expect::<Sequence>()
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
                .value(),
        ),
    };
    if fields.next().is_some() {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    if let Some(issuer_serial) = issuer_serial {
        validate_issuer_serial(issuer_serial)?;
    }
    Ok(EssCertificateReference {
        hash_algorithm,
        cert_hash,
        issuer_serial,
    })
}

/// Validate an ESS `IssuerSerial` structurally.
fn validate_issuer_serial(body: &[u8]) -> Result<(), TimestampError> {
    let mut fields = BerTlvIter::new(body);
    let names = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let mut name_count = 0_usize;
    for name in names.iter_children() {
        let name = name.map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        if name.tag() == TAG_DIRECTORY_NAME {
            parse_exact::<Sequence>(name.value(), "ESS directoryName malformed")
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        }
        name_count = name_count.saturating_add(1);
    }
    let serial = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Integer>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    if name_count == 0 || !nonnegative_der_integer(serial.value()) || fields.next().is_some() {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    Ok(())
}

/// Compare an optional ESS `IssuerSerial` with the selected certificate.
fn issuer_serial_matches(
    body: &[u8],
    certificate: &Certificate<'_>,
) -> Result<bool, TimestampError> {
    validate_issuer_serial(body)?;
    let mut fields = BerTlvIter::new(body);
    let names = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let issuer_matches = names.iter_children().any(|name| {
        name.is_ok_and(|name| {
            name.tag() == TAG_DIRECTORY_NAME && name.value() == certificate.issuer.to_der()
        })
    });
    let serial = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Integer>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    Ok(issuer_matches && serial.value() == certificate.serial_der.as_bytes())
}
