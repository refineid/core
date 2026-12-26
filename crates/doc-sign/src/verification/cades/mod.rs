// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Verifying one CMS `SignedData` in the `CAdES` profile.
//!
//! [`CadesSignature::parse`] reads the structure once through
//! [`refineid_cms`]'s border, selects the signer certificate and
//! gathers the validation material the structure carries;
//! [`CadesSignature::verify`] judges it against the signed content and
//! reports the facts separately: whether the content is the one
//! signed, whether the signature and its certificate binding hold, and
//! which signature timestamps there are, each with the octets its
//! imprint must digest. Timestamp tokens are verified by the caller.
//!
//! # Conformance
//!
//! - RFC 5652: `SignedData` with one `SignerInfo`, and the signature
//!   over the DER `SET OF` signed attributes (sec.5.4). The digest and
//!   signature algorithms, their parameters, the fit of the key to the
//!   scheme and the shape of the signature value are refined by
//!   [`refineid_cms::signed_data`].
//! - `ETSI EN 319 122-1` V1.3.1 clause 5.1: `content-type` is `id-data`
//!   and `message-digest` equals the digest of the signed content.
//! - `ETSI EN 319 122-1` V1.3.1 clause 5.2.2 and RFC 5035: the ESS
//!   `signing-certificate` or `signing-certificate-v2` attribute binds
//!   the signer certificate. `ETSI EN 319 142-2` V1.2.1 clause 4.2.3
//!   c) ignores that reference in the plain CMS profile, so the caller
//!   says whether it is required ([`EssBinding`]).
//! - `ETSI EN 319 122-1` V1.3.1 clause 5.3: each `signature-time-stamp`
//!   token's `messageImprint` is computed over the octets of
//!   `SignerInfo.signature`. No other attribute counts as a signature
//!   timestamp.
//! - `ETSI EN 319 122-1` V1.3.1 clauses 5.5.2 and 5.5.3: each
//!   `archive-time-stamp-v3` attribute holds exactly one value, and its
//!   token carries one `ats-hash-index-v3`
//!   unsigned attribute; every hash it lists must be the hash, under
//!   its `hashIndAlgorithm`, of a certificate, a revocation value or an
//!   unsigned attribute value present in the signature, and the token's
//!   imprint is computed over the `eContentType`, the hash of the
//!   signed data, the `SignerInfo` fields `version` through `signature`
//!   and the index, in that order. The token is verified by the caller.
//! - RFC 5126 sec.6.4.1: `archive-time-stamp` (v2) attributes are
//!   counted, not verified.
//! - `ETSI EN 319 122-2` level LT: the validation material travels in
//!   `SignedData.certificates` and `SignedData.crls`, OCSP responses as
//!   `id-ri-ocsp-response` (RFC 5940).

mod archive;

#[cfg(test)]
mod tests;

pub use archive::{ArchiveImprint, ArchiveTimestampV3, CadesArchiveTimestamp};

use crate::ber::BerTlvAny;
use crate::cades::DigestAlgorithm;
use crate::cms::{CmsAttribute, CmsError, OwnedSignedData, RevocationInfoChoice, SignedData};
use crate::timestamp::{
    TimestampError, select_signer_certificate, verify_signing_certificate_attribute,
};
use crate::validation::ValidationMaterial;
use archive::{MALFORMED_ARCHIVE_ATTRIBUTE, archive_timestamp_v3};
use refineid_cms::oid::{Oid, known};
use refineid_cms::x509::{DateTime, OwnedCert};

/// Why a structure is not a `CAdES` signature this reader verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CadesReadError {
    /// The bytes are not a CMS `SignedData` with exactly one
    /// `SignerInfo` whose algorithms the CMS border accepts.
    Cms(CmsError),
    /// The `SignerInfo` carries no signed attributes, which
    /// `ETSI EN 319 122-1` clause 5.1 makes mandatory.
    NoSignedAttributes,
    /// No embedded certificate matches the `SignerIdentifier`.
    SignerCertificateMissing,
    /// More than one distinct embedded certificate matches the
    /// `SignerIdentifier`.
    SignerCertificateAmbiguous,
}

impl core::fmt::Display for CadesReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cms(error) => write!(f, "not a supported CMS signature: {error}"),
            Self::NoSignedAttributes => f.write_str("the signer has no signed attributes"),
            Self::SignerCertificateMissing => f.write_str("the signer certificate is not embedded"),
            Self::SignerCertificateAmbiguous => {
                f.write_str("several embedded certificates match the signer")
            }
        }
    }
}

impl core::error::Error for CadesReadError {}

/// Where the signed content is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content<'a> {
    /// `eContent` is inside the structure.
    Attached,
    /// The content is outside the structure: the octets the signature
    /// claims to cover.
    Detached {
        /// The external content.
        content: &'a [u8],
    },
}

/// Whether the ESS signing-certificate attribute must bind the signer
/// certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EssBinding {
    /// `CAdES` and `PAdES` baseline: the attribute must be present and
    /// hash the signer certificate.
    Required,
    /// The plain CMS profile of `ETSI EN 319 142-2` clause 4.2.3 c): the
    /// attribute is not consulted.
    NotRequired,
}

/// One `signature-time-stamp` token and the octets its imprint must
/// digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CadesTimestamp {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    token: Vec<u8>,
    /// `SignerInfo.signature`.
    imprint_input: Vec<u8>,
}

impl CadesTimestamp {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The octets the token's message imprint must digest: the
    /// `SignerInfo.signature` value (`ETSI EN 319 122-1` clause 5.3).
    #[must_use]
    pub fn imprint_input(&self) -> &[u8] {
        &self.imprint_input
    }
}

/// The facts [`CadesSignature::verify`] establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CadesVerdict {
    /// The `message-digest` attribute equals the digest of the content.
    pub document_intact: bool,
    /// The signature verifies over the signed attributes under the
    /// signer key, `content-type` is `id-data`, and, when required, the
    /// ESS attribute binds the signer certificate.
    pub signature_valid: bool,
    /// The `signature-time-stamp` tokens, in encoded order.
    pub signature_timestamps: Vec<CadesTimestamp>,
    /// The `archive-time-stamp-v3` and `archive-time-stamp` (v2)
    /// tokens, in encoded order.
    pub archive_timestamps: Vec<CadesArchiveTimestamp>,
}

/// One parsed `CAdES` signature: the structure, its signer certificate
/// and the material it embeds.
#[derive(Debug, Clone)]
pub struct CadesSignature {
    /// The structure, accepted by the CMS border.
    signed_data: OwnedSignedData,
    /// `SignerInfo.digestAlgorithm`.
    digest_algorithm: DigestAlgorithm,
    /// The embedded certificate the `SignerIdentifier` selects.
    signer_certificate: OwnedCert,
    /// Chain certificates and revocation answers from the structure.
    embedded_material: ValidationMaterial,
    /// Whether a `signing-time` signed attribute is present.
    has_signing_time: bool,
    /// The `signing-time` value, when exactly one attribute holds
    /// exactly one readable value.
    signing_time: Option<DateTime>,
}

impl CadesSignature {
    /// Parse `cms` and select its signer certificate.
    ///
    /// # Errors
    /// [`CadesReadError`] when the structure is not a one-signer
    /// `SignedData` the CMS border accepts (SHA-256, SHA-384 or SHA-512
    /// digests only), carries no signed attributes, or does not embed
    /// its signer certificate exactly once.
    pub fn parse(cms: &[u8]) -> Result<Self, CadesReadError> {
        let signed_data = OwnedSignedData::from_der(cms).map_err(CadesReadError::Cms)?;
        let (
            digest_algorithm,
            signer_certificate,
            embedded_material,
            has_signing_time,
            signing_time,
        ) = {
            let signed = signed_data.view();
            let signer = signed.signer();
            if signer.signed_attributes_der().is_none() {
                return Err(CadesReadError::NoSignedAttributes);
            }
            let digest_algorithm = DigestAlgorithm::from_cms(signer.digest_algorithm());
            let signer_certificate =
                select_signer_certificate(&signed).map_err(|error| match error {
                    TimestampError::AmbiguousTsaCertificate => {
                        CadesReadError::SignerCertificateAmbiguous
                    }
                    _ => CadesReadError::SignerCertificateMissing,
                })?;
            let material = embedded_material(&signed, &signer_certificate.to_der());
            let attributes = signer.signed_attributes();
            let has_signing_time = attributes
                .iter()
                .any(|attribute| attribute.oid == known::SIGNING_TIME);
            (
                digest_algorithm,
                signer_certificate,
                material,
                has_signing_time,
                single_signing_time(attributes),
            )
        };
        Ok(Self {
            signed_data,
            digest_algorithm,
            signer_certificate,
            embedded_material,
            has_signing_time,
            signing_time,
        })
    }

    /// `SignerInfo.digestAlgorithm`, under which the content is
    /// digested.
    #[must_use]
    pub const fn digest_algorithm(&self) -> DigestAlgorithm {
        self.digest_algorithm
    }

    /// The embedded certificate the `SignerIdentifier` selects.
    #[must_use]
    pub const fn signer_certificate(&self) -> &OwnedCert {
        &self.signer_certificate
    }

    /// The validation material the structure carries: the embedded
    /// certificates other than the signer's, the CRLs, and the
    /// `id-ri-ocsp-response` entries of `SignedData.crls`.
    #[must_use]
    pub const fn embedded_material(&self) -> &ValidationMaterial {
        &self.embedded_material
    }

    /// Whether a `signing-time` signed attribute is present.
    #[must_use]
    pub const fn has_signing_time_attribute(&self) -> bool {
        self.has_signing_time
    }

    /// The time the `signing-time` signed attribute claims (RFC 5652
    /// sec.11.3); `None` when absent, repeated, multi-valued or
    /// unreadable. A claim of the signer's clock, proving nothing.
    #[must_use]
    pub const fn signing_time(&self) -> Option<DateTime> {
        self.signing_time
    }

    /// Whether the structure carries its content as `eContent`.
    #[must_use]
    pub fn content_attached(&self) -> bool {
        self.signed_data.view().econtent().is_some()
    }

    /// Judge the signature against `content`.
    #[must_use]
    pub fn verify(&self, content: Content<'_>, ess: EssBinding) -> CadesVerdict {
        let signed = self.signed_data.view();
        let signer = signed.signer();
        let certificate = self.signer_certificate.view();
        let judged = signed.judge(
            certificate.spki,
            match content {
                Content::Attached => None,
                Content::Detached { content } => Some(content),
            },
        );
        let ess_binds = match ess {
            EssBinding::Required => {
                verify_signing_certificate_attribute(&signed, &certificate).is_ok()
            }
            EssBinding::NotRequired => true,
        };
        let document_intact = judged.content_intact;
        let signature_valid =
            signed.econtent_type() == known::DATA && ess_binds && judged.signature.is_ok();
        let signature_timestamps = attribute_values(
            signer.unsigned_attributes(),
            known::SIGNATURE_TIME_STAMP_TOKEN,
        )
        .into_iter()
        .map(|token| CadesTimestamp {
            token: token.to_vec(),
            imprint_input: signer.signature().to_vec(),
        })
        .collect();
        let signed_content = match content {
            Content::Attached => signed.econtent(),
            Content::Detached { content } => Some(content),
        };
        let mut archive_timestamps = Vec::new();
        for attribute in signer.unsigned_attributes() {
            let v3 = attribute.oid == known::ARCHIVE_TIME_STAMP_V3;
            if !v3 && attribute.oid != known::ARCHIVE_TIME_STAMP_V2 {
                continue;
            }
            let values = split_values(attribute.values_der);
            if !v3 {
                archive_timestamps.extend(values.iter().map(|_| CadesArchiveTimestamp::V2));
                continue;
            }
            archive_timestamps.push(CadesArchiveTimestamp::V3(match values.as_slice() {
                [] => Err(TimestampError::Malformed(
                    "archive-time-stamp-v3 holds no value",
                )),
                [token] => archive_timestamp_v3(
                    &signed,
                    signed_content,
                    &self.signer_certificate.to_der(),
                    token,
                ),
                _ => Err(MALFORMED_ARCHIVE_ATTRIBUTE),
            }));
        }
        CadesVerdict {
            document_intact,
            signature_valid,
            signature_timestamps,
            archive_timestamps,
        }
    }
}

/// The parseable embedded certificates other than `signer_der`, and
/// the CRLs and OCSP responses of `SignedData.crls`. Other revocation
/// formats are left out.
fn embedded_material(signed: &SignedData<'_>, signer_der: &[u8]) -> ValidationMaterial {
    let mut material = ValidationMaterial::default();
    for der in signed.certificates() {
        if *der != signer_der
            && OwnedCert::from_der(der).is_ok()
            && material
                .certificates
                .iter()
                .all(|seen| seen.as_slice() != *der)
        {
            material.certificates.push(der.to_vec());
        }
    }
    for choice in signed.revocation_info() {
        match choice.choice() {
            RevocationInfoChoice::Crl(der) => material.crls.push(der.to_vec()),
            RevocationInfoChoice::OcspResponse(der) => material.ocsp_responses.push(der.to_vec()),
            RevocationInfoChoice::Other { .. } => {}
        }
    }
    material
}

/// The `signing-time` attribute's value, when there is exactly one such
/// attribute with exactly one value: a `Time`, `UTCTime` or
/// `GeneralizedTime` (RFC 5652 sec.11.3).
fn single_signing_time(attributes: &[CmsAttribute<'_>]) -> Option<DateTime> {
    use spki::der::Decode as _;
    use spki::der::asn1::{GeneralizedTime, UtcTime};
    let present = attributes
        .iter()
        .filter(|attribute| attribute.oid == known::SIGNING_TIME)
        .count();
    match attribute_values(attributes, known::SIGNING_TIME).as_slice() {
        [value] if present == 1 => UtcTime::from_der(value)
            .map(|time| time.to_date_time())
            .or_else(|_ignored| GeneralizedTime::from_der(value).map(|time| time.to_date_time()))
            .ok(),
        _ => None,
    }
}

/// The complete DER of every value of every attribute of type `oid`.
fn attribute_values<'a>(attributes: &[CmsAttribute<'a>], oid: Oid<'_>) -> Vec<&'a [u8]> {
    attributes
        .iter()
        .filter(|attribute| attribute.oid == oid)
        .flat_map(|attribute| split_values(attribute.values_der))
        .collect()
}

/// The complete DER of every value in the contents of one attribute's
/// `SET OF AttributeValue`. A value whose TLV does not parse, or
/// declares more octets than remain, makes the whole unread tail one
/// value, so it is reported as present and fails to verify; no value
/// is ever cut short. Every step consumes at least one octet, so the
/// walk ends.
fn split_values(values_der: &[u8]) -> Vec<&[u8]> {
    let mut values = Vec::new();
    let mut rest = values_der;
    while !rest.is_empty() {
        let Some((value_der, tail)) = BerTlvAny::parse(rest)
            .ok()
            .and_then(|value| rest.split_at_checked(value.size()))
            .filter(|(value_der, _tail)| !value_der.is_empty())
        else {
            values.push(rest);
            break;
        };
        values.push(value_der);
        rest = tail;
    }
    values
}
