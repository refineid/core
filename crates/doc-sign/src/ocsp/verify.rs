// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! OCSP response authentication and delegated-responder authorization.

use refineid_cms::oid::known;
use refineid_cms::x509::{Certificate, DateTime, PathExtensionError, path_extension_profile};

use crate::x509_ext::CertificateExt as _;

use super::response::BasicOcspResponse;
use super::types::{CertId, OID_SHA1, SingleResponse};

/// Why an OCSP response signer could not be authenticated and
/// authorized for the certificate issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspVerifyError {
    /// `ResponderID` did not select the certificate offered as the
    /// signer.
    ResponderIdMismatch,
    /// The `BasicOCSPResponse` signature failed under the selected key.
    Signature(crate::x509::VerifyError),
    /// A delegated responder did not satisfy its issuer, validity,
    /// CA, Name Constraints, EKU, or Key Usage profile.
    UnauthorizedResponder(&'static str),
    /// A delegated responder omitted `id-pkix-ocsp-nocheck`; accepting
    /// it would require separate current revocation evidence for the
    /// responder certificate.
    ResponderRevocationRequired,
    /// The `id-pkix-ocsp-nocheck` extension was duplicated, critical,
    /// or did not contain exactly DER NULL.
    MalformedNoCheck,
}

impl core::fmt::Display for OcspVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ResponderIdMismatch => {
                f.write_str("ResponderID does not match the response signer")
            }
            Self::Signature(why) => write!(f, "response signature: {why}"),
            Self::UnauthorizedResponder(why) => write!(f, "unauthorized responder: {why}"),
            Self::ResponderRevocationRequired => {
                f.write_str("delegated responder requires separate revocation evidence")
            }
            Self::MalformedNoCheck => f.write_str("malformed id-pkix-ocsp-nocheck extension"),
        }
    }
}

impl core::error::Error for OcspVerifyError {}

/// A [`BasicOcspResponse`] whose signer has been authenticated and
/// authorized for one certificate issuer.
///
/// Trust by construction: the only production constructor is
/// [`VerifiedOcspResponse::verify`], so holding this type is proof the
/// response signature checked under the certificate `ResponderID`
/// selects, and that this certificate may answer for the issuer.
/// Per-certificate status is read through
/// [`VerifiedOcspResponse::response_for`] by exact `CertID` under that
/// issuer -- a status cannot be read off an unverified reply, by type.
#[derive(Debug, Clone)]
pub struct VerifiedOcspResponse<'a> {
    /// The verified inner response.
    basic: BasicOcspResponse<'a>,
    /// The issuer's name and key hashes, under every `CertID` hash
    /// algorithm this crate matches.
    issuer: IssuerHashes,
}

/// An issuer's `CertID` hashes (RFC 6960 sec.4.1.1) under SHA-1 and
/// SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct IssuerHashes {
    /// SHA-1 of the issuer's `Name` DER.
    sha1_name: Vec<u8>,
    /// SHA-1 of the issuer's `subjectPublicKey` value.
    sha1_key: Vec<u8>,
    /// SHA-256 of the issuer's `Name` DER.
    sha256_name: Vec<u8>,
    /// SHA-256 of the issuer's `subjectPublicKey` value.
    sha256_key: Vec<u8>,
}

/// A `CertID.hashAlgorithm` this crate matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertIdHash {
    /// SHA-1, the algorithm RFC 6960 requests carry.
    Sha1,
    /// SHA-256.
    Sha256,
}

impl CertIdHash {
    /// The algorithm the `CertID.hashAlgorithm` OID body names.
    fn from_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_SHA1.as_bytes() {
            Some(Self::Sha1)
        } else if oid == known::SHA256.as_bytes() {
            Some(Self::Sha256)
        } else {
            None
        }
    }

    /// The digest of `input` under this algorithm.
    fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => crate::digest::Sha1::of(input).into_bytes().to_vec(),
            Self::Sha256 => crate::digest::Sha256::of(input).as_bytes().to_vec(),
        }
    }
}

impl IssuerHashes {
    /// The hashes of `issuer`.
    pub(super) fn of(issuer: Certificate<'_>) -> Self {
        let name = issuer.subject.as_der();
        let key = issuer.spki.subject_public_key_bits();
        Self {
            sha1_name: CertIdHash::Sha1.digest(name),
            sha1_key: CertIdHash::Sha1.digest(key),
            sha256_name: CertIdHash::Sha256.digest(name),
            sha256_key: CertIdHash::Sha256.digest(key),
        }
    }

    /// The name and key hashes under `algorithm`.
    fn under(&self, algorithm: CertIdHash) -> (&[u8], &[u8]) {
        match algorithm {
            CertIdHash::Sha1 => (&self.sha1_name, &self.sha1_key),
            CertIdHash::Sha256 => (&self.sha256_name, &self.sha256_key),
        }
    }

    /// Whether `cert_id` names `certificate` under the issuer these are
    /// the hashes of: the hash algorithm is one matched, the name and
    /// key hashes equal the issuer's, the certificate's own issuer
    /// hashes to the same name, and the serials match.
    pub(super) fn matches(&self, cert_id: &CertId, certificate: Certificate<'_>) -> bool {
        let Some(algorithm) = CertIdHash::from_oid(&cert_id.hash_algorithm_oid) else {
            return false;
        };
        let (name, key) = self.under(algorithm);
        algorithm.digest(certificate.issuer.as_der()) == name
            && cert_id.issuer_name_hash == name
            && cert_id.issuer_key_hash == key
            && cert_id.serial == certificate.serial()
    }
}

impl<'a> VerifiedOcspResponse<'a> {
    /// Authenticate and authorize the certificate that signed `basic`
    /// to answer for certificates `issuer` issued.
    ///
    /// The signer must match `ResponderID`, its key must verify the
    /// response signature, and it must be either `issuer` itself or a
    /// delegated responder (RFC 6960 sec.4.2.2.2): directly issued and
    /// signed by `issuer`, valid at `producedAt`, carrying the
    /// `id-kp-OCSPSigning` EKU, not a CA, without Name Constraints,
    /// with a Key Usage that permits signing when it has one, and with
    /// a valid `id-pkix-ocsp-nocheck` extension (sec.4.2.2.2.1). A
    /// delegated responder without no-check would need separate
    /// revocation evidence and is refused.
    ///
    /// # Errors
    /// [`OcspVerifyError`] when signer identity, signature, delegated
    /// authorization, or no-check semantics fail.
    pub fn verify(
        basic: &BasicOcspResponse<'a>,
        signer: Certificate<'_>,
        issuer: Certificate<'_>,
    ) -> Result<Self, OcspVerifyError> {
        if !basic.responder_id.matches_certificate(signer) {
            return Err(OcspVerifyError::ResponderIdMismatch);
        }
        basic
            .verify_signature(&signer.spki)
            .map_err(OcspVerifyError::Signature)?;
        Self::authorize_signer(signer, issuer, basic.produced_at)?;
        Ok(Self {
            basic: basic.clone(),
            issuer: IssuerHashes::of(issuer),
        })
    }

    /// Apply RFC 6960 sec.4.2.2.2 delegated-responder semantics.
    fn authorize_signer(
        signer: Certificate<'_>,
        issuer: Certificate<'_>,
        produced_at: DateTime,
    ) -> Result<(), OcspVerifyError> {
        // The issuer answering itself, or a delegate, must hold a
        // certificate valid when it produced the response.
        if produced_at < signer.not_before || produced_at > signer.not_after {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate was not valid at producedAt",
            ));
        }
        if signer.raw_der == issuer.raw_der {
            return Ok(());
        }
        if signer.issuer != issuer.subject {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate was not issued by the target issuer",
            ));
        }
        signer
            .verify_signed_by(issuer)
            .map_err(|_why| OcspVerifyError::UnauthorizedResponder("certificate signature"))?;
        let Some(extensions) = signer.extensions else {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate has no OCSP-signing EKU",
            ));
        };
        Self::authorize_responder_extensions(extensions)
    }

    /// Strictly parse and authorize all delegated-responder extensions
    /// once.
    fn authorize_responder_extensions(extensions: &[u8]) -> Result<(), OcspVerifyError> {
        let profile = path_extension_profile(extensions).map_err(|why| match why {
            PathExtensionError::InvalidOcspNoCheck => OcspVerifyError::MalformedNoCheck,
            PathExtensionError::Malformed(_)
            | PathExtensionError::Duplicate
            | PathExtensionError::UnsupportedCritical => OcspVerifyError::UnauthorizedResponder(
                "malformed or unsupported certificate extensions",
            ),
        })?;
        if profile.basic_constraints.ca {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "delegated responder is a CA",
            ));
        }
        if profile.name_constraints_present {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "delegated responder carries CA-only Name Constraints",
            ));
        }
        if !profile.extended_key_usage_present || !profile.ocsp_signing_extended_key_usage {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate has no OCSP-signing EKU",
            ));
        }
        if profile
            .key_usage
            .is_some_and(|usage| !usage.key_usage.digital_signature)
        {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate Key Usage forbids response signing",
            ));
        }
        if !profile.ocsp_no_check_present {
            return Err(OcspVerifyError::ResponderRevocationRequired);
        }
        Ok(())
    }

    /// The verified response.
    #[must_use]
    pub const fn basic(&self) -> &BasicOcspResponse<'a> {
        &self.basic
    }

    /// The per-cert `SingleResponse` entries of this *verified*
    /// response. Reachable only on a verified response, so any status
    /// read is proof of a checked signature.
    #[inline]
    #[must_use]
    pub fn single_responses(&self) -> &[SingleResponse] {
        self.basic.single_responses()
    }

    /// The entry whose `CertID`, under SHA-1 or SHA-256, names
    /// `certificate` under the issuer this response was authenticated
    /// for, if the response carries one. `certificate` must name that
    /// issuer too, so a certificate from another issuer with the same
    /// serial never matches.
    #[must_use]
    pub fn response_for(&self, certificate: Certificate<'_>) -> Option<&SingleResponse> {
        self.single_responses()
            .iter()
            .find(|response| self.issuer.matches(&response.cert_id, certificate))
    }

    /// Test-only: wrap a basic response *without* verifying its
    /// signature, to exercise status-translation logic in isolation.
    /// `#[cfg(test)]`-gated, so the production "only door is
    /// `verify`" guarantee is unaffected.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_unverified_basic_for_test(
        basic: BasicOcspResponse<'a>,
        issuer_name: &[u8],
        issuer_sha1_key: Vec<u8>,
    ) -> Self {
        Self {
            basic,
            issuer: IssuerHashes {
                sha1_name: CertIdHash::Sha1.digest(issuer_name),
                sha1_key: issuer_sha1_key,
                sha256_name: CertIdHash::Sha256.digest(issuer_name),
                sha256_key: Vec::new(),
            },
        }
    }
}
