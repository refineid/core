// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Hash and signature algorithm dispatch and `AlgorithmIdentifier`
//! parameter validation for CMS `SignedData`.

use refineid_ber::{BerTag, BerTlv, BerTlvAny, BerTlvIter, Oid, Sequence};
use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha2Digest};
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use super::error::{Asn1Null, CmsError};
use super::types::CmsHelpers;
use crate::oid::known;

// OID values are the typed `oid::known` constants (single source of
// truth); CMS compares them at the byte level via `.as_bytes()`.

/// Hash algorithm dispatch for CMS signer verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-256 (OID `2.16.840.1.101.3.4.2.1`).
    Sha256,
    /// SHA-384 (OID `2.16.840.1.101.3.4.2.2`).
    Sha384,
    /// SHA-512 (OID `2.16.840.1.101.3.4.2.3`).
    Sha512,
}

impl HashAlgorithm {
    /// Decode an OID body into the typed enum. `None` for any
    /// OID that isn't one of the three SHA-2 variants refineid
    /// supports.
    #[must_use]
    pub fn from_oid(oid: crate::oid::Oid<'_>) -> Option<Self> {
        match oid.as_bytes() {
            v if v == known::SHA256.as_bytes() => Some(Self::Sha256),
            v if v == known::SHA384.as_bytes() => Some(Self::Sha384),
            v if v == known::SHA512.as_bytes() => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The OID naming this algorithm.
    #[must_use]
    pub const fn oid(self) -> crate::oid::Oid<'static> {
        match self {
            Self::Sha256 => known::SHA256,
            Self::Sha384 => known::SHA384,
            Self::Sha512 => known::SHA512,
        }
    }

    /// Compute the nominal SHA-2 digest of `data` under this algorithm.
    #[must_use]
    pub(crate) fn sha2_digest(self, data: &[u8]) -> Sha2Digest {
        match self {
            Self::Sha256 => Sha2Digest::Sha256(refineid_digest::Sha256::of(data)),
            Self::Sha384 => Sha2Digest::Sha384(refineid_digest::Sha384::of(data)),
            Self::Sha512 => Sha2Digest::Sha512(refineid_digest::Sha512::of(data)),
        }
    }

    /// Compute the digest of `data` under this algorithm.
    /// Returns the raw output bytes ([`Self::digest_len`] of them).
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let bytes = data;
        match self {
            Self::Sha256 => {
                let mut h = Sha256::new();
                h.update(bytes);
                h.finalize().to_vec()
            }
            Self::Sha384 => {
                let mut h = Sha384::new();
                h.update(bytes);
                h.finalize().to_vec()
            }
            Self::Sha512 => {
                let mut h = Sha512::new();
                h.update(bytes);
                h.finalize().to_vec()
            }
        }
    }

    /// Output length in octets (FIPS 180-4 sec.1).
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => SHA256_LEN,
            Self::Sha384 => SHA384_LEN,
            Self::Sha512 => SHA512_LEN,
        }
    }

    /// Human-readable label ("SHA-256" / "SHA-384" / "SHA-512")
    /// used for diagnostic output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }
}

/// The signature scheme of a `SignerInfo`, whose hash is always the
/// signerInfo's digest algorithm.
///
/// RFC 5754 sec.3.2 names `sha{256,384,512}WithRSAEncryption`, RFC
/// 5758 sec.3.2 `ecdsa-with-SHA{256,384,512}`; a scheme whose hash
/// differs from `digestAlgorithm` is refused at the border. The bare
/// key identifiers `rsaEncryption` (RFC 3370 sec.3.2) and
/// `id-ecPublicKey` (RFC 5480 sec.2.1.1) take their hash from
/// `digestAlgorithm` and map to the same two schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureScheme {
    /// RSASSA-PKCS1-v1_5 (RFC 8017 sec.8.2).
    RsaPkcs1,
    /// ECDSA over P-256 or P-384 (FIPS 186-4 sec.6), the signature a
    /// DER `Ecdsa-Sig-Value` (RFC 3279 sec.2.2.3).
    Ecdsa,
}

/// How a known signature `AlgorithmIdentifier` may carry parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ParameterRule {
    /// NULL or absent: SHA-2 digests (RFC 5754 sec.2) and the RSA
    /// signature identifiers (RFC 5754 sec.3.2, RFC 4055 sec.5).
    NullOrAbsent,
    /// Absent: the ECDSA signature identifiers (RFC 5758 sec.3.2).
    Absent,
}

/// An `AlgorithmIdentifier` split into its OID and its optional
/// parameters TLV.
pub(super) struct AlgorithmIdentifierParts<'a> {
    /// `algorithm`.
    pub(super) oid: crate::oid::Oid<'a>,
    /// `parameters`, when present.
    parameters: Option<BerTlvAny<'a>>,
}

impl CmsHelpers {
    /// Parse every `AlgorithmIdentifier` in the digest set; each
    /// carries NULL or absent parameters (RFC 5754 sec.2).
    pub(super) fn parse_digest_algorithms(
        digest_algorithms: &[u8],
    ) -> Result<Vec<crate::oid::Oid<'_>>, CmsError> {
        let mut algorithms = Vec::new();
        for algorithm in BerTlvIter::new(digest_algorithms) {
            let algorithm =
                algorithm?
                    .expect::<Sequence>()
                    .or(Err(CmsError::UnexpectedStructure(
                        "digestAlgorithms entry not SEQUENCE",
                    )))?;
            let parts = Self::parse_algorithm_identifier(algorithm)?;
            Self::check_parameters(&parts, ParameterRule::NullOrAbsent)?;
            algorithms.push(parts.oid);
        }
        if algorithms.is_empty() {
            return Err(CmsError::UnexpectedStructure("digestAlgorithms is empty"));
        }
        Ok(algorithms)
    }

    /// Split an `AlgorithmIdentifier` into its OID and optional
    /// parameters, rejecting extra children.
    pub(super) fn parse_algorithm_identifier(
        algorithm: BerTlv<'_, Sequence>,
    ) -> Result<AlgorithmIdentifierParts<'_>, CmsError> {
        let mut it = algorithm.iter_children();
        let oid = it
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "AlgorithmIdentifier missing OID",
            ))??
            .expect::<Oid>()
            .or(Err(CmsError::UnexpectedStructure(
                "AlgorithmIdentifier algorithm not OID",
            )))?;
        let oid = crate::oid::Oid::new(oid.value()).or(Err(CmsError::UnexpectedStructure(
            "AlgorithmIdentifier OID malformed",
        )))?;
        let parameters = it.next().transpose()?;
        if it.next().is_some() {
            return Err(CmsError::UnexpectedStructure(
                "AlgorithmIdentifier has trailing fields",
            ));
        }
        Ok(AlgorithmIdentifierParts { oid, parameters })
    }

    /// Enforce the parameter form `rule` fixes.
    pub(super) fn check_parameters(
        parts: &AlgorithmIdentifierParts<'_>,
        rule: ParameterRule,
    ) -> Result<(), CmsError> {
        match (parts.parameters, rule) {
            (None, _) => Ok(()),
            (Some(parameters), ParameterRule::NullOrAbsent)
                if parameters.tag() == <Asn1Null as BerTag>::TAG
                    && parameters.value().is_empty() =>
            {
                Ok(())
            }
            (Some(_), ParameterRule::NullOrAbsent | ParameterRule::Absent) => {
                Err(CmsError::AlgorithmParameters)
            }
        }
    }

    /// Classify `signatureAlgorithm` against `digest`, enforcing its
    /// parameter form and that its hash is `digest`.
    pub(super) fn signature_scheme(
        parts: &AlgorithmIdentifierParts<'_>,
        digest: HashAlgorithm,
    ) -> Result<SignatureScheme, CmsError> {
        let (scheme, named_hash, rule) = match parts.oid {
            oid if oid == known::SHA256_WITH_RSA => (
                SignatureScheme::RsaPkcs1,
                Some(HashAlgorithm::Sha256),
                ParameterRule::NullOrAbsent,
            ),
            oid if oid == known::SHA384_WITH_RSA => (
                SignatureScheme::RsaPkcs1,
                Some(HashAlgorithm::Sha384),
                ParameterRule::NullOrAbsent,
            ),
            oid if oid == known::SHA512_WITH_RSA => (
                SignatureScheme::RsaPkcs1,
                Some(HashAlgorithm::Sha512),
                ParameterRule::NullOrAbsent,
            ),
            oid if oid == known::RSA_ENCRYPTION => {
                (SignatureScheme::RsaPkcs1, None, ParameterRule::NullOrAbsent)
            }
            oid if oid == known::ECDSA_WITH_SHA256 => (
                SignatureScheme::Ecdsa,
                Some(HashAlgorithm::Sha256),
                ParameterRule::Absent,
            ),
            oid if oid == known::ECDSA_WITH_SHA384 => (
                SignatureScheme::Ecdsa,
                Some(HashAlgorithm::Sha384),
                ParameterRule::Absent,
            ),
            oid if oid == known::ECDSA_WITH_SHA512 => (
                SignatureScheme::Ecdsa,
                Some(HashAlgorithm::Sha512),
                ParameterRule::Absent,
            ),
            oid if oid == known::EC_PUBLIC_KEY => {
                (SignatureScheme::Ecdsa, None, ParameterRule::Absent)
            }
            _ => return Err(CmsError::UnsupportedSignatureAlgorithm),
        };
        Self::check_parameters(parts, rule)?;
        if named_hash.is_some_and(|named| named != digest) {
            return Err(CmsError::AlgorithmMismatch);
        }
        Ok(scheme)
    }
}
