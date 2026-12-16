// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! `archive-time-stamp-v3` (`ETSI EN 319 122-1` clauses 5.5.2 and 5.5.3)
//! and `ATSHashIndexV3` parsing and validation.

use std::collections::{HashMap, HashSet};

use crate::ber::{BerTlv, BerTlvIter, OctetString, Oid as OidTag, Sequence};
use crate::cades::DigestAlgorithm;
use crate::cms::{RevocationInfoChoice, SignedData};
use crate::timestamp::TimestampError;
use crate::validation::ValidationMaterial;
use refineid_cms::oid::{Oid, known};
use refineid_cms::x509::OwnedCert;

use super::{attribute_values, split_values};

/// What an `archive-time-stamp-v3` token must imprint (`ETSI EN 319
/// 122-1` clause 5.5.3), in its four parts, concatenated in this order
/// only when hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveImprint {
    /// `hashIndAlgorithm`, which must also be the token's imprint
    /// algorithm (clause 5.5.2).
    algorithm: DigestAlgorithm,
    /// Item 1: the `eContentType` TLV as encoded.
    content_type: Vec<u8>,
    /// Item 2: the hash of the signed data under `algorithm`.
    content_hash: Vec<u8>,
    /// Item 3: the `SignerInfo` fields `version` through `signature`,
    /// as encoded.
    signer_fields: Vec<u8>,
    /// Item 4: the `ATSHashIndexV3` as encoded.
    index: Vec<u8>,
}

impl ArchiveImprint {
    /// The digest the token's `messageImprint` must equal when it names
    /// `algorithm`; `None` for an algorithm other than the index's
    /// `hashIndAlgorithm`, which no token may imprint under.
    #[must_use]
    pub fn digest(&self, algorithm: DigestAlgorithm) -> Option<Vec<u8>> {
        (algorithm == self.algorithm).then(|| {
            algorithm.digest(
                &[
                    self.content_type.as_slice(),
                    &self.content_hash,
                    &self.signer_fields,
                    &self.index,
                ]
                .concat(),
            )
        })
    }
}

/// One `archive-time-stamp-v3` token whose `ats-hash-index-v3` names
/// only values the signature carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimestampV3 {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    token: Vec<u8>,
    /// What its imprint must digest.
    imprint: ArchiveImprint,
    /// The validation material the index lists: the certificates other
    /// than the signer's and the revocation values of the signature
    /// whose hashes it carries. Only this material is protected by the
    /// token (clause 5.5.2).
    covered: ValidationMaterial,
}

impl ArchiveTimestampV3 {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// What the token's message imprint must digest.
    #[must_use]
    pub const fn imprint(&self) -> &ArchiveImprint {
        &self.imprint
    }

    /// The certificates and revocation values the token's index lists:
    /// the material whose existence at the token's time it proves.
    #[must_use]
    pub const fn covered(&self) -> &ValidationMaterial {
        &self.covered
    }
}

/// One archive timestamp attribute value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CadesArchiveTimestamp {
    /// One `archive-time-stamp-v3` attribute: its token ready to
    /// verify, or the reason it cannot be valid: the attribute holds
    /// more than one value, or the token's `ats-hash-index-v3` is
    /// absent, repeated or malformed, or the signature carries no
    /// content to hash ([`TimestampError::Malformed`]), or the index
    /// names a value the signature does not carry
    /// ([`TimestampError::ImprintMismatch`]).
    V3(Result<ArchiveTimestampV3, TimestampError>),
    /// An `archive-time-stamp` (v2, RFC 5126 sec.6.4.1), counted and not
    /// verified.
    V2,
}

/// Why an `archive-time-stamp-v3` attribute holding other than exactly
/// one value is refused (`ETSI EN 319 122-1` clause 5.5.3).
pub(super) const MALFORMED_ARCHIVE_ATTRIBUTE: TimestampError =
    TimestampError::Malformed("archive-time-stamp-v3 holds more than one value");

/// Why an `ats-hash-index-v3` does not read.
const MALFORMED_HASH_INDEX: TimestampError = TimestampError::Malformed("ats-hash-index-v3");

/// The universal tag of ASN.1 `NULL` (X.690 sec.8.8).
const NULL_TAG: u16 = 0x05;

/// Most hashes one list of an `ats-hash-index-v3` may carry; a real
/// signature carries a few dozen values at most.
const MAX_HASH_INDEX_ENTRIES: usize = 4096;

/// The `archive-time-stamp-v3` value `token` of the signature `signed`
/// over `signed_content`, whose signer certificate is `signer_der`,
/// with what its imprint must digest and the material it covers, once
/// its `ats-hash-index-v3` is validated (`ETSI EN 319 122-1` clause
/// 5.5.2): the token carries exactly one such attribute with exactly
/// one value, an `ATSHashIndexV3` under a digest this crate computes,
/// and every hash it lists matches a complete `CertificateChoices` TLV
/// of `SignedData.certificates`, a complete `RevocationInfoChoice` TLV
/// of `SignedData.crls`, or an `attrType` TLV followed by one value TLV
/// among the signer's unsigned attributes, each as encoded. The CMS
/// border admits only the `certificate` choice of `CertificateChoices`,
/// so every entry present is hashed. A present value the index does not
/// list did not exist when the token was requested, as this token's
/// own attribute value and any later archive timestamp's, or is not
/// protected by it; such material is left out of [`ArchiveTimestampV3::covered`].
pub(super) fn archive_timestamp_v3(
    signed: &SignedData<'_>,
    signed_content: Option<&[u8]>,
    signer_der: &[u8],
    token: &[u8],
) -> Result<ArchiveTimestampV3, TimestampError> {
    let signed_content = signed_content.ok_or(TimestampError::Malformed(
        "archive-time-stamp-v3 over a signature without its content",
    ))?;
    let token_data = SignedData::parse(token)
        .map_err(|_ignored| TimestampError::Malformed("token is not CMS SignedData"))?;
    let indexes = attribute_values(
        token_data.signer().unsigned_attributes(),
        known::ATS_HASH_INDEX_V3,
    );
    let index_der = match indexes.as_slice() {
        [] => return Err(TimestampError::Malformed("ats-hash-index-v3 absent")),
        [index_der] => *index_der,
        _ => return Err(TimestampError::Malformed("ats-hash-index-v3 repeated")),
    };
    let index = HashIndex::parse(index_der).ok_or(MALFORMED_HASH_INDEX)?;
    let algorithm = index.algorithm;
    let signer = signed.signer();
    let hash = |octets: &[u8]| algorithm.digest(octets);
    let certificates: HashMap<Vec<u8>, &[u8]> = signed
        .certificates()
        .iter()
        .map(|der| (hash(der), *der))
        .collect();
    let revocation: HashMap<Vec<u8>, RevocationInfoChoice<'_>> = signed
        .revocation_info()
        .iter()
        .map(|entry| (hash(entry.encoded().as_bytes()), entry.choice()))
        .collect();
    let attributes: HashSet<Vec<u8>> = signer
        .unsigned_attributes()
        .iter()
        .flat_map(|attribute| {
            split_values(attribute.values_der)
                .into_iter()
                .map(move |value| {
                    algorithm.digest(&[attribute.type_der.as_bytes(), value].concat())
                })
        })
        .collect();
    let present = index
        .certificates
        .iter()
        .all(|listed| certificates.contains_key(*listed))
        && index
            .revocation
            .iter()
            .all(|listed| revocation.contains_key(*listed))
        && index
            .unsigned_attributes
            .iter()
            .all(|listed| attributes.contains(*listed));
    if !present {
        return Err(TimestampError::ImprintMismatch);
    }
    let mut covered = ValidationMaterial::default();
    for listed in &index.certificates {
        if let Some(der) = certificates.get(*listed)
            && *der != signer_der
            && OwnedCert::from_der(der).is_ok()
            && !covered
                .certificates
                .iter()
                .any(|seen| seen.as_slice() == *der)
        {
            covered.certificates.push(der.to_vec());
        }
    }
    for listed in &index.revocation {
        match revocation.get(*listed) {
            Some(RevocationInfoChoice::Crl(der)) => covered.crls.push(der.to_vec()),
            Some(RevocationInfoChoice::OcspResponse(der)) => {
                covered.ocsp_responses.push(der.to_vec());
            }
            Some(RevocationInfoChoice::Other { .. }) | None => {}
        }
    }
    Ok(ArchiveTimestampV3 {
        token: token.to_vec(),
        imprint: ArchiveImprint {
            algorithm,
            content_type: signed.econtent_type_der().as_bytes().to_vec(),
            content_hash: algorithm.digest(signed_content),
            signer_fields: signer.archive_fields().as_bytes().to_vec(),
            index: index_der.to_vec(),
        },
        covered,
    })
}

/// One `ATSHashIndexV3` (`ETSI EN 319 122-1` clause 5.5.2), its hash
/// lists borrowed from the encoding.
struct HashIndex<'a> {
    /// `hashIndAlgorithm`.
    algorithm: DigestAlgorithm,
    /// `certificatesHashIndex`.
    certificates: Vec<&'a [u8]>,
    /// `crlsHashIndex`.
    revocation: Vec<&'a [u8]>,
    /// `unsignedAttrValuesHashIndex`.
    unsigned_attributes: Vec<&'a [u8]>,
}

impl<'a> HashIndex<'a> {
    /// Read `der` as exactly one `ATSHashIndexV3`: an
    /// `AlgorithmIdentifier` naming SHA-256, SHA-384 or SHA-512 with its
    /// parameters absent or NULL (RFC 5754 sec.2) and nothing else, then
    /// three `SEQUENCE OF OCTET STRING`, each hash a primitive OCTET
    /// STRING of the algorithm's length and each list at most
    /// [`MAX_HASH_INDEX_ENTRIES`] long. `None` for anything else.
    fn parse(der: &'a [u8]) -> Option<Self> {
        let outer = BerTlv::<Sequence>::parse(der).ok()?;
        if outer.size() != der.len() {
            return None;
        }
        let mut fields = outer.iter_children();
        let algorithm_identifier = fields.next()?.ok()?.expect::<Sequence>().ok()?;
        let mut parts = algorithm_identifier.iter_children();
        let oid = parts.next()?.ok()?.expect::<OidTag>().ok()?;
        let algorithm = DigestAlgorithm::from_oid(Oid::new(oid.value()).ok()?)?;
        match parts.next() {
            None => {}
            Some(parameters) => {
                let parameters = parameters.ok()?;
                (parameters.tag() == NULL_TAG && parameters.value().is_empty()).then_some(())?;
                if parts.next().is_some() {
                    return None;
                }
            }
        }
        let mut list = || -> Option<Vec<&'a [u8]>> {
            let list = fields.next()?.ok()?.expect::<Sequence>().ok()?;
            let hashes: Option<Vec<&'a [u8]>> = BerTlvIter::new(list.value())
                .take(MAX_HASH_INDEX_ENTRIES.saturating_add(1))
                .map(|hash| {
                    // The universal OCTET STRING tag is the primitive form.
                    let hash = hash.ok()?.expect::<OctetString>().ok()?.value();
                    (hash.len() == algorithm.digest_len()).then_some(hash)
                })
                .collect();
            hashes.filter(|hashes| hashes.len() <= MAX_HASH_INDEX_ENTRIES)
        };
        let certificates = list()?;
        let revocation = list()?;
        let unsigned_attributes = list()?;
        if fields.next().is_some() {
            return None;
        }
        Some(Self {
            algorithm,
            certificates,
            revocation,
            unsigned_attributes,
        })
    }
}
