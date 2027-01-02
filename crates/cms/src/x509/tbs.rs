// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `TBSCertificate` (RFC 5280 §4.1.2) DER parser.

use super::cert::Certificate;
use super::error::{SerialNumber, SignatureOctets, X509Error};
use super::name::Name;
use super::spki::SpkiDer;
use crate::oid::Oid;

/// A parsed `TBSCertificate` and the exact `signature`
/// `AlgorithmIdentifier` it carries, for the RFC 5280 sec.4.1.1.2
/// comparison against the outer `signatureAlgorithm`.
pub(super) struct ParsedTbs<'a> {
    /// The certificate view.
    pub(super) certificate: Certificate<'a>,
    /// `tbsCertificate.signature`, tag and length included.
    pub(super) tbs_signature_algorithm_der: &'a [u8],
}

/// Decode a `TBSCertificate` SEQUENCE into a borrowing
/// [`Certificate`].
///
/// RFC 5280 §4.1.2 -- `TBSCertificate` carries every field
/// covered by the issuer's signature. `tbs_der` is the whole
/// `TBSCertificate` `SEQUENCE` TLV (tag, length, and value);
/// `raw` is the full certificate DER; `signature_alg_oid`
/// and `signature_bits` come from the outer wrapper. Caller
/// compares the returned inner `signature` field with the wrapper's
/// `signatureAlgorithm`.
pub(super) fn parse_tbs<'a>(
    tbs_der: &'a [u8],
    raw: &'a [u8],
    signature_alg_oid: Oid<'a>,
    signature_bits: SignatureOctets<'a>,
) -> Result<ParsedTbs<'a>, X509Error> {
    // tbsCertificate ::= SEQUENCE {
    //     version         [0] EXPLICIT Version DEFAULT v1,
    //     serialNumber    INTEGER,
    //     signature       AlgorithmIdentifier,
    //     issuer          Name,
    //     validity        SEQUENCE { notBefore Time, notAfter Time },
    //     subject         Name,
    //     subjectPublicKeyInfo SubjectPublicKeyInfo,
    //     issuerUniqueID  [1] IMPLICIT UniqueIdentifier OPTIONAL,
    //     subjectUniqueID [2] IMPLICIT UniqueIdentifier OPTIONAL,
    //     extensions      [3] EXPLICIT Extensions OPTIONAL
    // }
    use ::spki::der::asn1::{AnyRef, UintRef};
    use ::spki::der::{Decode as _, Reader as _, SliceReader, Tag, TagNumber, Tagged as _};

    /// X.509 `TBSCertificate` `Version` values (RFC 5280 §4.1.2.1).
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TbsVersion {
        /// `v1(0)` -- default when `[0]` is absent.
        V1,
        /// `v2(1)` -- permits `issuerUniqueID` and `subjectUniqueID`.
        V2,
        /// `v3(2)` -- permits `issuerUniqueID`, `subjectUniqueID`, and `extensions`.
        V3,
    }

    /// Progression through the optional trailing fields of `TBSCertificate`
    /// (`issuerUniqueID [1]`, `subjectUniqueID [2]`, `extensions [3]`) per
    /// RFC 5280 §4.1.2.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TrailingStage {
        /// Before any optional trailing field.
        BeforeIssuerUniqueId,
        /// After `issuerUniqueID [1]`.
        AfterIssuerUniqueId,
        /// After `subjectUniqueID [2]`.
        AfterSubjectUniqueId,
        /// After `extensions [3]`; no further fields may follow.
        AfterExtensions,
    }

    /// `Version` `v1(0)` (RFC 5280 §4.1).
    const X509_VERSION_V1: u8 = 0;
    /// `Version` `v2(1)` (RFC 5280 §4.1).
    const X509_VERSION_V2: u8 = 1;
    /// `Version` `v3(2)` (RFC 5280 §4.1).
    const X509_VERSION_V3: u8 = 2;

    // [0] EXPLICIT version wrapper / [1], [2] IMPLICIT UniqueIdentifier /
    // [3] EXPLICIT extensions wrapper context tags.
    const VERSION_TAG: Tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(0),
    };
    const ISSUER_UNIQUE_ID_TAG: Tag = Tag::ContextSpecific {
        constructed: false,
        number: TagNumber(1),
    };
    const SUBJECT_UNIQUE_ID_TAG: Tag = Tag::ContextSpecific {
        constructed: false,
        number: TagNumber(2),
    };
    const EXTENSIONS_TAG: Tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(3),
    };

    let tbs = AnyRef::from_der(tbs_der)
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertificate not a TLV"))?;
    if tbs.tag() != Tag::Sequence {
        return Err(X509Error::UnexpectedStructure(
            "tbsCertificate not SEQUENCE",
        ));
    }
    let mut reader = SliceReader::new(tbs.value())
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertificate body"))?;

    // version [0] EXPLICIT (optional) then serialNumber INTEGER. Read
    // the first child; if it is the [0] wrapper, validate its inner
    // RFC 5280 Version (0..=2) and read the serial next.
    let first = AnyRef::from_der(
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("TBS first field"))?,
    )
    .map_err(|_ignored| X509Error::UnexpectedStructure("TBS first field"))?;
    let (tbs_version, serial_any) = if first.tag() == VERSION_TAG {
        let version_uint = UintRef::from_der(first.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("TBS version"))?;
        let parsed_version = match version_uint.as_bytes() {
            [] | [X509_VERSION_V1] => TbsVersion::V1,
            [X509_VERSION_V2] => TbsVersion::V2,
            [X509_VERSION_V3] => TbsVersion::V3,
            _ => return Err(X509Error::UnexpectedStructure("TBS version")),
        };
        let next = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("serialNumber"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("serialNumber"))?;
        (parsed_version, next)
    } else {
        (TbsVersion::V1, first)
    };
    let serial_der = SerialNumber::parse(serial_any)?;

    // signature AlgorithmIdentifier -- kept whole for the comparison
    // with the outer signatureAlgorithm.
    let tbs_signature_algorithm_der = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("TBS signature alg"))?;

    // issuer Name -- validated as a single SEQUENCE TLV via Name::try_from.
    let issuer = Name::try_from(
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("issuer"))?,
    )?;

    // validity SEQUENCE { notBefore, notAfter } -- decoded by
    // x509-cert from the whole TLV bytes.
    let validity_tlv = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("validity"))?;
    let validity =
        x509_cert::time::Validity::<x509_cert::certificate::Rfc5280>::from_der(validity_tlv)
            .map_err(|_ignored| X509Error::InvalidTime)?;
    let (not_before, not_after) = (
        validity.not_before.to_date_time(),
        validity.not_after.to_date_time(),
    );

    // subject Name -- validated as a single SEQUENCE TLV via Name::try_from.
    let subject = Name::try_from(
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("subject"))?,
    )?;

    // subjectPublicKeyInfo -- whole SEQUENCE bytes, parse-validated
    // via SpkiDer.
    let spki_der_bytes = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("subjectPublicKeyInfo"))?;
    let spki: SpkiDer<'_> = spki_der_bytes.try_into()?;

    // Remaining optional children: issuerUniqueID [1] IMPLICIT BIT STRING,
    // subjectUniqueID [2] IMPLICIT BIT STRING, and extensions [3] EXPLICIT
    // Extensions, in strictly ascending tag order without duplicates.
    let mut stage = TrailingStage::BeforeIssuerUniqueId;
    let mut extensions: Option<&[u8]> = None;
    while !reader.is_finished() {
        let child = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("TBS trailing field"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("TBS trailing field"))?;
        if child.tag() == ISSUER_UNIQUE_ID_TAG
            && matches!(tbs_version, TbsVersion::V2 | TbsVersion::V3)
            && matches!(stage, TrailingStage::BeforeIssuerUniqueId)
        {
            validate_implicit_bit_string(child.value(), "issuerUniqueID")?;
            stage = TrailingStage::AfterIssuerUniqueId;
        } else if child.tag() == SUBJECT_UNIQUE_ID_TAG
            && matches!(tbs_version, TbsVersion::V2 | TbsVersion::V3)
            && matches!(
                stage,
                TrailingStage::BeforeIssuerUniqueId | TrailingStage::AfterIssuerUniqueId
            )
        {
            validate_implicit_bit_string(child.value(), "subjectUniqueID")?;
            stage = TrailingStage::AfterSubjectUniqueId;
        } else if child.tag() == EXTENSIONS_TAG
            && matches!(tbs_version, TbsVersion::V3)
            && !matches!(stage, TrailingStage::AfterExtensions)
        {
            // [3] EXPLICIT wraps a non-empty SEQUENCE OF Extension (RFC 5280
            // §4.1.2.9, §4.2); carry that inner SEQUENCE's value bytes.
            let inner_seq = AnyRef::from_der(child.value())
                .map_err(|_ignored| X509Error::UnexpectedStructure("extensions not a TLV"))?;
            if inner_seq.tag() != Tag::Sequence {
                return Err(X509Error::UnexpectedStructure("extensions not SEQUENCE"));
            }
            if inner_seq.value().is_empty() {
                return Err(X509Error::UnexpectedStructure("empty extensions"));
            }
            validate_unique_extension_oids(inner_seq.value())?;
            extensions = Some(inner_seq.value());
            stage = TrailingStage::AfterExtensions;
        } else {
            return Err(X509Error::UnexpectedStructure("TBS trailing field"));
        }
    }

    Ok(ParsedTbs {
        certificate: Certificate {
            source: super::owned::Source::Input {
                whole: raw,
                tbs: tbs_der,
                extensions,
            },
            serial_der,
            issuer,
            subject,
            not_before,
            not_after,
            spki,
            signature_alg_oid,
            signature_bits,
        },
        tbs_signature_algorithm_der,
    })
}

/// Reject duplicate extension OIDs in `Extensions ::= SEQUENCE OF Extension`
/// at certificate admission (RFC 5280 §4.2).
fn validate_unique_extension_oids(extensions_der: &[u8]) -> Result<(), X509Error> {
    use ::spki::der::asn1::AnyRef;
    use ::spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    let mut reader = SliceReader::new(extensions_der)
        .map_err(|_ignored| X509Error::UnexpectedStructure("extensions"))?;
    let mut seen_oids: Vec<&[u8]> = Vec::new();
    while !reader.is_finished() {
        let ext = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("extension entry"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("extension entry"))?;
        if ext.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure("extension not SEQUENCE"));
        }
        let mut fields = SliceReader::new(ext.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("extension fields"))?;
        let oid = AnyRef::from_der(
            fields
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("extension OID"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("extension OID"))?;
        if oid.tag() != Tag::ObjectIdentifier {
            return Err(X509Error::UnexpectedStructure("extension OID"));
        }
        if seen_oids.contains(&oid.value()) {
            return Err(X509Error::UnexpectedStructure(
                "duplicate certificate extension",
            ));
        }
        seen_oids.push(oid.value());
    }
    Ok(())
}

/// Validate the value bytes of an `IMPLICIT BIT STRING` field under DER
/// rules (X.690 §8.6, §11.2.1): leading unused-bits count `0..=7`, zero
/// when no content octets follow, and unused low bits cleared.
fn validate_implicit_bit_string(value: &[u8], what: &'static str) -> Result<(), X509Error> {
    let &[unused_bits, ref octets @ ..] = value else {
        return Err(X509Error::UnexpectedStructure(what));
    };
    ::spki::der::asn1::BitStringRef::new(unused_bits, octets)
        .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    if unused_bits > 0
        && octets
            .last()
            .is_some_and(|&last| last & ((1_u8 << unused_bits) - 1) != 0)
    {
        return Err(X509Error::UnexpectedStructure(what));
    }
    Ok(())
}
