// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! DER parsing and RFC 5280 structural validation for `CertificateList`
//! and `TBSCertList`.

use super::types::OID_CRL_REASONS;
use super::{Crl, CrlError};
use refineid_cms::oid::Oid;
use refineid_cms::x509::{DateTime, SignatureOctets, X509Error};
use spki::der::asn1::AnyRef;
use spki::der::{Decode as _, Reader as _, SliceReader, Tag, TagNumber, Tagged as _};
use x509_cert::crl::RevokedCert;
use x509_cert::ext::Extensions;

/// The `Version` value of a v2 CRL (RFC 5280 sec.5.1.2.1: `v2(1)`).
/// A v1 CRL omits the field and carries no extensions at either level
/// (sec.5.1.2.6, sec.5.1.2.7).
const CRL_VERSION_2: u8 = 1;

impl<'a> Crl<'a> {
    /// Parse a `CertificateList` DER blob.
    ///
    /// # Errors
    /// [`CrlError::Malformed`] for any der decode failure, or a shape
    /// that doesn't look like `CertificateList ::= SEQUENCE {
    /// TBSCertList, AlgorithmIdentifier, BIT STRING }`; the other
    /// [`CrlError`] variants for a CRL that is not a complete list.
    #[inline]
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, CrlError> {
        // CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm,
        //                                signatureValue BIT STRING }
        let outer = AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("CRL not a TLV"))?;
        if outer.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure("CRL not SEQUENCE").into());
        }
        let mut reader = SliceReader::new(outer.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("CRL body"))?;

        // tbsCertList -- the exact bytes the signature covers.
        let tbs_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList"))?;

        // signatureAlgorithm AlgorithmIdentifier -- enforce RFC parameter
        // rules and keep the whole TLV for the comparison with
        // tbsCertList.signature.
        let sig_alg_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("CRL signatureAlgorithm"))?;
        let signature_alg_oid = refineid_cms::x509::parse_signature_algorithm_identifier(
            sig_alg_der,
            "CRL signatureAlgorithm",
        )?;

        // signatureValue BIT STRING -- whole octets behind a zero
        // unused-bits byte.
        let sig_bits = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("CRL signature"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("CRL signature"))?;
        if sig_bits.tag() != Tag::BitString {
            return Err(X509Error::UnexpectedStructure("CRL signature not BIT STRING").into());
        }
        let signature_bits = SignatureOctets::parse(sig_bits.value(), "CRL signature BIT STRING")?;
        if !reader.is_finished() {
            return Err(
                X509Error::UnexpectedStructure("trailing fields in CertificateList").into(),
            );
        }

        let parsed = parse_tbs_cert_list(tbs_der, der, signature_alg_oid, signature_bits)?;
        // RFC 5280 sec.5.1.1.2: signatureAlgorithm MUST contain the same
        // algorithm identifier as tbsCertList.signature.
        if parsed.tbs_signature_algorithm_der != sig_alg_der {
            return Err(X509Error::UnexpectedStructure(
                "CRL signatureAlgorithm differs from tbsCertList.signature",
            )
            .into());
        }
        Ok(parsed.crl)
    }
}

/// Decode a `TBSCertList` SEQUENCE into a borrowing [`Crl`].
///
/// RFC 5280 §5.1.2 -- `TBSCertList` is the part of a CRL covered
/// by the issuer's signature. `tbs_der` is the un-tagged
/// SEQUENCE bytes; `raw` is the full CRL DER (for signature
/// verification reference); `signature_alg_oid` and
/// `signature_bits` are the outer wrapper's fields, already
/// validated by the caller to match the TBS's `signature` field.
///
/// The function does not verify the signature; it only parses
/// the TBS payload. Signature verification lives on
/// [`super::VerifiedCrl::verify`] in the parent module.
fn parse_tbs_cert_list<'a>(
    tbs_der: &'a [u8],
    raw: &'a [u8],
    signature_alg_oid: Oid<'a>,
    signature_bits: SignatureOctets<'a>,
) -> Result<ParsedTbsCertList<'a>, CrlError> {
    // TBSCertList ::= SEQUENCE {
    //     version                 INTEGER OPTIONAL,
    //     signature               AlgorithmIdentifier,
    //     issuer                  Name,
    //     thisUpdate              Time,
    //     nextUpdate              Time OPTIONAL,
    //     revokedCertificates     SEQUENCE OF ... OPTIONAL,
    //     crlExtensions           [0] EXPLICIT Extensions OPTIONAL
    // }
    // crlExtensions [0] EXPLICIT, matched as a value rather than as
    // a pattern so the tag number stays one expression.
    const CRL_EXTENSIONS_TAG: Tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(0),
    };

    let tbs = AnyRef::from_der(tbs_der)
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList not a TLV"))?;
    if tbs.tag() != Tag::Sequence {
        return Err(X509Error::UnexpectedStructure("tbsCertList not SEQUENCE").into());
    }
    let mut reader = SliceReader::new(tbs.value())
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList body"))?;

    // version INTEGER OPTIONAL, then signature AlgorithmIdentifier.
    // Read the first field: if it is the version INTEGER, the
    // signature is the next field; otherwise this field WAS the
    // signature (version absent) and is already consumed.
    let first_der = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList version/signature"))?;
    let first = AnyRef::from_der(first_der)
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList version/signature"))?;
    let is_v2 = first.tag() == Tag::Integer;
    let tbs_signature_algorithm_der = if is_v2 {
        if first.decode_as::<u8>().ok() != Some(CRL_VERSION_2) {
            return Err(X509Error::UnexpectedStructure("tbsCertList version").into());
        }
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList signature"))?
    } else {
        first_der
    };

    // issuer Name -- exact bytes (byte-exact for OCSP issuer match).
    let issuer_dn_der = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList issuer"))?;

    // thisUpdate Time -- decoded by x509-cert (UTCTime /
    // GeneralizedTime choice + RFC 5280 YY normalisation).
    let this_update = x509_cert::time::Time::from_der(
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList thisUpdate"))?,
    )
    .map_err(|_ignored| X509Error::InvalidTime)?
    .to_date_time();

    // Optional nextUpdate (Time) / revokedCertificates (SEQUENCE) /
    // crlExtensions ([0] EXPLICIT), each at most once and in this
    // order: `seen` is how many of the three positions are behind.
    let mut next_update: Option<DateTime> = None;
    let mut revoked_seq_value: Option<&[u8]> = None;
    let mut seen = TrailingField::Start;
    while !reader.is_finished() {
        let field_tlv = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList trailing field"))?;
        let any = AnyRef::from_der(field_tlv)
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList trailing field"))?;
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "der's Tag enum is large and open-ended; only the three TBSCertList trailing-field tags are valid here, and any other tag is a structural error"
        )]
        match any.tag() {
            Tag::UtcTime | Tag::GeneralizedTime => {
                seen = seen.advance_to(TrailingField::NextUpdate)?;
                next_update = Some(
                    x509_cert::time::Time::from_der(field_tlv)
                        .map_err(|_ignored| X509Error::InvalidTime)?
                        .to_date_time(),
                );
            }
            Tag::Sequence => {
                seen = seen.advance_to(TrailingField::RevokedCertificates)?;
                check_revoked_entries(any.value(), is_v2)?;
                revoked_seq_value = Some(any.value());
            }
            tag if tag == CRL_EXTENSIONS_TAG => {
                seen = seen.advance_to(TrailingField::CrlExtensions)?;
                if !is_v2 {
                    return Err(X509Error::UnexpectedStructure("crlExtensions in a v1 CRL").into());
                }
                check_crl_extensions(any.value())?;
            }
            _ => return Err(X509Error::UnexpectedStructure("unexpected CRL field").into()),
        }
    }

    Ok(ParsedTbsCertList {
        crl: Crl {
            raw_der: raw,
            tbs_der,
            issuer: crate::x509::Name::try_from(issuer_dn_der)?,
            this_update,
            next_update,
            revoked_seq_value,
            signature_alg_oid,
            signature_bits,
        },
        tbs_signature_algorithm_der,
    })
}

/// A parsed `TBSCertList` and the exact `signature`
/// `AlgorithmIdentifier` it carries, for the RFC 5280 sec.5.1.1.2
/// comparison against the outer `signatureAlgorithm`.
struct ParsedTbsCertList<'a> {
    /// The CRL view.
    crl: Crl<'a>,
    /// `tbsCertList.signature`, tag and length included.
    tbs_signature_algorithm_der: &'a [u8],
}

/// The optional trailing fields of `TBSCertList`, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TrailingField {
    /// None read yet.
    Start,
    /// `nextUpdate`.
    NextUpdate,
    /// `revokedCertificates`.
    RevokedCertificates,
    /// `crlExtensions`.
    CrlExtensions,
}

impl TrailingField {
    /// Move past `next`, which must come after every field read so far.
    fn advance_to(self, next: Self) -> Result<Self, X509Error> {
        if next > self {
            Ok(next)
        } else {
            Err(X509Error::UnexpectedStructure(
                "tbsCertList field repeated or out of order",
            ))
        }
    }
}

/// Refuse a CRL that is not a complete list for its issuer, or that
/// carries a critical extension: this reader processes none, so a
/// critical one means the CRL MUST NOT be used (RFC 5280 sec.5.2).
///
/// `extensions` is the value of the `[0] EXPLICIT` wrapper: the
/// `Extensions` SEQUENCE (RFC 5280 sec.5.1.2.7).
fn check_crl_extensions(extensions: &[u8]) -> Result<(), CrlError> {
    let extensions = Extensions::from_der(extensions)
        .map_err(|_ignored| X509Error::UnexpectedStructure("crlExtensions"))?;
    let mut seen_oids: Vec<&[u8]> = Vec::new();
    for extension in &extensions {
        let oid = extension.extn_id.as_bytes();
        if seen_oids.contains(&oid) {
            return Err(X509Error::UnexpectedStructure("duplicate CRL extension").into());
        }
        seen_oids.push(oid);
        if oid == crate::oids::DELTA_CRL_INDICATOR.as_bytes() {
            return Err(CrlError::Delta);
        }
        if oid == crate::oids::ISSUING_DISTRIBUTION_POINT.as_bytes() {
            return Err(CrlError::Scoped);
        }
        if extension.critical {
            return Err(CrlError::UnsupportedCriticalExtension);
        }
    }
    Ok(())
}

/// Decode every `revokedCertificates` entry, refusing the CRL when one
/// does not decode, carries extensions in a v1 CRL (`is_v2` false,
/// RFC 5280 sec.5.1.2.6), carries duplicate entry extensions, or carries
/// a critical extension other than `reasonCode` (sec.5.3). `body` is
/// the SEQUENCE OF's value.
fn check_revoked_entries(body: &[u8], is_v2: bool) -> Result<(), CrlError> {
    let mut reader = SliceReader::new(body)
        .map_err(|_ignored| X509Error::UnexpectedStructure("revokedCertificates"))?;
    while !reader.is_finished() {
        let revoked = RevokedCert::<x509_cert::certificate::Rfc5280>::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("revokedCertificates entry"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("revokedCertificates entry"))?;
        if !is_v2 && revoked.crl_entry_extensions.is_some() {
            return Err(X509Error::UnexpectedStructure("crlEntryExtensions in a v1 CRL").into());
        }
        if let Some(entry_extensions) = &revoked.crl_entry_extensions {
            let mut seen_entry_oids: Vec<&[u8]> = Vec::new();
            for extension in entry_extensions {
                let oid = extension.extn_id.as_bytes();
                if seen_entry_oids.contains(&oid) {
                    return Err(
                        X509Error::UnexpectedStructure("duplicate CRL entry extension").into(),
                    );
                }
                seen_entry_oids.push(oid);
                if extension.critical && extension.extn_id != OID_CRL_REASONS {
                    return Err(CrlError::UnsupportedCriticalEntryExtension);
                }
            }
        }
    }
    Ok(())
}
