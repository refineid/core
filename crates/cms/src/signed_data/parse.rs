// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Outer `ContentInfo` / `SignedData` structural parsing, including
//! `encapContentInfo`, `certificates`, and `crls` (`RevocationInfoChoice`).

use refineid_ber::{
    BerTag, BerTlv, BerTlvAny, BerTlvIter, Integer, OctetString, Oid, Sequence, Set,
};

use super::error::{Asn1ContentExplicit0, Asn1ContentImplicit1, CmsError};
use super::signer_info::SignerInfoBody;
use super::types::{CmsHelpers, EncodedTlv, RevocationInfo, RevocationInfoChoice, SignedData};
use crate::oid::known;

/// `ContentInfo` DER wrapper for CMS parser helpers.
struct ContentInfoDer<'a> {
    /// `ContentInfo` DER bytes.
    input: &'a [u8],
}

/// `SignedData` body bytes.
struct SignedDataBody<'a> {
    /// Inner `SignedData` `SEQUENCE` value bytes.
    body: &'a [u8],
}

impl<'a> SignedData<'a> {
    /// Parse a CMS `SignedData` from raw DER (RFC 5652 §5.1).
    /// Accepts:
    ///   1. Bare `SignedData` SEQUENCE,
    ///   2. `ContentInfo` wrapping `SignedData` (RFC 5652 §3).
    ///
    /// The detection is by the outer tag byte; the function never
    /// touches the inner certificate / signature material beyond
    /// borrowing slices from `input` (lifetime-tied output).
    ///
    /// # Errors
    /// [`CmsError`] for any structural, algorithm or attribute
    /// invariant the input breaks.
    pub fn parse(input: &'a [u8]) -> Result<Self, CmsError> {
        // `split_first` fuses the empty-input check and the first-byte
        // peek into one pattern, leaving no bare indexing on `input[0]`.
        let Some((&first, _rest)) = input.split_first() else {
            return Err(CmsError::UnexpectedStructure("empty input"));
        };
        let signed_data_body = match u16::from(first) {
            // SEQUENCE -- either ContentInfo or a bare SignedData.
            <Sequence as BerTag>::TAG => {
                let outer =
                    CmsHelpers::parse_exact::<Sequence>(input, "trailing bytes after CMS value")?;
                let mut it = BerTlvIter::new(outer.value());
                let first_any = it.next().ok_or(CmsError::UnexpectedStructure("empty"))??;
                if first_any.tag() == <Oid as BerTag>::TAG {
                    CmsHelpers::decode_content_info(&ContentInfoDer { input })?
                } else {
                    // A bare SignedData starts with its INTEGER version;
                    // ContentInfo starts with an OID.
                    outer.value()
                }
            }
            _ => return Err(CmsError::UnexpectedStructure("unknown wrapper tag")),
        };
        CmsHelpers::parse_signed_data_body(&SignedDataBody {
            body: signed_data_body,
        })
    }
}

impl CmsHelpers {
    /// Parse one typed TLV and reject any bytes after it.
    pub(super) fn parse_exact<'a, T: BerTag>(
        input: &'a [u8],
        trailing: &'static str,
    ) -> Result<BerTlv<'a, T>, CmsError> {
        let tlv = BerTlv::<T>::parse(input)?;
        if tlv.size() != input.len() {
            return Err(CmsError::UnexpectedStructure(trailing));
        }
        Ok(tlv)
    }

    /// `decode_content_info` associated function.
    fn decode_content_info<'a>(content_info: &ContentInfoDer<'a>) -> Result<&'a [u8], CmsError> {
        // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT ANY }
        let outer =
            Self::parse_exact::<Sequence>(content_info.input, "trailing bytes after ContentInfo")?;
        let mut it = BerTlvIter::new(outer.value());
        let oid = it
            .next()
            .ok_or(CmsError::UnexpectedStructure("ContentInfo missing OID"))??
            .expect::<Oid>()
            .or(Err(CmsError::UnexpectedStructure(
                "ContentInfo OID malformed",
            )))?;
        crate::oid::Oid::new(oid.value()).or(Err(CmsError::UnexpectedStructure(
            "ContentInfo OID malformed",
        )))?;
        if oid.value() != known::SIGNED_DATA.as_bytes() {
            return Err(CmsError::UnexpectedStructure("ContentInfo not SignedData"));
        }
        let explicit = it
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "ContentInfo missing [0] EXPLICIT",
            ))??
            .expect::<Asn1ContentExplicit0>()
            .or(Err(CmsError::UnexpectedStructure(
                "ContentInfo content tag not [0] EXPLICIT",
            )))?;
        if it.next().is_some() {
            return Err(CmsError::UnexpectedStructure(
                "ContentInfo has trailing fields",
            ));
        }
        let inner_sd = Self::parse_exact::<Sequence>(
            explicit.value(),
            "trailing bytes in ContentInfo content",
        )?;
        Ok(inner_sd.value())
    }

    /// `parse_signed_data_body` associated function.
    ///
    /// Deliberately one long function: the `SignedData` grammar is
    /// kept in field order so the ordering and one-signer invariants
    /// remain auditable top to bottom.
    fn parse_signed_data_body<'a>(
        signed_data: &SignedDataBody<'a>,
    ) -> Result<SignedData<'a>, CmsError> {
        let mut it = BerTlvIter::new(signed_data.body);
        let version = it
            .next()
            .ok_or(CmsError::UnexpectedStructure("SignedData missing version"))??
            .expect::<Integer>()
            .or(Err(CmsError::UnexpectedStructure(
                "SignedData version not INTEGER",
            )))?;
        if version.value().is_empty() {
            return Err(CmsError::UnexpectedStructure("SignedData version is empty"));
        }

        let digest_algorithms = it
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "SignedData missing digestAlgorithms",
            ))??
            .expect::<Set>()
            .or(Err(CmsError::UnexpectedStructure(
                "SignedData digestAlgorithms not SET",
            )))?;
        let digest_algorithm_oids = Self::parse_digest_algorithms(digest_algorithms.value())?;

        let encap = it
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "SignedData missing encapContentInfo",
            ))??
            .expect::<Sequence>()
            .or(Err(CmsError::UnexpectedStructure(
                "encapContentInfo not SEQUENCE",
            )))?;
        let mut e_it = BerTlvIter::new(encap.value());
        let econtent_type = e_it
            .next()
            .ok_or(CmsError::UnexpectedStructure("encap missing eContentType"))??
            .expect::<Oid>()
            .or(Err(CmsError::UnexpectedStructure("eContentType not OID")))?;
        let econtent_type_oid = crate::oid::Oid::new(econtent_type.value()).or(Err(
            CmsError::UnexpectedStructure("eContentType OID malformed"),
        ))?;
        let econtent_type_der = EncodedTlv(
            encap
                .value()
                .get(..econtent_type.size())
                .ok_or(CmsError::UnexpectedStructure("eContentType truncated"))?,
        );
        // `eContent [0] EXPLICIT` is optional: absent means the
        // detached form (RFC 5652 sec.5.2).
        let econtent_der = match e_it.next() {
            None => None,
            Some(field) => {
                let explicit = field?.expect::<Asn1ContentExplicit0>().or(Err(
                    CmsError::UnexpectedStructure("eContent is not [0] EXPLICIT"),
                ))?;
                if e_it.next().is_some() {
                    return Err(CmsError::UnexpectedStructure(
                        "encapContentInfo has trailing fields",
                    ));
                }
                let econtent_octet = Self::parse_exact::<OctetString>(
                    explicit.value(),
                    "trailing bytes in eContent",
                )?;
                Some(econtent_octet.value())
            }
        };

        let mut remaining = Vec::new();
        for tlv in it {
            remaining.push(tlv?);
        }

        let mut field_index = 0_usize;
        let mut certificates_der = Vec::new();
        if remaining
            .get(field_index)
            .is_some_and(|field| field.tag() == <Asn1ContentExplicit0 as BerTag>::TAG)
        {
            let certificates = remaining
                .get(field_index)
                .ok_or(CmsError::UnexpectedStructure("certificates missing"))?;
            certificates_der = Self::parse_certificates(certificates.value())?;
            field_index = field_index.saturating_add(1);
        }
        let mut revocation_info = Vec::new();
        if remaining
            .get(field_index)
            .is_some_and(|field| field.tag() == <Asn1ContentImplicit1 as BerTag>::TAG)
        {
            let crls = remaining
                .get(field_index)
                .ok_or(CmsError::UnexpectedStructure("crls missing"))?;
            revocation_info = Self::parse_revocation_info(crls.value())?;
            field_index = field_index.saturating_add(1);
        }

        let signer_infos = remaining
            .get(field_index)
            .ok_or(CmsError::UnexpectedStructure(
                "SignedData missing signerInfos",
            ))?
            .expect::<Set>()
            .or(Err(CmsError::UnexpectedStructure(
                "SignedData signerInfos not SET",
            )))?;
        field_index = field_index.saturating_add(1);
        if field_index != remaining.len() {
            return Err(CmsError::UnexpectedStructure(
                "SignedData has trailing or out-of-order fields",
            ));
        }

        let mut signers = BerTlvIter::new(signer_infos.value());
        let signer_tlv = signers
            .next()
            .ok_or(CmsError::UnexpectedStructure("signerInfos is empty"))??
            .expect::<Sequence>()
            .or(Err(CmsError::UnexpectedStructure(
                "signerInfo not SEQUENCE",
            )))?;
        match signers.next() {
            None => {}
            Some(Ok(_extra)) => {
                return Err(CmsError::UnexpectedStructure(
                    "SignedData must contain exactly one signerInfo",
                ));
            }
            Some(Err(error)) => return Err(error.into()),
        }
        let signer = Self::parse_signer_info(
            &SignerInfoBody {
                body: signer_tlv.value(),
            },
            econtent_type_oid,
        )?;
        if !digest_algorithm_oids.contains(&signer.digest_algorithm.oid()) {
            return Err(CmsError::UnexpectedStructure(
                "signer digestAlgorithm absent from SignedData set",
            ));
        }

        Ok(SignedData {
            econtent_type_oid,
            econtent_type_der,
            econtent_der,
            certificates_der,
            revocation_info,
            signer,
        })
    }

    /// Collect direct X.509 `Certificate` choices and reject every other
    /// `CertificateChoices` alternative rather than silently truncating.
    fn parse_certificates(certificates: &[u8]) -> Result<Vec<&[u8]>, CmsError> {
        if certificates.is_empty() {
            return Err(CmsError::UnexpectedStructure("empty certificates field"));
        }
        let mut result = Vec::new();
        let mut cursor = 0_usize;
        while cursor < certificates.len() {
            let tail = certificates
                .get(cursor..)
                .ok_or(CmsError::UnexpectedStructure("certificate cursor invalid"))?;
            let certificate = BerTlvAny::parse(tail)?;
            if certificate.tag() != <Sequence as BerTag>::TAG {
                return Err(CmsError::UnexpectedStructure(
                    "unsupported CMS CertificateChoices entry",
                ));
            }
            let end = cursor.saturating_add(certificate.size());
            let certificate_der = certificates
                .get(cursor..end)
                .ok_or(CmsError::UnexpectedStructure("certificate truncated"))?;
            result.push(certificate_der);
            cursor = end;
        }
        Ok(result)
    }

    /// Collect the `RevocationInfoChoice` entries, each with its
    /// complete TLV, and reject any alternative RFC 5652 sec.10.2.1
    /// does not define, and an empty set.
    fn parse_revocation_info(crls: &[u8]) -> Result<Vec<RevocationInfo<'_>>, CmsError> {
        let mut result = Vec::new();
        let mut cursor = 0_usize;
        while cursor < crls.len() {
            let tail = crls
                .get(cursor..)
                .ok_or(CmsError::UnexpectedStructure("crls cursor invalid"))?;
            let choice = BerTlvAny::parse(tail)?;
            let end = cursor.saturating_add(choice.size());
            let choice_der = crls
                .get(cursor..end)
                .ok_or(CmsError::UnexpectedStructure("crls entry truncated"))?;
            let encoded = EncodedTlv(choice_der);
            let entry = |choice| RevocationInfo { choice, encoded };
            if choice.tag() == <Sequence as BerTag>::TAG {
                result.push(entry(RevocationInfoChoice::Crl(choice_der)));
            } else if choice.tag() == <Asn1ContentImplicit1 as BerTag>::TAG {
                let value = choice.value();
                let format_tlv = BerTlvAny::parse(value)
                    .or(Err(CmsError::UnexpectedStructure(
                        "otherRevInfoFormat missing",
                    )))?
                    .expect::<Oid>()
                    .or(Err(CmsError::UnexpectedStructure(
                        "otherRevInfoFormat not OID",
                    )))?;
                let format = crate::oid::Oid::new(format_tlv.value()).or(Err(
                    CmsError::UnexpectedStructure("otherRevInfoFormat OID malformed"),
                ))?;
                let info_der = value
                    .get(format_tlv.size()..)
                    .filter(|rest| !rest.is_empty())
                    .ok_or(CmsError::UnexpectedStructure("otherRevInfo missing"))?;
                let info = BerTlvAny::parse(info_der)?;
                if info.size() != info_der.len() {
                    return Err(CmsError::UnexpectedStructure(
                        "OtherRevocationInfoFormat has trailing fields",
                    ));
                }
                if format == known::OCSP_RESPONSE_REVOCATION_INFO {
                    // RFC 5940 sec.4.1: the value is an `OCSPResponse`.
                    if info.tag() != <Sequence as BerTag>::TAG {
                        return Err(CmsError::UnexpectedStructure(
                            "id-ri-ocsp-response value is not an OCSPResponse",
                        ));
                    }
                    result.push(entry(RevocationInfoChoice::OcspResponse(info_der)));
                } else {
                    result.push(entry(RevocationInfoChoice::Other { format, info_der }));
                }
            } else {
                return Err(CmsError::UnexpectedStructure(
                    "unsupported CMS RevocationInfoChoice entry",
                ));
            }
            cursor = end;
        }
        if result.is_empty() {
            return Err(CmsError::UnexpectedStructure("empty crls field"));
        }
        Ok(result)
    }
}
