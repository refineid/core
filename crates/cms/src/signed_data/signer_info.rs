// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `SignerInfo` and `SignerIdentifier` parsing for CMS `SignedData`.

use refineid_ber::{BerTag, BerTlvAny, BerTlvIter, Integer, OctetString, Sequence, Set};

use super::algorithm::{HashAlgorithm, ParameterRule};
use super::error::{
    Asn1ContentExplicit0, Asn1ContentImplicit1, CmsError, SignerSubjectKeyIdentifier,
};
use super::types::{CmsHelpers, SignedOver, SignerIdentifier, SignerInfo, SignerInfoFields};

/// `SignerInfo` body bytes.
pub(super) struct SignerInfoBody<'a> {
    /// Inner `SignerInfo` `SEQUENCE` value bytes.
    pub(super) body: &'a [u8],
}

impl CmsHelpers {
    /// `parse_signer_info` associated function.
    pub(super) fn parse_signer_info<'a>(
        signer_info: &SignerInfoBody<'a>,
        expected_content_type: crate::oid::Oid<'a>,
    ) -> Result<SignerInfo<'a>, CmsError> {
        let mut children = BerTlvIter::new(signer_info.body);
        let version = children
            .next()
            .ok_or(CmsError::UnexpectedStructure("signerInfo missing version"))??
            .expect::<Integer>()
            .or(Err(CmsError::UnexpectedStructure(
                "signerInfo version not INTEGER",
            )))?;
        let sid = children
            .next()
            .ok_or(CmsError::UnexpectedStructure("signerInfo missing sid"))??;
        let mut fields_end = version.size().saturating_add(sid.size());
        let signer_identifier = Self::parse_signer_identifier(sid, version.value())?;

        let digest_alg_seq = children
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "signerInfo missing digestAlgorithm",
            ))??
            .expect::<Sequence>()
            .or(Err(CmsError::UnexpectedStructure(
                "digestAlgorithm not SEQUENCE",
            )))?;
        fields_end = fields_end.saturating_add(digest_alg_seq.size());
        let digest_parts = Self::parse_algorithm_identifier(digest_alg_seq)?;
        let digest_algorithm = HashAlgorithm::from_oid(digest_parts.oid)
            .ok_or(CmsError::UnsupportedDigestAlgorithm)?;
        Self::check_parameters(&digest_parts, ParameterRule::NullOrAbsent)?;

        let after_digest = children.next().ok_or(CmsError::UnexpectedStructure(
            "signerInfo missing signature material",
        ))??;
        fields_end = fields_end.saturating_add(after_digest.size());
        let (signed_attrs_value, signature_algorithm) =
            if after_digest.tag() == <Asn1ContentExplicit0 as BerTag>::TAG {
                let signature_algorithm = children.next().ok_or(
                    CmsError::UnexpectedStructure("signerInfo missing signatureAlgorithm"),
                )??;
                fields_end = fields_end.saturating_add(signature_algorithm.size());
                (Some(after_digest.value()), signature_algorithm)
            } else {
                (None, after_digest)
            };
        let sig_alg_seq =
            signature_algorithm
                .expect::<Sequence>()
                .or(Err(CmsError::UnexpectedStructure(
                    "signatureAlgorithm not SEQUENCE",
                )))?;
        let signature_scheme = Self::signature_scheme(
            &Self::parse_algorithm_identifier(sig_alg_seq)?,
            digest_algorithm,
        )?;
        let sig_octet = children
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "signerInfo missing signature material",
            ))??
            .expect::<OctetString>()
            .or(Err(CmsError::UnexpectedStructure(
                "signature not OCTET STRING",
            )))?;
        let signature = sig_octet.value();
        fields_end = fields_end.saturating_add(sig_octet.size());
        let archive_fields = SignerInfoFields(
            signer_info
                .body
                .get(..fields_end)
                .ok_or(CmsError::UnexpectedStructure("signerInfo fields truncated"))?,
        );

        let mut unsigned_attributes = Vec::new();
        if let Some(unsigned_attrs) = children.next() {
            let unsigned_attrs = unsigned_attrs?;
            if unsigned_attrs.tag() != <Asn1ContentImplicit1 as BerTag>::TAG {
                return Err(CmsError::UnexpectedStructure(
                    "signerInfo trailing field is not unsignedAttrs",
                ));
            }
            unsigned_attributes = Self::parse_attributes(unsigned_attrs.value(), false)?.attributes;
            if unsigned_attributes.is_empty() {
                return Err(CmsError::UnexpectedStructure("unsignedAttrs is empty"));
            }
        }
        if children.next().is_some() {
            return Err(CmsError::UnexpectedStructure(
                "signerInfo has trailing fields",
            ));
        }

        // signedAttrs handling: per RFC 5652 sec.5.4, when present the
        // signature is over DER(SET OF signed_attrs). The [0] IMPLICIT
        // tag is re-encoded as a SET (the universal SET tag) for
        // digest purposes.
        let signed = if let Some(attrs_value) = signed_attrs_value {
            // Re-encode as SET: tag + length + value, with the
            // tag byte drawn from `Set::TAG` (the named universal
            // SET tag constant); `to_be_bytes()` lets us grab the
            // low byte directly without a fallible
            // `u8::try_from(u16)`.
            let [_high, set_tag_lo] = <Set as BerTag>::TAG.to_be_bytes();
            let rebuilt = refineid_ber::tlv(set_tag_lo, attrs_value).or(Err(
                CmsError::UnexpectedStructure("signedAttrs exceed the DER length bound"),
            ))?;
            let parsed = Self::parse_attributes(attrs_value, true)?;
            if parsed.content_type != Some(expected_content_type) {
                return Err(CmsError::UnexpectedStructure(
                    "signed contentType does not match eContentType",
                ));
            }
            let message_digest = parsed.message_digest.ok_or(CmsError::UnexpectedStructure(
                "signedAttrs missing messageDigest",
            ))?;
            if message_digest.len() != digest_algorithm.digest_len() {
                return Err(CmsError::MessageDigestLength);
            }
            SignedOver::Attributes {
                der: rebuilt,
                attributes: parsed.attributes,
                message_digest,
            }
        } else {
            SignedOver::Content
        };
        Ok(SignerInfo {
            signer_identifier,
            digest_algorithm,
            signature_scheme,
            signature,
            archive_fields,
            signed,
            unsigned_attributes,
        })
    }

    /// Parse a CMS `SignerIdentifier` and enforce its version coupling.
    fn parse_signer_identifier<'a>(
        sid: BerTlvAny<'a>,
        version: &[u8],
    ) -> Result<SignerIdentifier<'a>, CmsError> {
        const VERSION_ISSUER_AND_SERIAL: u8 = 1;
        const VERSION_SUBJECT_KEY_IDENTIFIER: u8 = 3;

        if sid.tag() == <Sequence as BerTag>::TAG {
            if version != [VERSION_ISSUER_AND_SERIAL] {
                return Err(CmsError::UnexpectedStructure(
                    "issuerAndSerialNumber signerInfo version is not 1",
                ));
            }
            let sid = sid.expect::<Sequence>()?;
            let mut it = sid.iter_children();
            let issuer = it
                .next()
                .ok_or(CmsError::UnexpectedStructure("sid missing issuer"))??
                .expect::<Sequence>()
                .or(Err(CmsError::UnexpectedStructure(
                    "sid issuer is not Name SEQUENCE",
                )))?;
            let serial = it
                .next()
                .ok_or(CmsError::UnexpectedStructure("sid missing serialNumber"))??
                .expect::<Integer>()
                .or(Err(CmsError::UnexpectedStructure(
                    "sid serialNumber not INTEGER",
                )))?;
            if serial.value().is_empty() || it.next().is_some() {
                return Err(CmsError::UnexpectedStructure(
                    "issuerAndSerialNumber malformed",
                ));
            }
            let issuer_der = sid
                .value()
                .get(..issuer.size())
                .ok_or(CmsError::UnexpectedStructure("sid issuer truncated"))?;
            Ok(SignerIdentifier::IssuerAndSerialNumber {
                issuer_der,
                serial_number: serial.value(),
            })
        } else if sid.tag() == <SignerSubjectKeyIdentifier as BerTag>::TAG {
            if version != [VERSION_SUBJECT_KEY_IDENTIFIER] {
                return Err(CmsError::UnexpectedStructure(
                    "subjectKeyIdentifier signerInfo version is not 3",
                ));
            }
            let sid = sid.expect::<SignerSubjectKeyIdentifier>()?;
            if sid.value().is_empty() {
                return Err(CmsError::UnexpectedStructure(
                    "subjectKeyIdentifier is empty",
                ));
            }
            Ok(SignerIdentifier::SubjectKeyIdentifier(sid.value()))
        } else {
            Err(CmsError::UnexpectedStructure(
                "unsupported SignerIdentifier choice",
            ))
        }
    }
}
