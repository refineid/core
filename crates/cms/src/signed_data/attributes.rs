// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signed and unsigned `Attribute` set parsing for CMS `SignerInfo`.

use refineid_ber::{BerTlvIter, OctetString, Oid, Sequence, Set};

use super::error::CmsError;
use super::types::{CmsAttribute, CmsHelpers, EncodedTlv};
use crate::oid::known;

/// Parsed mandatory fields from a signed-attribute set.
pub(super) struct ParsedSignedAttributes<'a> {
    /// All attributes, retained for profile-specific validation.
    pub(super) attributes: Vec<CmsAttribute<'a>>,
    /// Unique `contentType` value.
    pub(super) content_type: Option<crate::oid::Oid<'a>>,
    /// Unique `messageDigest` value.
    pub(super) message_digest: Option<&'a [u8]>,
}

impl CmsHelpers {
    /// Require a constructed IMPLICIT field to contain complete TLVs.
    fn validate_nonempty_tlv_stream(values: &[u8], empty: &'static str) -> Result<(), CmsError> {
        let mut count = 0_usize;
        for value in BerTlvIter::new(values) {
            value?;
            count = count.saturating_add(1);
        }
        if count == 0 {
            return Err(CmsError::UnexpectedStructure(empty));
        }
        Ok(())
    }

    /// Parse an Attribute set. Signed attributes require exactly one
    /// `contentType` and one `messageDigest`, each with one typed value.
    pub(super) fn parse_attributes(
        attrs_value: &[u8],
        require_mandatory_signed: bool,
    ) -> Result<ParsedSignedAttributes<'_>, CmsError> {
        let mut attributes = Vec::new();
        let mut content_type = None;
        let mut message_digest = None;
        let mut offset: usize = 0;
        let mut prev_attr_der: Option<&[u8]> = None;

        for attr in BerTlvIter::new(attrs_value) {
            let attr = attr?
                .expect::<Sequence>()
                .or(Err(CmsError::UnexpectedStructure("attribute not SEQUENCE")))?;
            let attr_end = offset
                .checked_add(attr.size())
                .ok_or(CmsError::UnexpectedStructure("attribute slice overflow"))?;
            let attr_der = attrs_value
                .get(offset..attr_end)
                .ok_or(CmsError::UnexpectedStructure("attribute slice truncated"))?;
            offset = attr_end;
            if require_mandatory_signed {
                if let Some(prev) = prev_attr_der
                    && attr_der <= prev
                {
                    return Err(CmsError::UnexpectedStructure(
                        "signedAttrs SET OF is not in DER order",
                    ));
                }
                prev_attr_der = Some(attr_der);
            }
            let mut it = attr.iter_children();
            let oid = it
                .next()
                .ok_or(CmsError::UnexpectedStructure("attribute missing OID"))??
                .expect::<Oid>()
                .or(Err(CmsError::UnexpectedStructure("attribute type not OID")))?;
            let type_der = EncodedTlv(
                attr.value()
                    .get(..oid.size())
                    .ok_or(CmsError::UnexpectedStructure("attribute OID truncated"))?,
            );
            let oid = crate::oid::Oid::new(oid.value()).or(Err(CmsError::UnexpectedStructure(
                "attribute OID malformed",
            )))?;
            let values = it
                .next()
                .ok_or(CmsError::UnexpectedStructure("attribute missing values"))??
                .expect::<Set>()
                .or(Err(CmsError::UnexpectedStructure(
                    "attribute values not SET",
                )))?;
            if it.next().is_some() {
                return Err(CmsError::UnexpectedStructure(
                    "attribute has trailing fields",
                ));
            }
            Self::validate_nonempty_tlv_stream(values.value(), "attribute value set is empty")?;

            if require_mandatory_signed && oid == known::CONTENT_TYPE {
                if content_type.is_some() {
                    return Err(CmsError::UnexpectedStructure(
                        "duplicate signed contentType attribute",
                    ));
                }
                let value = Self::parse_exact::<Oid>(
                    values.value(),
                    "contentType attribute has multiple values",
                )?;
                content_type = Some(crate::oid::Oid::new(value.value()).or(Err(
                    CmsError::UnexpectedStructure("contentType attribute OID malformed"),
                ))?);
            } else if require_mandatory_signed && oid == known::MESSAGE_DIGEST {
                if message_digest.is_some() {
                    return Err(CmsError::UnexpectedStructure(
                        "duplicate signed messageDigest attribute",
                    ));
                }
                let value = Self::parse_exact::<OctetString>(
                    values.value(),
                    "messageDigest attribute has multiple values",
                )?;
                message_digest = Some(value.value());
            }
            attributes.push(CmsAttribute {
                oid,
                type_der,
                values_der: values.value(),
            });
        }

        if require_mandatory_signed && content_type.is_none() {
            return Err(CmsError::UnexpectedStructure(
                "signedAttrs missing contentType",
            ));
        }
        if require_mandatory_signed && message_digest.is_none() {
            return Err(CmsError::UnexpectedStructure(
                "signedAttrs missing messageDigest",
            ));
        }
        Ok(ParsedSignedAttributes {
            attributes,
            content_type,
            message_digest,
        })
    }
}
