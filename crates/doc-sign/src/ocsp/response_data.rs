// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `ResponseData` and inner `SingleResponse` / extension ASN.1 decoders.

use std::collections::HashSet;

use refineid_cms::oid::known;
use refineid_cms::x509::{DateTime, Name, X509Error};
use spki::der::asn1::{AnyRef, ObjectIdentifier};
use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

use crate::identity::CertSerial;

use super::OID_OCSP_NONCE;
use super::types::{
    CertId, CertIdHashes, CertStatus, DER_TRUE, ResponderId, ResponderKeyHash, ResponseNonce,
    SHA1_LEN, SingleResponse, TAG_BOOLEAN, TAG_CONTEXT_0, TAG_CONTEXT_0_PRIMITIVE, TAG_CONTEXT_1,
    TAG_CONTEXT_2, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
};

/// What [`OcspHelpers::parse_response_data`] takes out of a
/// `ResponseData`: who signed, when the responder spoke, what it said
/// about each certificate, and the nonce it echoed back if it echoed
/// one.
pub(super) type ResponseDataParts<'a> = (
    ResponderId<'a>,
    DateTime,
    Vec<SingleResponse>,
    Option<ResponseNonce>,
);

/// Helpers hosted on a unit struct (typing-discipline: no
/// free fns with borrowed parameters; see
/// `Documentation/policy/refinement-types.md`).
pub(super) struct OcspHelpers;

impl OcspHelpers {
    /// Decode `ResponseData` (RFC 6960 sec.4.2.1) into the four
    /// things this crate takes from it.
    ///
    /// ```text
    /// ResponseData ::= SEQUENCE {
    ///   version [0] EXPLICIT Version DEFAULT v1,
    ///   responderID ResponderID,
    ///   producedAt GeneralizedTime,
    ///   responses SEQUENCE OF SingleResponse,
    ///   responseExtensions [1] EXPLICIT Extensions OPTIONAL }
    /// ```
    ///
    /// The fields are read in their specified order: an optional v1
    /// version, the responder identity, `producedAt`, a non-empty list
    /// of responses with no `CertID` twice, then the optional
    /// extensions and nothing after them. `[1]` is told apart by
    /// position -- before `producedAt` it is the responder's name,
    /// after the responses the extensions.
    pub(super) fn parse_response_data(der: &[u8]) -> Result<ResponseDataParts<'_>, X509Error> {
        let mut reader = Self::sequence_reader(der, "OCSP tbsResponseData")?;
        let mut first = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responderID missing"))?;
        if first.first() == Some(&TAG_CONTEXT_0) {
            Self::parse_version(first)?;
            first = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responderID missing"))?;
        }
        let responder_id = Self::parse_responder_id(first)?;
        let produced_at = Self::generalized_time(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP producedAt missing"))?,
        )?;
        let responses_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responses missing"))?;
        let mut list = Self::sequence_reader(responses_der, "OCSP responses")?;
        let mut responses: Vec<SingleResponse> = Vec::new();
        let mut seen_cert_ids: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
        while !list.is_finished() {
            let entry = list
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP SingleResponse"))?;
            let response = Self::parse_single_response(entry)?;
            // A response reports what was known when it was produced
            // (RFC 6960 sec.2.2): no revocation after `producedAt`.
            if let CertStatus::Revoked { revoked_at, .. } = response.status
                && revoked_at > produced_at
            {
                return Err(X509Error::UnexpectedStructure(
                    "OCSP revocationTime after producedAt",
                ));
            }
            // The CertID is the first element of the entry; DER makes
            // equal CertIDs equal octets.
            let cert_id_der = Self::sequence_reader(entry, "OCSP SingleResponse")?
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP CertID"))?;
            if !seen_cert_ids.insert(cert_id_der) {
                return Err(X509Error::UnexpectedStructure(
                    "duplicate OCSP SingleResponse CertID",
                ));
            }
            responses.push(response);
        }
        if responses.is_empty() {
            return Err(X509Error::UnexpectedStructure("OCSP responses empty"));
        }

        let nonce = if reader.is_finished() {
            None
        } else {
            let extensions = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responseExtensions"))?;
            if extensions.first() != Some(&TAG_CONTEXT_1) {
                return Err(X509Error::UnexpectedStructure(
                    "OCSP unexpected ResponseData tail",
                ));
            }
            Self::nonce_from_extensions(Self::value_of(extensions, "OCSP extensions")?)?
        };
        if !reader.is_finished() {
            return Err(X509Error::UnexpectedStructure(
                "OCSP trailing ResponseData fields",
            ));
        }

        Ok((responder_id, produced_at, responses, nonce))
    }

    /// Decode the optional `ResponseData` version, accepting only v1.
    pub(super) fn parse_version(der: &[u8]) -> Result<(), X509Error> {
        /// `Version` v1, encoded as INTEGER 0 (RFC 6960 sec.4.2.1).
        const OCSP_VERSION_1: u8 = 0;
        let inner = Self::value_of(der, "OCSP version")?;
        let version = AnyRef::from_der(inner)
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP version"))?;
        if version.tag() != Tag::Integer || version.value() != [OCSP_VERSION_1] {
            return Err(X509Error::UnexpectedStructure("unsupported OCSP version"));
        }
        Ok(())
    }

    /// Decode the signer identity from its required CHOICE (RFC 6960
    /// sec.4.2.1): `byName [1] Name` or `byKey [2] KeyHash`, the
    /// latter a SHA-1 OCTET STRING.
    pub(super) fn parse_responder_id(der: &[u8]) -> Result<ResponderId<'_>, X509Error> {
        match der.first() {
            Some(&TAG_CONTEXT_1) => {
                let name_der = Self::value_of(der, "OCSP responderID byName")?;
                Ok(ResponderId::ByName(Name::try_from(name_der)?))
            }
            Some(&TAG_CONTEXT_2) => {
                let wrapped = Self::value_of(der, "OCSP responderID byKey")?;
                let key_hash = AnyRef::from_der(wrapped)
                    .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responder keyHash"))?;
                if key_hash.tag() != Tag::OctetString {
                    return Err(X509Error::UnexpectedStructure("OCSP responder keyHash"));
                }
                let digest: [u8; SHA1_LEN] = key_hash
                    .value()
                    .try_into()
                    .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responder keyHash"))?;
                Ok(ResponderId::ByKey(ResponderKeyHash(digest)))
            }
            _ => Err(X509Error::UnexpectedStructure("OCSP responderID")),
        }
    }

    /// Decode one `SingleResponse` (RFC 6960 sec.4.2.1).
    pub(super) fn parse_single_response(der: &[u8]) -> Result<SingleResponse, X509Error> {
        let mut reader = Self::sequence_reader(der, "OCSP SingleResponse")?;
        let cert_id = Self::parse_cert_id(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certID"))?,
        )?;
        let status = Self::parse_cert_status(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certStatus"))?,
        )?;
        let this_update = Self::generalized_time(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP thisUpdate"))?,
        )?;

        // RFC 6960 sec.4.2.1: optional nextUpdate [0] EXPLICIT, then
        // optional singleExtensions [1] EXPLICIT, each at most once and
        // in order.
        let mut next_update = None;
        let mut saw_single_extensions = false;
        while !reader.is_finished() {
            let field = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP SingleResponse tail"))?;
            match field.first() {
                Some(&TAG_CONTEXT_0) if next_update.is_none() && !saw_single_extensions => {
                    next_update = Some(Self::generalized_time(Self::value_of(
                        field,
                        "OCSP nextUpdate",
                    )?)?);
                }
                Some(&TAG_CONTEXT_1) if !saw_single_extensions => {
                    saw_single_extensions = true;
                    Self::check_single_extensions(Self::value_of(field, "OCSP singleExtensions")?)?;
                }
                _ => {
                    return Err(X509Error::UnexpectedStructure(
                        "OCSP unexpected or duplicate SingleResponse tail",
                    ));
                }
            }
        }

        Ok(SingleResponse {
            cert_id,
            status,
            this_update,
            next_update,
        })
    }

    /// Decode a `CertID` (RFC 6960 sec.4.1.1).
    pub(super) fn parse_cert_id(der: &[u8]) -> Result<CertId, X509Error> {
        let mut reader = Self::sequence_reader(der, "OCSP CertID")?;
        let algorithm = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("CertID hashAlgorithm"))?;
        let oid =
            refineid_cms::x509::parse_hash_algorithm_identifier(algorithm, "CertID hashAlgorithm")?;
        let issuer_name_hash = Self::octet_string(&mut reader, "CertID issuerNameHash")?;
        let issuer_key_hash = Self::octet_string(&mut reader, "CertID issuerKeyHash")?;
        let hashes = if oid == known::SHA1 {
            CertIdHashes::Sha1 {
                issuer_name_hash: issuer_name_hash
                    .try_into()
                    .map_err(|_ignored| X509Error::UnexpectedStructure("CertID SHA-1 name hash"))?,
                issuer_key_hash: issuer_key_hash
                    .try_into()
                    .map_err(|_ignored| X509Error::UnexpectedStructure("CertID SHA-1 key hash"))?,
            }
        } else if oid == known::SHA256 {
            CertIdHashes::Sha256 {
                issuer_name_hash: issuer_name_hash.try_into().map_err(|_ignored| {
                    X509Error::UnexpectedStructure("CertID SHA-256 name hash")
                })?,
                issuer_key_hash: issuer_key_hash.try_into().map_err(|_ignored| {
                    X509Error::UnexpectedStructure("CertID SHA-256 key hash")
                })?,
            }
        } else {
            let algorithm = ObjectIdentifier::from_bytes(oid.as_bytes())
                .map_err(|_ignored| X509Error::UnexpectedStructure("CertID hashAlgorithm"))?;
            CertIdHashes::Unsupported {
                algorithm,
                issuer_name_hash,
                issuer_key_hash,
            }
        };
        let serial_tlv = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("CertID serialNumber"))?;
        if serial_tlv.first() != Some(&TAG_INTEGER) {
            return Err(X509Error::UnexpectedStructure("CertID serialNumber"));
        }
        let serial =
            CertSerial::from_bytes(Self::value_of(serial_tlv, "CertID serialNumber")?.to_vec());
        if !reader.is_finished() {
            return Err(X509Error::UnexpectedStructure(
                "trailing fields in OCSP CertID",
            ));
        }

        Ok(CertId::new(hashes, serial))
    }

    /// Decode the `certStatus` CHOICE (RFC 6960 sec.4.2.1).
    ///
    /// ```text
    /// CertStatus ::= CHOICE {
    ///   good    [0] IMPLICIT NULL,
    ///   revoked [1] IMPLICIT RevokedInfo,
    ///   unknown [2] IMPLICIT UnknownInfo }
    /// RevokedInfo ::= SEQUENCE {
    ///   revocationTime GeneralizedTime,
    ///   revocationReason [0] EXPLICIT CRLReason OPTIONAL }
    /// ```
    ///
    /// An alternative this crate does not know reads as `Unknown`
    /// rather than as an error, which is the safe direction: the
    /// reading of a status nobody here understands is that the
    /// responder vouched for nothing.
    fn parse_cert_status(der: &[u8]) -> Result<CertStatus, X509Error> {
        match der.first() {
            Some(&TAG_CONTEXT_0_PRIMITIVE) => {
                if !Self::value_of(der, "OCSP good CertStatus")?.is_empty() {
                    return Err(X509Error::UnexpectedStructure(
                        "non-empty OCSP good CertStatus",
                    ));
                }
                Ok(CertStatus::Good)
            }
            Some(&TAG_CONTEXT_1) => {
                let mut reader = SliceReader::new(Self::value_of(der, "OCSP RevokedInfo")?)
                    .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP RevokedInfo body"))?;
                let revoked_at = Self::generalized_time(
                    reader
                        .tlv_bytes()
                        .map_err(|_ignored| X509Error::UnexpectedStructure("revocationTime"))?,
                )?;
                let mut reason = None;
                if !reader.is_finished() {
                    let field = reader.tlv_bytes().map_err(|_ignored| {
                        X509Error::UnexpectedStructure("OCSP RevokedInfo tail")
                    })?;
                    if field.first() != Some(&TAG_CONTEXT_0) || !reader.is_finished() {
                        return Err(X509Error::UnexpectedStructure(
                            "OCSP unexpected RevokedInfo tail",
                        ));
                    }
                    let enumerated = Self::value_of(field, "revocationReason")?;
                    if enumerated.first() != Some(&super::types::TAG_ENUMERATED) {
                        return Err(X509Error::UnexpectedStructure(
                            "OCSP revocationReason not ENUMERATED",
                        ));
                    }
                    let &[code] = Self::value_of(enumerated, "CRLReason")? else {
                        return Err(X509Error::UnexpectedStructure(
                            "OCSP CRLReason must be one octet",
                        ));
                    };
                    reason = Some(crate::crl::CrlReason::from_code(code).ok_or(
                        X509Error::UnexpectedStructure("unknown OCSP CRLReason code"),
                    )?);
                }
                Ok(CertStatus::Revoked { revoked_at, reason })
            }
            Some(&super::types::TAG_CONTEXT_2_PRIMITIVE) => {
                if !Self::value_of(der, "OCSP unknown CertStatus")?.is_empty() {
                    return Err(X509Error::UnexpectedStructure(
                        "non-empty OCSP unknown CertStatus",
                    ));
                }
                Ok(CertStatus::Unknown)
            }
            _ => Err(X509Error::UnexpectedStructure("invalid OCSP CertStatus")),
        }
    }

    /// Parse one `Extension` (RFC 5280 sec.4.1) into `(oid, critical, value_tlv)`.
    fn parse_extension(
        extension: &[u8],
        malformed: X509Error,
    ) -> Result<(const_oid::ObjectIdentifier, bool, &[u8]), X509Error> {
        let mut fields = Self::sequence_reader(extension, "OCSP Extension body")?;
        let oid_tlv = fields.tlv_bytes().map_err(|_ignored| malformed)?;
        if oid_tlv.first() != Some(&TAG_OID) {
            return Err(malformed);
        }
        let oid_bytes = Self::value_of(oid_tlv, "OCSP Extension OID")?;
        let oid =
            const_oid::ObjectIdentifier::from_bytes(oid_bytes).map_err(|_ignored| malformed)?;
        let mut value = fields.tlv_bytes().map_err(|_ignored| malformed)?;
        let mut critical = false;
        if value.first() == Some(&TAG_BOOLEAN) {
            if Self::value_of(value, "OCSP Extension critical")? != [DER_TRUE] {
                return Err(malformed);
            }
            critical = true;
            value = fields.tlv_bytes().map_err(|_ignored| malformed)?;
        }
        if value.first() != Some(&TAG_OCTET_STRING) || !fields.is_finished() {
            return Err(malformed);
        }
        Ok((oid, critical, value))
    }

    /// Validate `singleExtensions` (RFC 6960 sec.4.2.1): well-formed,
    /// no duplicate OIDs, and no unsupported critical extension.
    fn check_single_extensions(extensions: &[u8]) -> Result<(), X509Error> {
        const MALFORMED: X509Error = X509Error::UnexpectedStructure("OCSP singleExtension");
        let mut reader = Self::sequence_reader(extensions, "OCSP singleExtensions")?;
        if reader.is_finished() {
            return Err(MALFORMED);
        }
        let mut seen_oids: HashSet<const_oid::ObjectIdentifier> = HashSet::new();
        while !reader.is_finished() {
            let extension = reader.tlv_bytes().map_err(|_ignored| MALFORMED)?;
            let (oid, critical, _) = Self::parse_extension(extension, MALFORMED)?;
            if !seen_oids.insert(oid) {
                return Err(X509Error::UnexpectedStructure(
                    "duplicate OCSP single extension OID",
                ));
            }
            if critical {
                return Err(X509Error::UnexpectedStructure(
                    "unsupported critical OCSP single extension",
                ));
            }
        }
        Ok(())
    }

    /// Read `responseExtensions` (RFC 6960 sec.4.2.1): every `Extension`
    /// whole (RFC 5280 sec.4.1), the nonce (RFC 8954 sec.2.1) when present,
    /// and a refusal for duplicates or unsupported critical extensions.
    pub(super) fn nonce_from_extensions(
        extensions: &[u8],
    ) -> Result<Option<ResponseNonce>, X509Error> {
        const MALFORMED: X509Error = X509Error::UnexpectedStructure("OCSP Extension");
        let mut reader = Self::sequence_reader(extensions, "OCSP Extensions")?;
        if reader.is_finished() {
            return Err(MALFORMED);
        }
        let mut nonce = None;
        let mut seen_oids: HashSet<const_oid::ObjectIdentifier> = HashSet::new();
        while !reader.is_finished() {
            let extension = reader.tlv_bytes().map_err(|_ignored| MALFORMED)?;
            let (oid, critical, value) = Self::parse_extension(extension, MALFORMED)?;
            if oid != OID_OCSP_NONCE {
                if !seen_oids.insert(oid) {
                    return Err(X509Error::UnexpectedStructure(
                        "duplicate OCSP response extension",
                    ));
                }
                if critical {
                    return Err(X509Error::UnexpectedStructure(
                        "unsupported critical OCSP response extension",
                    ));
                }
                continue;
            }
            if nonce.is_some() {
                return Err(X509Error::UnexpectedStructure("duplicate OCSP nonce"));
            }
            let inner = Self::value_of(value, "OCSP extnValue")?;
            let bytes = if inner.first() == Some(&TAG_OCTET_STRING) {
                Self::value_of(inner, "OCSP nonce")?
            } else {
                inner
            };
            nonce = Some(
                ResponseNonce::new(bytes)
                    .ok_or(X509Error::UnexpectedStructure("OCSP nonce length"))?,
            );
        }
        Ok(nonce)
    }

    /// A reader over the body of a TLV that must be a SEQUENCE.
    pub(super) fn sequence_reader<'d>(
        der: &'d [u8],
        what: &'static str,
    ) -> Result<SliceReader<'d>, X509Error> {
        if der.first() != Some(&TAG_SEQUENCE) {
            return Err(X509Error::UnexpectedStructure(what));
        }
        SliceReader::new(Self::value_of(der, what)?)
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))
    }

    /// The value bytes of one TLV.
    pub(super) fn value_of<'d>(der: &'d [u8], what: &'static str) -> Result<&'d [u8], X509Error> {
        Ok(AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))?
            .value())
    }

    /// The next TLV, which must be an OCTET STRING, as its contents.
    fn octet_string(
        reader: &mut SliceReader<'_>,
        what: &'static str,
    ) -> Result<Vec<u8>, X509Error> {
        let tlv_bytes = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        if tlv_bytes.first() != Some(&TAG_OCTET_STRING) {
            return Err(X509Error::UnexpectedStructure(what));
        }
        Ok(Self::value_of(tlv_bytes, what)?.to_vec())
    }

    /// A `GeneralizedTime` TLV as a [`DateTime`].
    fn generalized_time(der: &[u8]) -> Result<DateTime, X509Error> {
        Ok(spki::der::asn1::GeneralizedTime::from_der(der)
            .map_err(|_ignored| X509Error::InvalidTime)?
            .to_date_time())
    }
}
