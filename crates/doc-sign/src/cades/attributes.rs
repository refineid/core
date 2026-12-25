// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::ber::tlv;
use refineid_cms::oid;

use super::types::{
    DigestAlgorithm, SignerParameters, SigningTime, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID,
    TAG_SEQUENCE, TAG_SET, TAG_UTC_TIME, ToBeSigned,
};

/// Number of `CAdES` B-B signed attributes.
const SIGNED_ATTR_CAPACITY: usize = 4;

/// Divisor to split a raw `r || s` ECDSA signature in half.
const ECDSA_PAIR_DIVISOR: usize = 2;

/// High bit mask for DER INTEGER sign-extension check.
const HIGH_BIT_MASK: u8 = 0x80;

/// Build the signed attributes for one signer.
///
/// `content_digest` is the digest of the document under
/// `parameters.digest_algorithm` -- of the PDF byte ranges for `PAdES`,
/// of the container entry for `ASiC`, of the file for a detached
/// signature. This function never sees the document itself.
///
/// The four attributes are the `CAdES` B-B set. They are emitted in DER
/// SET order, which is ascending by encoded octets rather than by OID
/// value or by any order chosen here (X.690 section 11.6). A SET that is
/// merely in a sensible order is not DER and verifiers do reject it.
#[must_use]
pub fn signed_attributes(parameters: &SignerParameters<'_>, content_digest: &[u8]) -> ToBeSigned {
    let mut attributes: Vec<Vec<u8>> = Vec::with_capacity(SIGNED_ATTR_CAPACITY);

    attributes.push(attribute(
        oid::known::CONTENT_TYPE,
        tlv(TAG_OID, oid::known::DATA.as_bytes()),
    ));
    attributes.push(attribute(
        oid::known::MESSAGE_DIGEST,
        tlv(TAG_OCTET_STRING, content_digest),
    ));
    if let Some(time) = parameters.signing_time.and_then(SigningTime::to_utc_time) {
        attributes.push(attribute(
            crate::oids::SIGNING_TIME,
            tlv(TAG_UTC_TIME, &time),
        ));
    }
    attributes.push(attribute(
        crate::oids::SIGNING_CERTIFICATE_V2,
        signing_certificate_v2(parameters),
    ));

    attributes.sort_unstable();
    let mut body = Vec::new();
    for attribute_der in attributes {
        body.extend_from_slice(&attribute_der);
    }
    ToBeSigned::from_der(tlv(TAG_SET, &body))
}

/// One `Attribute ::= SEQUENCE { attrType OID, attrValues SET OF ANY }`.
pub(super) fn attribute(attribute_type: oid::Oid<'_>, value_der: Vec<u8>) -> Vec<u8> {
    let mut body = tlv(TAG_OID, attribute_type.as_bytes());
    body.extend_from_slice(&tlv(TAG_SET, &value_der));
    tlv(TAG_SEQUENCE, &body)
}

/// `SigningCertificateV2` (RFC 5035 section 3), binding the signature to
/// the exact certificate that made it.
///
/// Without it a signature can be replayed against a different
/// certificate carrying the same key, which is why `CAdES` makes it
/// mandatory rather than optional.
///
/// `issuerSerial` is omitted. It is OPTIONAL in the ASN.1 and the
/// `certHash` already pins the certificate uniquely; including it would
/// add a second, weaker identifier that has to agree with the first.
fn signing_certificate_v2(parameters: &SignerParameters<'_>) -> Vec<u8> {
    let cert_hash = parameters
        .digest_algorithm
        .digest(&parameters.certificate.to_der());

    // ESSCertIDv2 ::= SEQUENCE { hashAlgorithm DEFAULT sha256,
    //                            certHash OCTET STRING, ... }
    // The DEFAULT must be omitted when it is the value, per DER.
    let mut cert_id_body = Vec::new();
    if parameters.digest_algorithm != DigestAlgorithm::Sha256 {
        cert_id_body.extend_from_slice(&parameters.digest_algorithm.algorithm_identifier());
    }
    cert_id_body.extend_from_slice(&tlv(TAG_OCTET_STRING, &cert_hash));
    let cert_id = tlv(TAG_SEQUENCE, &cert_id_body);

    // SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2 }
    tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &cert_id))
}

/// Convert a raw `r || s` ECDSA signature to the DER form CMS carries.
///
/// FINEID cards return the raw pair -- 96 bytes for P-384, per S1 v4.2
/// sec.3.8.3 -- and CMS wants `SEQUENCE { r INTEGER, s INTEGER }`. The
/// mismatch is silent in the worst way: the raw bytes go into the
/// `signature` OCTET STRING happily and produce a structure that every
/// verifier rejects for a reason that points nowhere near the encoding.
///
/// The card never returns DER, so nothing here tries to recognise it:
/// a pair whose first bytes happen to spell a SEQUENCE tag and a
/// plausible length is still a pair and is split like any other.
///
/// The reverse conversion, for XML signatures, is
/// [`crate::xades::ecdsa_signature_to_xml`]. Cards need this one;
/// signers that already produce DER need that one.
///
/// Returns `None` unless `raw` is an even, non-empty number of bytes.
#[must_use]
pub fn ecdsa_signature_to_cms(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() || !raw.len().is_multiple_of(ECDSA_PAIR_DIVISOR) {
        return None;
    }
    let (r, s) = raw.split_at(raw.len() / ECDSA_PAIR_DIVISOR);
    let mut body = der_integer(r);
    body.extend_from_slice(&der_integer(s));
    Some(tlv(TAG_SEQUENCE, &body))
}

/// One coordinate as a DER INTEGER.
///
/// Two adjustments, both required by X.690 sec.8.3 and both a common
/// source of signatures that verify in one library and not another:
/// leading zero octets are stripped because DER INTEGERs are minimal,
/// and a zero octet is then prepended when the top bit is set, because
/// without it the value would read as negative.
fn der_integer(coordinate: &[u8]) -> Vec<u8> {
    // All zero falls back to a single zero octet: a DER INTEGER always
    // has at least one content octet.
    let magnitude = coordinate.iter().position(|byte| *byte != 0).map_or_else(
        || &[0][..],
        |first| coordinate.get(first..).unwrap_or_default(),
    );
    let mut value = Vec::with_capacity(magnitude.len().saturating_add(1));
    if magnitude
        .first()
        .is_some_and(|byte| *byte & HIGH_BIT_MASK != 0)
    {
        value.push(0);
    }
    value.extend_from_slice(magnitude);
    tlv(TAG_INTEGER, &value)
}
