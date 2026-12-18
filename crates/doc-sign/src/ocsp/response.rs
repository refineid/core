// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Outer `OCSPResponse` / `BasicOCSPResponse` parsing and owned wrapper.

use refineid_cms::oid::{Oid, known};
use refineid_cms::x509::{Certificate, DateTime, SignatureOctets, X509Error};
use spki::der::asn1::AnyRef;
use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

#[cfg(test)]
use crate::identity::CertSerial;

use super::response_data::OcspHelpers;
use super::types::{OcspResponseStatus, ResponderId, ResponseNonce, SingleResponse, TAG_CONTEXT_0};
use super::verify::IssuerHashes;

// The `BasicOCSPResponse` `responseType` (`id-pkix-ocsp-basic`,
// RFC 6960 §4.2.1) is `known::BASIC_OCSP_RESPONSE`; the parser asserts
// it inside the outer `ResponseBytes` wrapper.

/// Parsed `OCSPResponse`.
///
/// The optional `basic` field carries the [`BasicOcspResponse`]
/// when `responseStatus = successful` and the embedded
/// `responseBytes` use `id-pkix-ocsp-basic` (the only response
/// type RFC 6960 defines).
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct OcspResponse<'a> {
    /// Top-level `responseStatus` decoded from the ENUMERATED.
    pub status: OcspResponseStatus,
    /// Embedded `BasicOcspResponse` when `status == Successful`
    /// and the wrapped `responseBytes` use the
    /// `id-pkix-ocsp-basic` type; `None` otherwise.
    pub basic: Option<BasicOcspResponse<'a>>,
}

/// Parsed `BasicOCSPResponse.tbsResponseData` plus the outer
/// signature material.
#[non_exhaustive]
#[derive(Debug, Clone)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the parsed-once typed values (produced_at, tbs_response_data_der, signature_alg_oid, ...) are intentionally pub for read; responses is intentionally private behind the single_responses() accessor so callers read the typed per-entry SingleResponse values, not the raw Vec."
)]
pub struct BasicOcspResponse<'a> {
    /// Certificate identity selected by the signed `ResponseData`.
    pub responder_id: ResponderId<'a>,
    /// `producedAt` from `tbsResponseData` per RFC 6960 §4.2.1
    /// -- the time the responder signed this reply.
    pub produced_at: DateTime,
    /// The decoded `tbsResponseData.responses`. Read via
    /// [`BasicOcspResponse::single_responses`].
    responses: Vec<SingleResponse>,
    /// `tbsResponseData` bytes (tag+length+value) -- exactly the
    /// bytes covered by the response signature.
    pub tbs_response_data_der: &'a [u8],
    /// `signatureAlgorithm.algorithm` OID body (the value of the
    /// `06 LL` TLV).
    pub signature_alg_oid: Oid<'a>,
    /// Outer `signature` BIT STRING value with the unused-bits
    /// leading byte stripped.
    pub signature_bits: SignatureOctets<'a>,
    /// DER bytes of each optional cert in the `[0] EXPLICIT
    /// certs SEQUENCE OF Certificate` field. Empty when the
    /// responder didn't embed any chain certs (it expects the
    /// caller to know the responder by some out-of-band means).
    pub embedded_cert_ders: Vec<&'a [u8]>,
    /// The OCSP nonce (RFC 8954) echoed in `responseExtensions`,
    /// when present -- match it against the request nonce.
    pub nonce: Option<ResponseNonce>,
}

impl BasicOcspResponse<'_> {
    /// Verify the response signature against the issuer's SPKI.
    ///
    /// # Errors
    /// As for `x509::verify_tbs_signature`.
    #[inline]
    pub(crate) fn verify_signature(
        &self,
        signer_spki: &crate::x509::SpkiDer<'_>,
    ) -> Result<(), crate::x509::VerifyError> {
        crate::x509::verify_tbs_signature(crate::x509::TbsSignature {
            tbs_der: self.tbs_response_data_der,
            signature_alg_oid: self.signature_alg_oid,
            signature_bits: self.signature_bits,
            issuer_spki: *signer_spki,
        })
    }

    /// The per-cert `SingleResponse` entries of `tbsResponseData`.
    #[inline]
    #[must_use]
    pub(crate) fn single_responses(&self) -> &[SingleResponse] {
        &self.responses
    }

    /// Whether any entry names `certificate` under `issuer`: the cheap,
    /// unverified relevance screening the trust judgement applies before
    /// it spends a signature verification on this response. It decides
    /// where verification effort goes, so the budget is spent on
    /// answers that could count: a status is read only from a
    /// [`VerifiedOcspResponse`](super::VerifiedOcspResponse).
    #[must_use]
    pub(crate) fn carries_status_for(
        &self,
        certificate: Certificate<'_>,
        issuer: Certificate<'_>,
    ) -> bool {
        let hashes = IssuerHashes::of(issuer);
        self.single_responses()
            .iter()
            .any(|response| hashes.matches(&response.cert_id, certificate))
    }

    /// Test-only convenience: find the `SingleResponse` whose
    /// `CertID` matches `serial`. Production reads status only via
    /// [`VerifiedOcspResponse::single_responses`](super::VerifiedOcspResponse::single_responses)
    /// (trust by construction), so this exists just to keep the parser KATs
    /// terse; `#[cfg(test)]`-gated to stay off the production
    /// surface.
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) fn find_serial(&self, serial: &CertSerial) -> Option<&SingleResponse> {
        self.single_responses()
            .iter()
            .find(|r| r.cert_id.serial() == serial)
    }
}

/// Owning wrapper around a parsed OCSP response.
///
/// Same pattern as [`crate::x509::OwnedCert`] /
/// [`crate::crl::OwnedCrl`]: holds the OCSP response DER plus a
/// re-parseable view. Public entry point under typing-discipline
/// rule D; free `parse_response` is `pub(crate)` because it
/// returns a borrowed view tied to the input.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct OwnedOcspResponse {
    /// DER bytes of the outer `OCSPResponse` SEQUENCE (RFC 6960
    /// §4.2.1). Validated at construction via [`OcspResponse::parse`];
    /// the [`Self::view`] re-parse cannot fail because the
    /// buffer is owned and immutable.
    der: Vec<u8>,
}

impl OwnedOcspResponse {
    /// Parse `der` as an OCSP response, allocating an owned copy
    /// so the wrapper is independent of the input borrow.
    ///
    /// # Errors
    /// [`X509Error`] from the OCSP parser.
    #[inline]
    pub fn from_der(der: &[u8]) -> Result<Self, X509Error> {
        let bytes = der.to_vec();
        // Validate the DER at construction; the parsed view borrows
        // `bytes` and is dropped immediately. `drop()` makes the
        // discard explicit (the parsed value owns a `Vec` of
        // borrowed cert DER slices, so the `let _` shape elides a
        // destructor).
        drop(OcspResponse::parse(&bytes)?);
        Ok(Self { der: bytes })
    }

    /// Re-parse the owned DER and hand back the borrowed view.
    ///
    /// # Performance
    /// Parses the DER on **every call** (O(n) in the DER length). For
    /// repeated field access bind the view once (`let resp = owned.view();`)
    /// and reuse it, rather than calling `view()` per field.
    ///
    /// # Panics
    /// Never -- [`from_der`] validated at construction.
    ///
    /// [`from_der`]: Self::from_der
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "Invariant: `from_der` parsed the same bytes and returned `Ok` before constructing `Self`; the bytes are owned and immutable, so re-parse cannot fail."
    )]
    #[inline]
    pub fn view(&self) -> OcspResponse<'_> {
        OcspResponse::parse(&self.der)
            .expect("OwnedOcspResponse: from_der validated DER at construction")
    }

    /// Raw DER bytes.
    #[inline]
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }
}

impl<'a> OcspResponse<'a> {
    /// Parse an `OCSPResponse` DER blob.
    ///
    /// # Errors
    /// Any der decode failure, or a top-level shape that doesn't match
    /// `OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED,
    /// responseBytes [0] EXPLICIT ResponseBytes OPTIONAL }`.
    #[inline]
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, X509Error> {
        let outer = AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP not a TLV"))?;
        if outer.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure("OCSP not SEQUENCE"));
        }
        let mut reader = SliceReader::new(outer.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP body"))?;

        // responseStatus ENUMERATED.
        let status_any = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("missing responseStatus"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("missing responseStatus"))?;
        if status_any.tag() != Tag::Enumerated {
            return Err(X509Error::UnexpectedStructure("malformed responseStatus"));
        }
        let &[status_byte] = status_any.value() else {
            return Err(X509Error::UnexpectedStructure("malformed responseStatus"));
        };
        let status = OcspResponseStatus::from_byte(status_byte);

        // responseBytes [0] EXPLICIT { responseType OID, response OCTET STRING }.
        let mut basic: Option<BasicOcspResponse<'_>> = None;
        if status == OcspResponseStatus::Successful && !reader.is_finished() {
            let rb_explicit_der = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responseBytes"))?;
            let rb_explicit = AnyRef::from_der(rb_explicit_der)
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responseBytes"))?;
            if rb_explicit_der.first() != Some(&TAG_CONTEXT_0) {
                return Err(X509Error::UnexpectedStructure(
                    "OCSP responseBytes not [0] EXPLICIT",
                ));
            }
            let rb_seq = AnyRef::from_der(rb_explicit.value()).map_err(|_ignored| {
                X509Error::UnexpectedStructure("OCSP responseBytes not SEQUENCE")
            })?;
            if rb_seq.tag() != Tag::Sequence {
                return Err(X509Error::UnexpectedStructure(
                    "OCSP responseBytes not SEQUENCE",
                ));
            }
            let mut rb_reader = SliceReader::new(rb_seq.value())
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responseBytes body"))?;
            let rtype = AnyRef::from_der(
                rb_reader
                    .tlv_bytes()
                    .map_err(|_ignored| X509Error::UnexpectedStructure("missing responseType"))?,
            )
            .map_err(|_ignored| X509Error::UnexpectedStructure("missing responseType"))?;
            if rtype.tag() != Tag::ObjectIdentifier {
                return Err(X509Error::UnexpectedStructure(
                    "responseType not OBJECT IDENTIFIER",
                ));
            }
            let resp_octet =
                AnyRef::from_der(rb_reader.tlv_bytes().map_err(|_ignored| {
                    X509Error::UnexpectedStructure("missing response octet")
                })?)
                .map_err(|_ignored| X509Error::UnexpectedStructure("missing response octet"))?;
            if resp_octet.tag() != Tag::OctetString {
                return Err(X509Error::UnexpectedStructure(
                    "response field not OCTET STRING",
                ));
            }
            if !rb_reader.is_finished() {
                return Err(X509Error::UnexpectedStructure(
                    "trailing fields in OCSP ResponseBytes",
                ));
            }
            // RFC 6960 defines only the basic-OCSP response type; any
            // other leaves `basic = None` and the caller falls back on
            // the top-level status.
            if rtype.value() == known::BASIC_OCSP_RESPONSE.as_bytes() {
                basic = Some(BasicOcspResponse::parse(resp_octet.value())?);
            }
            if !reader.is_finished() {
                return Err(X509Error::UnexpectedStructure(
                    "trailing fields in OCSPResponse",
                ));
            }
        }

        Ok(OcspResponse { status, basic })
    }
}

impl<'a> BasicOcspResponse<'a> {
    /// Decode the `BasicOCSPResponse` SEQUENCE (RFC 6960 §4.2.1).
    ///
    /// The outer fields are walked with der's `SliceReader` so the
    /// signature-covered `tbsResponseData` (and the embedded cert
    /// DERs) stay byte-exact zero-copy views; the structured
    /// `tbsResponseData` contents are decoded with x509-ocsp's typed
    /// `ResponseData`.
    pub(super) fn parse(der: &'a [u8]) -> Result<Self, X509Error> {
        // BasicOCSPResponse ::= SEQUENCE {
        //   tbsResponseData ResponseData, signatureAlgorithm,
        //   signature BIT STRING, certs [0] EXPLICIT ... OPTIONAL }
        let outer = AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("BasicOCSPResponse not a TLV"))?;
        if outer.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure(
                "BasicOCSPResponse not SEQUENCE",
            ));
        }
        let mut reader = SliceReader::new(outer.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("BasicOCSPResponse body"))?;

        // tbsResponseData -- exact bytes (the signature covers these).
        let tbs_response_data_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsResponseData"))?;

        // signatureAlgorithm AlgorithmIdentifier -- enforce RFC parameter rules.
        let sig_alg_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP signatureAlgorithm"))?;
        let signature_alg_oid = refineid_cms::x509::parse_signature_algorithm_identifier(
            sig_alg_der,
            "OCSP signatureAlgorithm",
        )?;

        // signature BIT STRING -- whole octets behind a zero
        // unused-bits byte.
        let sig_bits = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP signature"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP signature"))?;
        if sig_bits.tag() != Tag::BitString {
            return Err(X509Error::UnexpectedStructure(
                "OCSP signature not BIT STRING",
            ));
        }
        let signature_bits = SignatureOctets::parse(sig_bits.value(), "OCSP signature BIT STRING")?;

        // Optional [0] EXPLICIT certs SEQUENCE OF Certificate.
        let mut embedded_cert_ders: Vec<&[u8]> = Vec::new();
        if !reader.is_finished() {
            let certs_explicit_der = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certs field"))?;
            let certs_explicit = AnyRef::from_der(certs_explicit_der)
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certs field"))?;
            if certs_explicit_der.first() != Some(&TAG_CONTEXT_0) {
                return Err(X509Error::UnexpectedStructure(
                    "OCSP certs field not [0] EXPLICIT",
                ));
            }
            let certs_seq = AnyRef::from_der(certs_explicit.value())
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certs not SEQUENCE"))?;
            if certs_seq.tag() != Tag::Sequence {
                return Err(X509Error::UnexpectedStructure("OCSP certs not SEQUENCE"));
            }
            let mut certs_reader = SliceReader::new(certs_seq.value())
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certs body"))?;
            while !certs_reader.is_finished() {
                let cert_der = certs_reader
                    .tlv_bytes()
                    .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP embedded cert"))?;
                embedded_cert_ders.push(cert_der);
            }
            if !reader.is_finished() {
                return Err(X509Error::UnexpectedStructure(
                    "trailing fields in BasicOCSPResponse",
                ));
            }
        }

        let (responder_id, produced_at, responses, nonce) =
            OcspHelpers::parse_response_data(tbs_response_data_der)?;

        Ok(BasicOcspResponse {
            responder_id,
            produced_at,
            responses,
            tbs_response_data_der,
            signature_alg_oid,
            signature_bits,
            embedded_cert_ders,
            nonce,
        })
    }
}
