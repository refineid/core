// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! X.509 certificate views ([`Certificate`]) and owned container ([`OwnedCert`]).

use super::DateTime;
use super::algorithm::parse_signature_algorithm_identifier;
use super::error::{SerialNumber, SignatureOctets, X509Error};
use super::extensions::{extract_authority_key_identifier_key_id, extract_subject_key_identifier};
use super::name::Name;
use super::spki::SpkiDer;
use super::tbs::parse_tbs;
use super::verify::{TbsSignature, VerifyError, verify_tbs_signature};
use crate::oid::Oid;

/// X.509 v3 certificate, parsed for card-status purposes.
///
/// `Copy` since every field is either an `&'a [u8]` borrow or a
/// `Copy` typed wrapper -- the struct is just a bundle of views
/// over the same input buffer. Cheap to pass by value.
#[derive(Debug, Clone, Copy)]
pub struct Certificate<'a> {
    /// Whole certificate DER as handed in.
    pub raw_der: &'a [u8],
    /// `tbsCertificate` SEQUENCE bytes including its outer tag +
    /// length -- exactly the bytes covered by the signature.
    pub tbs_der: &'a [u8],
    /// `serialNumber` ([`SerialNumber`]).
    pub serial_der: SerialNumber<'a>,
    /// `issuer` Distinguished Name (the whole `Name` SEQUENCE,
    /// outer tag/length included). Typed [`Name`] so attribute
    /// lookups are methods and the DN bytes -- needed for an OCSP
    /// `IssuerNameHash` -- come out via [`Name::as_der`].
    pub issuer: Name<'a>,
    /// `subject` Distinguished Name as a typed [`Name`] view.
    pub subject: Name<'a>,
    /// `notBefore` from the cert's validity window (RFC 5280
    /// §4.1.2.5). Decoded from `UTCTime` / `GeneralizedTime` by
    /// x509-cert -- the `UTCTime` year is normalised to 4 digits
    /// per RFC 5280 §4.1.2.5.1.
    pub not_before: DateTime,
    /// `notAfter` from the cert's validity window. See
    /// [`Certificate::not_before`] for the encoding rules; the
    /// pair `(not_before, not_after)` defines the cert's
    /// temporal validity per RFC 5280 §4.1.2.5.
    pub not_after: DateTime,
    /// `subjectPublicKeyInfo`, parse-validated at cert-parse
    /// time. Access the DER bytes via [`SpkiDer::as_der`] and
    /// the algorithm summary via [`SpkiDer::algorithm`].
    pub spki: SpkiDer<'a>,
    /// `extensions` SEQUENCE value bytes (inside the `[3]` EXPLICIT
    /// wrapper) -- a sequence of Extension SEQUENCEs, ready for
    /// per-OID lookup. `None` for cert v1.
    pub extensions: Option<&'a [u8]>,
    /// Signature algorithm OID body (the value of the `06 LL`
    /// TLV inside `signatureAlgorithm`). E.g.
    /// `1.2.840.113549.1.1.11` for sha256WithRSAEncryption.
    /// Typed via [`crate::oid::Oid`] -- the parser validates the
    /// OID structure at the cert-parse trust boundary.
    pub signature_alg_oid: Oid<'a>,
    /// The `signature` octets ([`SignatureOctets`]).
    pub signature_bits: SignatureOctets<'a>,
}

impl<'a> Certificate<'a> {
    /// Parse a complete X.509 v3 certificate DER blob.
    ///
    /// # Errors
    /// Any BER-level decode failure, or a top-level shape that does not
    /// look like `Certificate ::= SEQUENCE { TBSCertificate,
    /// AlgorithmIdentifier, BIT STRING }`.
    pub fn from_der(der: &'a [u8]) -> Result<Self, X509Error> {
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
        // signature }. Walk the three children with the vetted `der`
        // reader, capturing each as its exact input-borrowed TLV slice
        // (Reader::tlv_bytes) -- tbsCertificate therefore stays the
        // precise signed bytes (no re-encode), with no hand-rolled walk.
        use ::spki::der::asn1::AnyRef;
        use ::spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

        let cert = AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("Certificate not a TLV"))?;
        if cert.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure("Certificate not SEQUENCE"));
        }
        let mut reader = SliceReader::new(cert.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("Certificate body"))?;
        // tbsCertificate -- the exact bytes the issuer signed.
        let tbs_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertificate"))?;
        let sig_alg_tlv = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("signatureAlgorithm"))?;
        let sig_tlv = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("signature"))?;
        if !reader.is_finished() {
            return Err(X509Error::UnexpectedStructure(
                "Certificate trailing fields",
            ));
        }

        // signatureAlgorithm SEQUENCE { OID, params? } -- enforce RFC
        // parameter rules and exact arity.
        let signature_alg_oid =
            parse_signature_algorithm_identifier(sig_alg_tlv, "signatureAlgorithm")?;

        // signature BIT STRING (RFC 5280 sec.4.1.1.3) -- whole octets
        // behind a zero unused-bits octet.
        let sig_any = AnyRef::from_der(sig_tlv)
            .map_err(|_ignored| X509Error::UnexpectedStructure("signature not a TLV"))?;
        if sig_any.tag() != Tag::BitString {
            return Err(X509Error::UnexpectedStructure("signature not BIT STRING"));
        }
        let signature_bits = SignatureOctets::parse(sig_any.value(), "signature BIT STRING")?;

        let certificate = parse_tbs(tbs_der, der, signature_alg_oid, signature_bits)?;
        // RFC 5280 sec.4.1.1.2: signatureAlgorithm MUST contain the
        // same algorithm identifier as tbsCertificate.signature.
        if certificate.tbs_signature_algorithm_der != sig_alg_tlv {
            return Err(X509Error::UnexpectedStructure(
                "signatureAlgorithm differs from tbsCertificate.signature",
            ));
        }
        Ok(certificate.certificate)
    }

    /// Verify that this certificate was signed by `issuer`. Looks
    /// up the signature algorithm from `self` and pulls the
    /// issuer's public key from the issuer cert's SPKI.
    ///
    /// `issuer` is taken by value (`Certificate<'_>` is a small
    /// `Copy`-friendly view of borrowed fields, so this is no
    /// more expensive than passing a reference).
    ///
    /// # Errors
    /// [`VerifyError`] as for the inner signature-verification
    /// helpers (unsupported algorithm, RSA verify failure, etc.).
    pub fn verify_signed_by(&self, issuer: Certificate<'_>) -> Result<(), VerifyError> {
        verify_tbs_signature(TbsSignature {
            tbs_der: self.tbs_der,
            signature_alg_oid: self.signature_alg_oid,
            signature_bits: self.signature_bits,
            issuer_spki: issuer.spki,
        })
    }

    /// Return the Subject Key Identifier (`2.5.29.14`, RFC 5280
    /// §4.2.1.2) key-identifier octets when present and well formed.
    ///
    /// Returns `None` when the extension is absent, empty, or malformed.
    #[must_use]
    pub fn subject_key_identifier(&self) -> Option<&'a [u8]> {
        self.extensions.and_then(extract_subject_key_identifier)
    }

    /// Return the `keyIdentifier` field (`[0] IMPLICIT OCTET STRING`)
    /// of the Authority Key Identifier extension (`2.5.29.35`, RFC 5280
    /// §4.2.1.1) when present and well formed.
    ///
    /// Returns `None` when the extension or its `keyIdentifier` field is
    /// absent, empty, duplicated, or malformed.
    #[must_use]
    pub fn authority_key_identifier_key_id(&self) -> Option<&'a [u8]> {
        self.extensions
            .and_then(extract_authority_key_identifier_key_id)
    }
}

/// Owning wrapper around a parsed X.509 certificate.
///
/// Holds the cert's DER bytes plus a re-parseable view. Public
/// entry point under typing-discipline rule D: free
/// `parse_certificate` returns `Certificate<'_>` (a borrowed
/// view tied to the input) so the rule-D-clean form is to wrap
/// the bytes in an [`OwnedCert`] and call [`OwnedCert::view`]
/// when a borrowed view is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedCert {
    /// `der` field.
    der: Vec<u8>,
}

impl OwnedCert {
    /// Parse `der` as an X.509 certificate, allocating an owned
    /// copy of the bytes so the wrapper is independent of the
    /// input borrow.
    ///
    /// # Errors
    /// [`X509Error`] from the cert parser.
    pub fn from_der(der: &[u8]) -> Result<Self, X509Error> {
        let bytes = der.as_ref().to_vec();
        Certificate::from_der(&bytes)?;
        Ok(Self { der: bytes })
    }

    /// Re-parse the owned DER and hand back the borrowed view.
    ///
    /// # Performance
    /// Parses the DER on **every call** (O(n) in the DER length). For
    /// repeated field access bind the view once (`let cert = owned.view();`)
    /// and reuse it, rather than calling `view()` per field.
    ///
    /// # Panics
    /// Never -- [`from_der`] validated at construction.
    ///
    /// [`from_der`]: Self::from_der.
    // Invariant: OwnedCert::from_der ran the certificate parser
    // over the same byte buffer; re-parse of identical bytes
    // cannot fail.
    #[must_use]
    pub fn view(&self) -> Certificate<'_> {
        #[expect(
            clippy::expect_used,
            reason = "OwnedCert::from_der validated the exact DER bytes at construction"
        )]
        Certificate::from_der(&self.der).expect("invariant: from_der validated DER at construction")
    }

    /// Raw DER bytes the wrapper owns.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// Consume the wrapper and return the owned DER bytes.
    #[must_use]
    pub fn into_der(self) -> Vec<u8> {
        self.der
    }
}
