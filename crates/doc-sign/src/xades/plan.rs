// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `XAdES` signature planning and final XML assembly.

use core::fmt::Write as _;

use crate::asic::{DataObject, NAMESPACE_ASIC};
use crate::base64;
use crate::cades::{DigestAlgorithm, SignerParameters};
use crate::validation::ValidationMaterial;

use super::constants::{NAMESPACE_DSIG, NAMESPACE_XADES, SIGNATURE_ID, SIGNATURE_VALUE_ID};
use super::writer::{
    archive_timestamp_element, unsigned_signature_properties, write_signed_info,
    write_signed_properties,
};

/// What can go wrong before a signature exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesError {
    /// No signing time was supplied.
    ///
    /// `CAdES` treats `signing-time` as optional; `XAdES` does not.
    /// `EN 319 132-1 sec.5.2.1` makes `SigningTime` mandatory in
    /// `SignedSignatureProperties`, so there is nothing sensible to
    /// write when the caller leaves it out.
    SigningTimeRequired,
    /// The container carries no data objects. A signature over nothing
    /// verifies happily and attests nothing.
    NoDataObjects,
}

impl core::fmt::Display for XadesError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::SigningTimeRequired => f.write_str("XAdES requires a signing time"),
            Self::NoDataObjects => f.write_str("XAdES requires at least one data object"),
        }
    }
}

impl core::error::Error for XadesError {}

/// A signature with everything built except the signature value.
#[derive(Debug, Clone)]
pub struct SignaturePlan {
    /// `ds:SignedInfo`, in canonical form: the octets to sign.
    signed_info: String,
    /// `xades:SignedProperties`, in canonical form. Already digested
    /// into `signed_info`; kept because it has to be written out again,
    /// byte for byte, inside `ds:Object`.
    signed_properties: String,
    /// The signer's certificate, for `ds:KeyInfo`.
    certificate_der: Vec<u8>,
}

impl SignaturePlan {
    /// The octets the card must sign.
    ///
    /// `ds:SignedInfo` in its canonical form. The verifier will
    /// canonicalise its own copy and expect these same bytes; a
    /// re-serialisation, a reindent, or a stray XML declaration produces
    /// a signature over octets nobody else computes.
    #[must_use]
    pub const fn signed_info(&self) -> &[u8] {
        self.signed_info.as_bytes()
    }

    /// Digest of [`Self::signed_info`], to hand to the card.
    #[must_use]
    pub fn digest(&self, algorithm: DigestAlgorithm) -> Vec<u8> {
        algorithm.digest(self.signed_info.as_bytes())
    }

    /// The `ds:SignatureValue` element, in canonical form.
    ///
    /// This is what a `SignatureTimeStamp` is computed over --
    /// `EN 319 132-1 sec.5.2.3.1` timestamps the canonicalised
    /// *element*, tags and all, not the signature octets and not the
    /// base64 text. Digesting the raw signature instead produces a
    /// token that attests something appearing nowhere in the document.
    ///
    /// # Canonical form
    ///
    /// `xmlns:ds` is declared here, redundantly with the enclosing
    /// `ds:Signature`, for the reason [`Self::signed_info`] gives: a
    /// subtree digested on its own is canonicalised with no ancestors
    /// in scope, so it has to carry the declaration it uses. Attributes
    /// follow canonical order -- namespace declarations, then `Id`.
    #[must_use]
    pub fn signature_value_element(signature: &[u8]) -> String {
        format!(
            "<ds:SignatureValue xmlns:ds=\"{NAMESPACE_DSIG}\" Id=\"{SIGNATURE_VALUE_ID}\">{}</ds:SignatureValue>",
            base64::encode(signature)
        )
    }

    /// Digest of [`Self::signature_value_element`], for a TSA.
    #[must_use]
    pub fn timestamp_digest(signature: &[u8], algorithm: DigestAlgorithm) -> Vec<u8> {
        algorithm.digest(Self::signature_value_element(signature).as_bytes())
    }

    /// Assemble `META-INF/signatures0.xml` without an archive
    /// timestamp: level B, T or LT by what `timestamps` and `material`
    /// hold.
    ///
    /// `signature` is what the card returned for [`Self::digest`].
    /// `timestamps` are RFC 3161 tokens over
    /// [`Self::signature_value_element`]; each becomes its own
    /// `xades:SignatureTimeStamp`, and an empty slice leaves the
    /// signature at baseline level `B`.
    ///
    /// # ECDSA
    ///
    /// XML signatures carry an ECDSA signature as the raw `r || s`
    /// coordinate pair (RFC 4051 sec.2.3), each padded to the field
    /// size. CMS carries the same signature as a DER `SEQUENCE` of two
    /// INTEGERs. They are not interchangeable and the difference is
    /// silent: a DER blob here produces a well-formed document that
    /// every verifier rejects. If the card returns DER -- most do --
    /// convert it with [`super::ecdsa_signature_to_xml`] first.
    #[must_use]
    pub fn finish(
        &self,
        signature: &[u8],
        timestamps: &[Vec<u8>],
        material: &ValidationMaterial,
    ) -> Vec<u8> {
        self.write(signature, timestamps, material, None)
    }

    /// Assemble `META-INF/signatures0.xml` at level B-LTA: as
    /// [`Self::finish`], plus an `xadesv141:ArchiveTimeStamp` holding
    /// `archive_token`, an RFC 3161 token over
    /// [`Self::archive_input`] of the same arguments.
    #[must_use]
    pub fn finish_archived(
        &self,
        signature: &[u8],
        timestamps: &[Vec<u8>],
        material: &ValidationMaterial,
        archive_token: &[u8],
    ) -> Vec<u8> {
        self.write(signature, timestamps, material, Some(archive_token))
    }

    /// The octets an `ArchiveTimeStamp` placed after the properties
    /// [`Self::finish`] writes must imprint (`ETSI EN 319 132-1`
    /// V1.3.1 clause 5.5.2.3, the not distributed case).
    ///
    /// In order: what each `ds:Reference` digests -- every data
    /// object's content, which a detached reference without transforms
    /// dereferences to as an octet stream, then the canonical
    /// `SignedProperties` -- then the canonical `ds:SignedInfo`,
    /// `ds:SignatureValue` and `ds:KeyInfo`, then every unsigned
    /// signature property in document order. The only `ds:Object`
    /// holds `QualifyingProperties`, so step 6 adds nothing.
    ///
    /// Every element here is written in exclusive canonical form, so
    /// these are the document's own bytes; nothing is re-serialised.
    #[must_use]
    pub fn archive_input(
        &self,
        objects: &[DataObject],
        signature: &[u8],
        timestamps: &[Vec<u8>],
        material: &ValidationMaterial,
    ) -> Vec<u8> {
        let mut input = Vec::new();
        for object in objects {
            input.extend_from_slice(&object.content);
        }
        input.extend_from_slice(self.signed_properties.as_bytes());
        input.extend_from_slice(self.signed_info.as_bytes());
        input.extend_from_slice(Self::signature_value_element(signature).as_bytes());
        input.extend_from_slice(self.key_info().as_bytes());
        for property in unsigned_signature_properties(timestamps, material) {
            input.extend_from_slice(property.as_bytes());
        }
        input
    }

    /// `ds:KeyInfo` with the signer's certificate, in canonical form:
    /// it declares the `ds` prefix itself, as a subset of its own must
    /// (`Exclusive XML Canonicalization 1.0` sec.3).
    fn key_info(&self) -> String {
        format!(
            "<ds:KeyInfo xmlns:ds=\"{NAMESPACE_DSIG}\">\n<ds:X509Data>\n<ds:X509Certificate>{}</ds:X509Certificate>\n</ds:X509Data>\n</ds:KeyInfo>",
            base64::encode(&self.certificate_der)
        )
    }

    /// The document, with an archive timestamp when one is given.
    fn write(
        &self,
        signature: &[u8],
        timestamps: &[Vec<u8>],
        material: &ValidationMaterial,
        archive_token: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut document = String::from(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        document.push('\n');
        // The container-level wrapper. Not canonicalised and not
        // digested -- nothing signs it -- so ordinary XML rules apply
        // from here down, except inside the subtrees that are.
        let _ignored = writeln!(
            document,
            r#"<asic:XAdESSignatures xmlns:asic="{NAMESPACE_ASIC}">"#
        );
        let _ignored = writeln!(
            document,
            r#"<ds:Signature xmlns:ds="{NAMESPACE_DSIG}" Id="{SIGNATURE_ID}">"#
        );

        // Byte for byte as signed. Never rebuilt here.
        document.push_str(&self.signed_info);
        document.push('\n');

        // Byte for byte as the timestamp digested it, whether or not
        // one was taken: one spelling of this element, always.
        document.push_str(&Self::signature_value_element(signature));
        document.push('\n');

        // Byte for byte as an archive timestamp digests it.
        document.push_str(&self.key_info());
        document.push('\n');

        document.push_str("<ds:Object>\n");
        let _ignored = writeln!(
            document,
            r##"<xades:QualifyingProperties xmlns:xades="{NAMESPACE_XADES}" Target="#{SIGNATURE_ID}">"##
        );
        // Byte for byte as digested by the second reference.
        document.push_str(&self.signed_properties);
        document.push('\n');
        // Unsigned: no signature covers them, which is why a timestamp
        // over the signature can live here. Each property is still
        // written in canonical form, because an archive timestamp
        // digests each one on its own.
        let mut properties = unsigned_signature_properties(timestamps, material);
        if let Some(token) = archive_token {
            properties.push(archive_timestamp_element(token));
        }
        if !properties.is_empty() {
            document.push_str("<xades:UnsignedProperties>\n");
            document.push_str("<xades:UnsignedSignatureProperties>\n");
            for property in &properties {
                document.push_str(property);
                document.push('\n');
            }
            document.push_str("</xades:UnsignedSignatureProperties>\n");
            document.push_str("</xades:UnsignedProperties>\n");
        }
        document.push_str("</xades:QualifyingProperties>\n");
        document.push_str("</ds:Object>\n");

        document.push_str("</ds:Signature>\n");
        document.push_str("</asic:XAdESSignatures>\n");
        document.into_bytes()
    }
}

/// Build the signature over `objects` and return the plan to sign it.
///
/// # Errors
///
/// [`XadesError::SigningTimeRequired`] when `parameters.signing_time` is
/// `None`, [`XadesError::NoDataObjects`] when `objects` is empty.
pub fn plan(
    objects: &[DataObject],
    parameters: &SignerParameters<'_>,
) -> Result<SignaturePlan, XadesError> {
    let Some(signing_time) = parameters.signing_time else {
        return Err(XadesError::SigningTimeRequired);
    };
    if objects.is_empty() {
        return Err(XadesError::NoDataObjects);
    }

    let signed_properties = write_signed_properties(objects, parameters, signing_time);
    let properties_digest = parameters
        .digest_algorithm
        .digest(signed_properties.as_bytes());
    let signed_info = write_signed_info(objects, parameters, &properties_digest);

    Ok(SignaturePlan {
        signed_info,
        signed_properties,
        certificate_der: parameters.certificate.to_der().to_vec(),
    })
}
