// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Reading `ds:Signature` elements from `ASiC` `XAdES` signature files.

use super::algorithms::{canonicalization_method, signature_method};
use super::constants::{
    ATTRIBUTE_ALGORITHM, ELEMENT_CANONICALIZATION_METHOD, ELEMENT_COUNTER_SIGNATURE,
    ELEMENT_KEY_INFO, ELEMENT_OBJECT, ELEMENT_QUALIFYING_PROPERTIES, ELEMENT_REFERENCE,
    ELEMENT_SIGNATURE, ELEMENT_SIGNATURE_METHOD, ELEMENT_SIGNATURE_VALUE, ELEMENT_SIGNED_INFO,
    ELEMENT_SIGNED_PROPERTIES, ELEMENT_SIGNED_SIGNATURE_PROPERTIES, ELEMENT_SIGNING_CERTIFICATE,
    ELEMENT_SIGNING_CERTIFICATE_V2, ELEMENT_UNSIGNED_PROPERTIES,
    ELEMENT_UNSIGNED_SIGNATURE_PROPERTIES, ELEMENT_X509_CERTIFICATE, ELEMENT_X509_DATA,
    ELEMENT_XADES_SIGNATURES,
};
use super::properties::{
    SignerBinding, read_cert_digest, read_reference, select_signer, single_signing_time,
};
use super::signature::{XadesReadError, XadesSignature, XadesUnsupported};
use super::timestamps::{read_archive_timestamps, read_unsigned};
use crate::asic::NAMESPACE_ASIC;
use crate::base64;
use crate::validation::ValidationMaterial;
use crate::verification::asic::{AsicContainer, Entry};
use crate::verification::xml::{ElementRef, XmlDocument};
use crate::xades::{NAMESPACE_DSIG, NAMESPACE_XADES};

/// Read every `ds:Signature` in the container's signature files: in
/// each file, the root itself, or the children of an
/// `asic:XAdESSignatures` root. Each signature is its own result: one
/// that lacks `ds:SignedInfo`, a decodable `ds:SignatureValue`, a
/// readable digest or a parseable signer certificate is an `Err` beside
/// the others.
///
/// # Errors
/// [`XadesReadError`] when a file is not accepted XML or holds no
/// signature.
pub fn signatures(
    container: &AsicContainer,
) -> Result<Vec<Result<XadesSignature, XadesReadError>>, XadesReadError> {
    let mut all = Vec::new();
    for file in container.xades_signature_files() {
        all.extend(file_signatures(file)?);
    }
    Ok(all)
}

/// Every `ds:Signature` in one signature file, each read on its own so
/// one malformed signature leaves the others readable.
fn file_signatures(
    file: &Entry,
) -> Result<Vec<Result<XadesSignature, XadesReadError>>, XadesReadError> {
    let document = XmlDocument::parse(file.content().to_vec()).map_err(XadesReadError::Xml)?;
    let root = document.root();
    let elements: Vec<ElementRef<'_>> = if root.is(NAMESPACE_DSIG, ELEMENT_SIGNATURE) {
        vec![root]
    } else if root.is(NAMESPACE_ASIC, ELEMENT_XADES_SIGNATURES) {
        root.children_named(NAMESPACE_DSIG, ELEMENT_SIGNATURE)
            .collect()
    } else {
        Vec::new()
    };
    if elements.is_empty() {
        return Err(XadesReadError::NoSignature);
    }
    Ok(elements
        .into_iter()
        .map(|element| XadesSignature::read(&document, element, None, &[]))
        .collect())
}

impl XadesSignature {
    /// Read one `ds:Signature`. `countersigned` is the
    /// `ds:SignatureValue` it counter-signs when it sits in a
    /// `xades:CounterSignature`, and `outer_certificates` the
    /// `CertificateValues` of every signature it is nested in, which
    /// may carry a counter-signer's certificate (EN 319 132-1 sec.5.4.2
    /// item 6).
    fn read(
        document: &XmlDocument,
        signature: ElementRef<'_>,
        countersigned: Option<ElementRef<'_>>,
        outer_certificates: &[Vec<u8>],
    ) -> Result<Self, XadesReadError> {
        let signed_info = signature
            .unique_child(NAMESPACE_DSIG, ELEMENT_SIGNED_INFO)
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignedInfo"))?
            .ok_or(XadesReadError::Malformed("no SignedInfo"))?;
        let signature_value_element = signature
            .unique_child(NAMESPACE_DSIG, ELEMENT_SIGNATURE_VALUE)
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignatureValue"))?
            .ok_or(XadesReadError::Malformed("no SignatureValue"))?;
        let signature_value = base64::decode_wrapped(&signature_value_element.text())
            .map_err(|_ignored| XadesReadError::Malformed("SignatureValue is not base64"))?;

        let mut qualifying_matches = signature
            .children_named(NAMESPACE_DSIG, ELEMENT_OBJECT)
            .flat_map(|object| {
                object.children_named(NAMESPACE_XADES, ELEMENT_QUALIFYING_PROPERTIES)
            });
        let qualifying = qualifying_matches.next();
        if qualifying_matches.next().is_some() {
            return Err(XadesReadError::Malformed("duplicate QualifyingProperties"));
        }
        let signed_properties = qualifying
            .map(|properties| properties.unique_child(NAMESPACE_XADES, ELEMENT_SIGNED_PROPERTIES))
            .transpose()
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignedProperties"))?
            .flatten();
        let unsigned = qualifying
            .map(|properties| properties.unique_child(NAMESPACE_XADES, ELEMENT_UNSIGNED_PROPERTIES))
            .transpose()
            .map_err(|_dup| XadesReadError::Malformed("duplicate UnsignedProperties"))?
            .flatten()
            .map(|properties| {
                properties.unique_child(NAMESPACE_XADES, ELEMENT_UNSIGNED_SIGNATURE_PROPERTIES)
            })
            .transpose()
            .map_err(|_dup| XadesReadError::Malformed("duplicate UnsignedSignatureProperties"))?
            .flatten();

        let mut material = ValidationMaterial::default();
        let mut signature_timestamps = Vec::new();
        let mut archive_timestamps = Vec::new();
        if let Some(unsigned) = unsigned {
            read_unsigned(
                unsigned,
                signature_value_element,
                &mut material,
                &mut signature_timestamps,
            )?;
            archive_timestamps =
                read_archive_timestamps(signature, signed_info, signature_value_element, unsigned)?;
        }

        let signed_signature_properties = signed_properties
            .map(|properties| {
                properties.unique_child(NAMESPACE_XADES, ELEMENT_SIGNED_SIGNATURE_PROPERTIES)
            })
            .transpose()
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignedSignatureProperties"))?
            .flatten();
        let signing_time = signed_signature_properties.and_then(single_signing_time);
        let binding = match signed_signature_properties.and_then(|properties| {
            properties
                .child(NAMESPACE_XADES, ELEMENT_SIGNING_CERTIFICATE_V2)
                .or_else(|| properties.child(NAMESPACE_XADES, ELEMENT_SIGNING_CERTIFICATE))
        }) {
            None => SignerBinding::Absent,
            Some(property) => read_cert_digest(property)?
                .map_or(SignerBinding::Unverifiable, SignerBinding::Digest),
        };

        let key_info_certificates: Vec<Vec<u8>> = signature
            .unique_child(NAMESPACE_DSIG, ELEMENT_KEY_INFO)
            .map_err(|_dup| XadesReadError::Malformed("duplicate KeyInfo"))?
            .into_iter()
            .flat_map(|key_info| key_info.children_named(NAMESPACE_DSIG, ELEMENT_X509_DATA))
            .flat_map(|data| data.children_named(NAMESPACE_DSIG, ELEMENT_X509_CERTIFICATE))
            .map(|certificate| base64::decode_wrapped(&certificate.text()))
            .collect::<Result<_, _>>()
            .map_err(|_ignored| XadesReadError::Malformed("X509Certificate is not base64"))?;
        let candidates: Vec<Vec<u8>> = material
            .certificates
            .iter()
            .chain(outer_certificates)
            .cloned()
            .collect();
        let signer = select_signer(&key_info_certificates, &candidates, &binding)?;
        let mut unsupported = None;
        if binding == SignerBinding::Unverifiable {
            unsupported = Some(XadesUnsupported::DigestAlgorithm);
        }
        let mut embedded_certificates = key_info_certificates;
        embedded_certificates.extend(material.certificates.iter().cloned());

        let canonicalization = signed_info
            .unique_child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD)
            .map_err(|_dup| XadesReadError::Malformed("duplicate CanonicalizationMethod"))?
            .ok_or(XadesReadError::Malformed("no CanonicalizationMethod"))?;
        if canonicalization.attribute(ATTRIBUTE_ALGORITHM).is_none() {
            return Err(XadesReadError::Malformed(
                "CanonicalizationMethod without an Algorithm",
            ));
        }
        let signature_method = signed_info
            .unique_child(NAMESPACE_DSIG, ELEMENT_SIGNATURE_METHOD)
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignatureMethod"))?
            .and_then(|method| method.attribute(ATTRIBUTE_ALGORITHM))
            .and_then(signature_method);
        let signed_info_bytes = match canonicalization_method(canonicalization) {
            Some(method) => signed_info.canonicalize(&method),
            None => {
                unsupported = Some(XadesUnsupported::SignedInfoCanonicalization);
                Vec::new()
            }
        };
        if signature_method.is_none() {
            unsupported.get_or_insert(XadesUnsupported::SignatureAlgorithm);
        }

        let mut references = Vec::new();
        for reference in signed_info.children_named(NAMESPACE_DSIG, ELEMENT_REFERENCE) {
            match read_reference(document, reference, signed_properties, countersigned)? {
                Ok(reference) => references.push(reference),
                Err(feature) => {
                    unsupported.get_or_insert(feature);
                }
            }
        }

        // A counter-signer's certificate may sit in the CertificateValues
        // of any signature it is nested in.
        let enclosing_certificates: Vec<Vec<u8>> = material
            .certificates
            .iter()
            .chain(outer_certificates)
            .cloned()
            .collect();
        let mut counter_signatures = Vec::new();
        for holder in unsigned.into_iter().flat_map(|unsigned| {
            unsigned.children_named(NAMESPACE_XADES, ELEMENT_COUNTER_SIGNATURE)
        }) {
            let mut inner = holder.children();
            counter_signatures.push(match (inner.next(), inner.next()) {
                (Some(inner), None) if inner.is(NAMESPACE_DSIG, ELEMENT_SIGNATURE) => Self::read(
                    document,
                    inner,
                    Some(signature_value_element),
                    &enclosing_certificates,
                ),
                _ => Err(XadesReadError::Malformed(
                    "CounterSignature does not hold exactly one Signature",
                )),
            });
        }

        Ok(Self {
            signer,
            embedded_certificates,
            material,
            unsupported,
            signed_info: signed_info_bytes,
            signature_method,
            signature_value,
            references,
            binding,
            signing_time,
            signature_timestamps,
            archive_timestamps,
            counter_signature: countersigned.is_some(),
            counter_signatures,
        })
    }
}
