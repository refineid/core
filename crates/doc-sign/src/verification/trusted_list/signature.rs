// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Enveloped `XAdES-B-B` signature verification for EU trusted lists
//! (`ETSI TS 119 612` clause 5.7.1, annex B.1).

use super::super::xades::{
    ATTRIBUTE_ALGORITHM, ATTRIBUTE_TYPE, ATTRIBUTE_URI, DigestValue,
    ELEMENT_CANONICALIZATION_METHOD, ELEMENT_KEY_INFO, ELEMENT_OBJECT,
    ELEMENT_QUALIFYING_PROPERTIES, ELEMENT_REFERENCE, ELEMENT_SIGNATURE_METHOD,
    ELEMENT_SIGNATURE_VALUE, ELEMENT_SIGNED_INFO, ELEMENT_SIGNED_PROPERTIES,
    ELEMENT_SIGNED_SIGNATURE_PROPERTIES, ELEMENT_SIGNING_CERTIFICATE,
    ELEMENT_SIGNING_CERTIFICATE_V2, ELEMENT_TRANSFORM, ELEMENT_TRANSFORMS,
    ELEMENT_X509_CERTIFICATE, ELEMENT_X509_DATA, FRAGMENT_MARK, canonicalization_method,
    default_canonicalization, read_cert_digest, signature_method, xml_date_time,
};
use super::super::xml::{ATTRIBUTE_ID, ElementRef, XmlDocument};
use super::constants::{ELEMENT_SIGNING_TIME, TRANSFORM_ENVELOPED_SIGNATURE};
use super::error::TrustedListError;
use crate::base64;
use crate::xades::{NAMESPACE_DSIG, NAMESPACE_XADES, TYPE_SIGNED_PROPERTIES};
use refineid_cms::x509::{DateTime, OwnedCert};

/// Verify the enveloped `XAdES` signature `signature` over `root`, the
/// list that envelops it, and return the signer certificate, one of
/// `signers`.
///
/// `ds:SignedInfo` carries exactly two `ds:Reference`s (annex B): one
/// to the list and one to the signed properties; any other count is
/// refused before anything is computed. The signer is the `ds:KeyInfo`
/// certificate the `SigningCertificate` property names (annex B.1.1),
/// and the `ds:SignedInfo` signature is verified under it before any
/// reference is recomputed. Then both references are: the one to the
/// list carries the enveloped-signature transform and then at most one
/// canonicalisation, and digests the list without the signature (annex
/// B.1 rule 2); the other, of the `SignedProperties` type, digests this
/// signature's signed properties under its canonicalisation. A
/// reference elsewhere cannot be recomputed and fails the signature.
pub(super) fn verify_enveloped_signature(
    document: &XmlDocument,
    root: ElementRef<'_>,
    signature: ElementRef<'_>,
    signers: &[OwnedCert],
) -> Result<(OwnedCert, Option<DateTime>), TrustedListError> {
    let signed_info = signature
        .child(NAMESPACE_DSIG, ELEMENT_SIGNED_INFO)
        .ok_or(TrustedListError::Malformed("no SignedInfo"))?;
    let mut references = signed_info.children_named(NAMESPACE_DSIG, ELEMENT_REFERENCE);
    let references = match (references.next(), references.next(), references.next()) {
        (Some(list), Some(properties), None) => [list, properties],
        _ => {
            return Err(TrustedListError::Malformed(
                "SignedInfo does not carry exactly two references",
            ));
        }
    };
    let canonicalization = signed_info
        .child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD)
        .and_then(canonicalization_method)
        .ok_or(TrustedListError::Unverifiable(
            "SignedInfo canonicalisation",
        ))?;
    let algorithm = signed_info
        .child(NAMESPACE_DSIG, ELEMENT_SIGNATURE_METHOD)
        .and_then(|method| method.attribute(ATTRIBUTE_ALGORITHM))
        .and_then(signature_method)
        .ok_or(TrustedListError::Unverifiable("signature algorithm"))?;
    let signature_value = base64::decode_wrapped(
        &signature
            .child(NAMESPACE_DSIG, ELEMENT_SIGNATURE_VALUE)
            .ok_or(TrustedListError::Malformed("no SignatureValue"))?
            .text(),
    )
    .map_err(|_ignored| TrustedListError::Malformed("SignatureValue is not base64"))?;

    let key_info: Vec<Vec<u8>> = signature
        .child(NAMESPACE_DSIG, ELEMENT_KEY_INFO)
        .into_iter()
        .flat_map(|key_info| key_info.children_named(NAMESPACE_DSIG, ELEMENT_X509_DATA))
        .flat_map(|data| data.children_named(NAMESPACE_DSIG, ELEMENT_X509_CERTIFICATE))
        .map(|certificate| base64::decode_wrapped(&certificate.text()))
        .collect::<Result<_, _>>()
        .map_err(|_ignored| TrustedListError::Malformed("X509Certificate is not base64"))?;
    let signed_properties = signature
        .children_named(NAMESPACE_DSIG, ELEMENT_OBJECT)
        .find_map(|object| object.child(NAMESPACE_XADES, ELEMENT_QUALIFYING_PROPERTIES))
        .and_then(|properties| properties.child(NAMESPACE_XADES, ELEMENT_SIGNED_PROPERTIES))
        .ok_or(TrustedListError::Malformed("no SignedProperties"))?;
    let signed_signature_properties = signed_properties
        .child(NAMESPACE_XADES, ELEMENT_SIGNED_SIGNATURE_PROPERTIES)
        .ok_or(TrustedListError::Malformed("no SigningCertificate"))?;
    let signing_time = signed_signature_properties
        .child(NAMESPACE_XADES, ELEMENT_SIGNING_TIME)
        .map(|time| {
            xml_date_time(time.text().trim())
                .ok_or(TrustedListError::Malformed("SigningTime is not a dateTime"))
        })
        .transpose()?;
    let binding = signed_signature_properties
        .child(NAMESPACE_XADES, ELEMENT_SIGNING_CERTIFICATE_V2)
        .or_else(|| signed_signature_properties.child(NAMESPACE_XADES, ELEMENT_SIGNING_CERTIFICATE))
        .ok_or(TrustedListError::Malformed("no SigningCertificate"))?;
    let binding = read_cert_digest(binding)?.ok_or(TrustedListError::Unverifiable(
        "SigningCertificate digest algorithm",
    ))?;
    let signer_der =
        key_info
            .iter()
            .find(|der| binding.matches(der))
            .ok_or(TrustedListError::Malformed(
                "SigningCertificate names no KeyInfo certificate",
            ))?;
    if !signers.iter().any(|signer| signer.to_der() == *signer_der) {
        return Err(TrustedListError::SignerNotEntitled);
    }
    let signer = OwnedCert::from_der(signer_der)
        .map_err(|_ignored| TrustedListError::Malformed("signer certificate does not parse"))?;
    signer
        .view()
        .spki
        .verify_message_signature(
            algorithm,
            refineid_cms::x509::SignedMessage::new(&signed_info.canonicalize(&canonicalization)),
            refineid_cms::x509::UnvalidatedSignature::new(&signature_value),
        )
        .map_err(|_ignored| TrustedListError::SignatureInvalid)?;

    let root_id = root.attribute(ATTRIBUTE_ID);
    let mut list_covered = false;
    let mut properties_covered = false;
    for reference in references {
        let digest = DigestValue::read(reference, "Reference without a readable DigestValue")?
            .ok_or(TrustedListError::Unverifiable("reference digest algorithm"))?;
        let uri = reference
            .attribute(ATTRIBUTE_URI)
            .ok_or(TrustedListError::Unverifiable("reference omits URI"))?;
        let transforms: Vec<ElementRef<'_>> = reference
            .child(NAMESPACE_DSIG, ELEMENT_TRANSFORMS)
            .into_iter()
            .flat_map(ElementRef::children)
            .collect();
        let names_list = uri.is_empty()
            || uri
                .strip_prefix(FRAGMENT_MARK)
                .is_some_and(|id| root_id == Some(id));
        let enveloped = transforms.first().is_some_and(|transform| {
            transform.is(NAMESPACE_DSIG, ELEMENT_TRANSFORM)
                && transform.attribute(ATTRIBUTE_ALGORITHM) == Some(TRANSFORM_ENVELOPED_SIGNATURE)
        });
        let canonicalization_of = |transform: &ElementRef<'_>| {
            if transform.is(NAMESPACE_DSIG, ELEMENT_TRANSFORM) {
                canonicalization_method(*transform)
            } else {
                None
            }
        };
        let octets = if names_list && enveloped {
            if list_covered {
                return Err(TrustedListError::Malformed("two references to the list"));
            }
            let method = match transforms.get(1..) {
                Some([]) | None => default_canonicalization(),
                Some([transform]) => canonicalization_of(transform)
                    .ok_or(TrustedListError::Unverifiable("list reference transform"))?,
                Some(_) => return Err(TrustedListError::Unverifiable("list reference transform")),
            };
            list_covered = true;
            root.canonicalize_omitting(&method, signature)
        } else if let Some(id) = uri.strip_prefix(FRAGMENT_MARK)
            && reference.attribute(ATTRIBUTE_TYPE) == Some(TYPE_SIGNED_PROPERTIES)
        {
            let method = match transforms.as_slice() {
                [] => default_canonicalization(),
                [transform] => canonicalization_of(transform)
                    .ok_or(TrustedListError::Unverifiable("reference transform"))?,
                _ => return Err(TrustedListError::Unverifiable("reference transform")),
            };
            let mut matching_ids = document
                .elements()
                .filter(|element| element.attribute(ATTRIBUTE_ID) == Some(id));
            let element = matching_ids
                .next()
                .ok_or(TrustedListError::SignatureInvalid)?;
            if matching_ids.next().is_some() {
                return Err(TrustedListError::SignatureInvalid);
            }
            if element != signed_properties || properties_covered {
                return Err(TrustedListError::SignatureInvalid);
            }
            properties_covered = true;
            element.canonicalize(&method)
        } else {
            return Err(TrustedListError::Unverifiable("reference outside the list"));
        };
        if !digest.matches(&octets) {
            return Err(TrustedListError::SignatureInvalid);
        }
    }
    if !list_covered {
        return Err(TrustedListError::Malformed("no reference to the list"));
    }
    if !properties_covered {
        return Err(TrustedListError::Malformed(
            "no reference to the SignedProperties",
        ));
    }
    Ok((signer, signing_time))
}
