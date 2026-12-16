// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Unsigned properties, validation material, signature timestamps, and
//! archive timestamps for `XAdES` signatures.

use super::algorithms::{canonicalization_method, default_canonicalization};
use super::constants::{
    ATTRIBUTE_URI, ELEMENT_ARCHIVE_TIMESTAMP, ELEMENT_CANONICALIZATION_METHOD,
    ELEMENT_CERTIFICATE_VALUES, ELEMENT_CRL_VALUES, ELEMENT_ENCAPSULATED_CERTIFICATE,
    ELEMENT_ENCAPSULATED_CRL, ELEMENT_ENCAPSULATED_OCSP, ELEMENT_ENCAPSULATED_TIMESTAMP,
    ELEMENT_INCLUDE, ELEMENT_KEY_INFO, ELEMENT_OBJECT, ELEMENT_OCSP_VALUES,
    ELEMENT_QUALIFYING_PROPERTIES, ELEMENT_REVOCATION_VALUES, ELEMENT_SIGNATURE_TIMESTAMP,
    ELEMENT_TIMESTAMP_VALIDATION_DATA, ELEMENT_X509_CERTIFICATE, ELEMENT_X509_DATA, FRAGMENT_MARK,
};
use super::signature::XadesReadError;
use crate::base64;
use crate::validation::ValidationMaterial;
use crate::verification::xml::{ATTRIBUTE_ID, ElementRef};
use crate::xades::{NAMESPACE_DSIG, NAMESPACE_XADES, NAMESPACE_XADES_141};

/// One `EncapsulatedTimeStamp` of a `SignatureTimeStamp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureTimestamp {
    /// The RFC 3161 token.
    token: Vec<u8>,
    /// The canonicalised `ds:SignatureValue` it must imprint.
    imprint_input: Option<Vec<u8>>,
}

impl SignatureTimestamp {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The octets the token's message imprint must digest: the
    /// `ds:SignatureValue` element under the canonicalisation the
    /// timestamp names, Canonical XML 1.0 when it names none (EN 319
    /// 132-1 sec.5.3 and sec.4.5). `None` when it names one this
    /// verifier does not compute.
    #[must_use]
    pub fn imprint_input(&self) -> Option<&[u8]> {
        self.imprint_input.as_deref()
    }
}

/// Why the imprint input of an `ArchiveTimeStamp` is not computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveUncomputable {
    /// The element is in the 1.3.2 namespace, whose computation this
    /// verifier does not implement.
    Namespace132,
    /// It carries `xades:Include` children: its time-stamped
    /// properties do not share its parent (EN 319 132-1 sec.5.5.2.4).
    Distributed,
    /// It names a canonicalisation this verifier does not compute.
    Canonicalization,
    /// A reference's octets do not resolve.
    Reference,
}

/// The octets an `ArchiveTimeStamp` token must imprint, or why they are
/// not computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveInput {
    /// The octets of EN 319 132-1 sec.5.5.2.3: those every
    /// `ds:Reference` digests, in order, after its transform; then
    /// `ds:SignedInfo`, `ds:SignatureValue`, `ds:KeyInfo` when present,
    /// every unsigned signature property before the `ArchiveTimeStamp`
    /// and every `ds:Object` but the one holding `QualifyingProperties`,
    /// each under the timestamp's canonicalisation, Canonical XML 1.0
    /// when it names none.
    Computed(Vec<u8>),
    /// Not computed, for this reason.
    Uncomputable(ArchiveUncomputable),
}

/// One `EncapsulatedTimeStamp` of an `ArchiveTimeStamp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimestamp {
    /// The RFC 3161 token.
    pub(super) token: Vec<u8>,
    /// What it must imprint.
    pub(super) imprint_input: ArchiveInput,
    /// The validation material it covers.
    pub(super) covered: ValidationMaterial,
    /// The `TimeStampValidationData` placed after it for it.
    pub(super) authority_material: ValidationMaterial,
}

impl ArchiveTimestamp {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The octets the token's message imprint must digest, or why they
    /// are not computed.
    #[must_use]
    pub const fn imprint_input(&self) -> &ArchiveInput {
        &self.imprint_input
    }

    /// The validation material the token covers: the `ds:KeyInfo`
    /// certificates and the `CertificateValues`, `RevocationValues` and
    /// `TimeStampValidationData` that precede the `ArchiveTimeStamp`.
    /// Material that follows it did not exist when it was made.
    #[must_use]
    pub const fn covered(&self) -> &ValidationMaterial {
        &self.covered
    }

    /// The material of the `TimeStampValidationData` that follow the
    /// `ArchiveTimeStamp` for it (EN 319 132-1 sec.5.5.1): those naming
    /// it by `URI`, and those without a `URI` whose nearest preceding
    /// `ArchiveTimeStamp` it is. It serves the token's own authority
    /// path and revocation only, never the signer's chain or an earlier
    /// timestamp.
    #[must_use]
    pub const fn authority_material(&self) -> &ValidationMaterial {
        &self.authority_material
    }
}

/// One `ArchiveTimeStamp` as read: its tokens, the canonical octets its
/// imprint digests after the references' octets, and the material it
/// covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ArchivePlan {
    /// Every `EncapsulatedTimeStamp` token.
    pub(super) tokens: Vec<Vec<u8>>,
    /// Steps 4 to 6 of EN 319 132-1 sec.5.5.2.3, or why not computed.
    pub(super) after_references: ArchiveInput,
    /// The material before it.
    pub(super) covered: ValidationMaterial,
    /// The `TimeStampValidationData` after it for it.
    pub(super) authority_material: ValidationMaterial,
}

/// Decode every child `name` of `parent` as base64.
fn encapsulated(
    parent: ElementRef<'_>,
    name: &'static str,
) -> Result<Vec<Vec<u8>>, XadesReadError> {
    parent
        .children_named(NAMESPACE_XADES, name)
        .map(|value| base64::decode_wrapped(&value.text()))
        .collect::<Result<_, _>>()
        .map_err(|_ignored| XadesReadError::Malformed("encapsulated value is not base64"))
}

/// Add the validation material of one unsigned signature property to
/// `material`: a `CertificateValues`, a `RevocationValues`, or a
/// `TimeStampValidationData` holding them (EN 319 132-1 sec.5.4 and
/// sec.5.5.1). Any other property adds nothing.
fn property_material(
    property: ElementRef<'_>,
    material: &mut ValidationMaterial,
) -> Result<(), XadesReadError> {
    if property.is(NAMESPACE_XADES_141, ELEMENT_TIMESTAMP_VALIDATION_DATA) {
        for inner in property.children() {
            if !inner.is(NAMESPACE_XADES_141, ELEMENT_TIMESTAMP_VALIDATION_DATA) {
                property_material(inner, material)?;
            }
        }
    } else if property.is(NAMESPACE_XADES, ELEMENT_CERTIFICATE_VALUES) {
        material
            .certificates
            .extend(encapsulated(property, ELEMENT_ENCAPSULATED_CERTIFICATE)?);
    } else if property.is(NAMESPACE_XADES, ELEMENT_REVOCATION_VALUES) {
        for crls in property.children_named(NAMESPACE_XADES, ELEMENT_CRL_VALUES) {
            material
                .crls
                .extend(encapsulated(crls, ELEMENT_ENCAPSULATED_CRL)?);
        }
        for responses in property.children_named(NAMESPACE_XADES, ELEMENT_OCSP_VALUES) {
            material
                .ocsp_responses
                .extend(encapsulated(responses, ELEMENT_ENCAPSULATED_OCSP)?);
        }
    }
    Ok(())
}

/// Read every `ArchiveTimeStamp` of `unsigned`, in either namespace,
/// with steps 4 to 6 of its imprint input (EN 319 132-1 sec.5.5.2.3)
/// when it is in the 1.4.1 namespace, carries no `xades:Include` in
/// either namespace and names a canonicalisation this verifier
/// computes, and with the material it covers: the `ds:KeyInfo`
/// certificates and the material of the properties before it.
pub(super) fn read_archive_timestamps(
    signature: ElementRef<'_>,
    signed_info: ElementRef<'_>,
    signature_value: ElementRef<'_>,
    unsigned: ElementRef<'_>,
) -> Result<Vec<ArchivePlan>, XadesReadError> {
    let key_info = signature.child(NAMESPACE_DSIG, ELEMENT_KEY_INFO);
    let mut covered = ValidationMaterial::default();
    for certificate in key_info
        .into_iter()
        .flat_map(|key_info| key_info.children_named(NAMESPACE_DSIG, ELEMENT_X509_DATA))
        .flat_map(|data| data.children_named(NAMESPACE_DSIG, ELEMENT_X509_CERTIFICATE))
    {
        covered.certificates.push(
            base64::decode_wrapped(&certificate.text())
                .map_err(|_ignored| XadesReadError::Malformed("X509Certificate is not base64"))?,
        );
    }
    let mut plans: Vec<ArchivePlan> = Vec::new();
    let mut stamps: Vec<ElementRef<'_>> = Vec::new();
    let mut preceding: Vec<ElementRef<'_>> = Vec::new();
    for property in unsigned.children() {
        let current = property.is(NAMESPACE_XADES_141, ELEMENT_ARCHIVE_TIMESTAMP);
        if current || property.is(NAMESPACE_XADES, ELEMENT_ARCHIVE_TIMESTAMP) {
            let method = match property.child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD) {
                None => Some(default_canonicalization()),
                Some(method) => canonicalization_method(method),
            };
            let distributed = property.children().any(|child| {
                child.is(NAMESPACE_XADES, ELEMENT_INCLUDE)
                    || child.is(NAMESPACE_XADES_141, ELEMENT_INCLUDE)
            });
            let after_references = match method {
                _ if !current => ArchiveInput::Uncomputable(ArchiveUncomputable::Namespace132),
                _ if distributed => ArchiveInput::Uncomputable(ArchiveUncomputable::Distributed),
                None => ArchiveInput::Uncomputable(ArchiveUncomputable::Canonicalization),
                Some(method) => {
                    let mut octets = signed_info.canonicalize(&method);
                    octets.extend_from_slice(&signature_value.canonicalize(&method));
                    if let Some(key_info) = key_info {
                        octets.extend_from_slice(&key_info.canonicalize(&method));
                    }
                    for earlier in &preceding {
                        octets.extend_from_slice(&earlier.canonicalize(&method));
                    }
                    for object in signature.children_named(NAMESPACE_DSIG, ELEMENT_OBJECT) {
                        if object
                            .child(NAMESPACE_XADES, ELEMENT_QUALIFYING_PROPERTIES)
                            .is_none()
                        {
                            octets.extend_from_slice(&object.canonicalize(&method));
                        }
                    }
                    ArchiveInput::Computed(octets)
                }
            };
            plans.push(ArchivePlan {
                tokens: encapsulated(property, ELEMENT_ENCAPSULATED_TIMESTAMP)?,
                after_references,
                covered: covered.clone(),
                authority_material: ValidationMaterial::default(),
            });
            stamps.push(property);
        } else if property.is(NAMESPACE_XADES_141, ELEMENT_TIMESTAMP_VALIDATION_DATA) {
            let named = property.attribute(ATTRIBUTE_URI).map(|uri| {
                stamps.iter().position(|stamp| {
                    uri.strip_prefix(FRAGMENT_MARK).is_some_and(|id| {
                        stamp.attribute(ATTRIBUTE_ID) == Some(id)
                            || stamp
                                .children()
                                .any(|token| token.attribute(ATTRIBUTE_ID) == Some(id))
                    })
                })
            });
            let target = match named {
                Some(position) => position,
                None => stamps.len().checked_sub(1),
            };
            if let Some(plan) = target.and_then(|position| plans.get_mut(position)) {
                property_material(property, &mut plan.authority_material)?;
            }
        }
        property_material(property, &mut covered)?;
        preceding.push(property);
    }
    Ok(plans)
}

/// Read `xades:UnsignedSignatureProperties`: the signature timestamps
/// and the validation material, that of `TimeStampValidationData`
/// included.
pub(super) fn read_unsigned(
    unsigned: ElementRef<'_>,
    signature_value: ElementRef<'_>,
    material: &mut ValidationMaterial,
    timestamps: &mut Vec<SignatureTimestamp>,
) -> Result<(), XadesReadError> {
    for timestamp in unsigned.children_named(NAMESPACE_XADES, ELEMENT_SIGNATURE_TIMESTAMP) {
        // Without a CanonicalizationMethod the XML Signature default,
        // Canonical XML 1.0, applies (EN 319 132-1 sec.4.5).
        let method = match timestamp.child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD) {
            None => Some(default_canonicalization()),
            Some(method) => canonicalization_method(method),
        };
        let imprint_input = method.map(|method| signature_value.canonicalize(&method));
        for token in encapsulated(timestamp, ELEMENT_ENCAPSULATED_TIMESTAMP)? {
            timestamps.push(SignatureTimestamp {
                token,
                imprint_input: imprint_input.clone(),
            });
        }
    }
    for property in unsigned.children() {
        property_material(property, material)?;
    }
    Ok(())
}
