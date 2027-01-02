// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `XAdES` signature model, verdict types, and verification against an
//! `ASiC` container.

use std::collections::HashSet;

use super::properties::{Reference, SignerBinding, Target};
use super::timestamps::{
    ArchiveAfter, ArchiveInput, ArchivePlan, ArchiveTimestamp, ArchiveUncomputable, ImprintHashers,
    SignatureTimestamp,
};
use crate::validation::ValidationMaterial;
use crate::verification::asic::{ArchiveReplay, AsicContainer, AsicReadError, uri_names};
use crate::verification::xml::XmlError;
use refineid_cms::x509::{DateTime, MessageSignatureAlgorithm, OwnedCert};

/// Why a signature file yielded no signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesReadError {
    /// The file is not XML this reader accepts.
    Xml(XmlError),
    /// A signature file holds no `ds:Signature`.
    NoSignature,
    /// A `ds:Signature` lacks a part every signature has, or carries
    /// one that does not decode.
    Malformed(&'static str),
}

impl core::fmt::Display for XadesReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Xml(error) => write!(f, "signature file: {error}"),
            Self::NoSignature => f.write_str("the signature file holds no signature"),
            Self::Malformed(what) => write!(f, "malformed XAdES signature: {what}"),
        }
    }
}

impl core::error::Error for XadesReadError {}

/// A signature feature this verifier does not implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesUnsupported {
    /// `ds:SignedInfo` names a canonicalisation other than Canonical
    /// XML 1.0 or 1.1 or Exclusive XML Canonicalization 1.0, or one
    /// with children other than an exclusive `InclusiveNamespaces`
    /// prefix list.
    SignedInfoCanonicalization,
    /// `ds:SignatureMethod` names an algorithm this verifier does not
    /// verify: SHA-1, MD5, DSA or any other.
    SignatureAlgorithm,
    /// A `ds:DigestMethod` of a reference or of the signing-certificate
    /// binding names an algorithm this verifier does not compute.
    DigestAlgorithm,
    /// A reference carries more than one transform, a transform other
    /// than one of the canonicalisations, or a transform over a data
    /// file: a chain of octet streams (XML Signature 1.1 sec.4.4.3.3)
    /// this verifier does not model.
    TransformChain,
}

/// The judgement on a signature this verifier supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XadesJudgement {
    /// Every reference recomputed and matched.
    document_intact: bool,
    /// The value verifies and the signer is bound.
    signature_valid: bool,
    /// `SignatureTimeStamp` tokens present.
    signature_timestamps_present: usize,
}

impl XadesJudgement {
    /// Every reference recomputed and matched, the `SignedProperties`
    /// reference among them, and every data file in the container
    /// covered by a reference.
    #[must_use]
    pub const fn document_intact(&self) -> bool {
        self.document_intact
    }

    /// The signature value verifies over the canonical `ds:SignedInfo`
    /// under the signer certificate, and the signed properties carry a
    /// `SigningCertificateV2` or `SigningCertificate` whose digest
    /// matches that certificate. The property is mandatory at every
    /// baseline level (`ETSI EN 319 132-1` sec.5.2.2), so a signature
    /// without it is not valid.
    #[must_use]
    pub const fn signature_valid(&self) -> bool {
        self.signature_valid
    }

    /// How many `SignatureTimeStamp` tokens the signature carries; see
    /// [`XadesSignature::signature_timestamps`].
    #[must_use]
    pub const fn signature_timestamps_present(&self) -> usize {
        self.signature_timestamps_present
    }
}

/// The verdict on one signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesVerdict {
    /// The signature uses a feature this verifier does not implement
    /// and is not judged.
    Unsupported(XadesUnsupported),
    /// The signature was judged.
    Judged(XadesJudgement),
}

/// One `ds:Signature`, read into the facts verification needs.
#[derive(Debug, Clone)]
pub struct XadesSignature {
    /// The signer certificate.
    pub(super) signer: Option<OwnedCert>,
    /// Every `X509Certificate` and `EncapsulatedX509Certificate`.
    pub(super) embedded_certificates: Vec<Vec<u8>>,
    /// `CertificateValues` and `RevocationValues`.
    pub(super) material: ValidationMaterial,
    /// Why the signature cannot be judged, when it cannot.
    pub(super) unsupported: Option<XadesUnsupported>,
    /// The canonical `ds:SignedInfo`; empty when unsupported.
    pub(super) signed_info: Vec<u8>,
    /// The signature algorithm, when one this verifier accepts.
    pub(super) signature_method: Option<MessageSignatureAlgorithm>,
    /// The decoded `SignatureValue`.
    pub(super) signature_value: Vec<u8>,
    /// Every `ds:Reference`, in order.
    pub(super) references: Vec<Reference>,
    /// The `SigningCertificate` binding.
    pub(super) binding: SignerBinding,
    /// The `SigningTime` property, when present and readable.
    pub(super) signing_time: Option<DateTime>,
    /// Every `SignatureTimeStamp` token.
    pub(super) signature_timestamps: Vec<SignatureTimestamp>,
    /// Every `ArchiveTimeStamp`, in document order.
    pub(super) archive_timestamps: Vec<ArchivePlan>,
    /// Whether this is a counter-signature, whose references must cover
    /// the `ds:SignatureValue` it counter-signs rather than the
    /// container's data files.
    pub(super) counter_signature: bool,
    /// The signatures each `xades:CounterSignature` holds, in document
    /// order, each read on its own.
    pub(super) counter_signatures: Vec<Result<XadesSignature, XadesReadError>>,
}

impl XadesSignature {
    /// The signatures this one's `xades:CounterSignature` properties
    /// hold, in document order: each counter-signs this signature's
    /// `ds:SignatureValue`, and each that does not read is an `Err`
    /// beside the others.
    #[must_use]
    pub fn counter_signatures(&self) -> &[Result<Self, XadesReadError>] {
        &self.counter_signatures
    }

    /// The time the `SigningTime` property claims (`ETSI EN 319 132-1`
    /// clause 5.2.1), as UTC; `None` when absent or not an
    /// `xsd:dateTime` with a time zone. A claim of the signer's clock,
    /// proving nothing.
    #[must_use]
    pub const fn signing_time(&self) -> Option<DateTime> {
        self.signing_time
    }

    /// The signer certificate: the certificate the
    /// `SigningCertificate` digest names, among the `ds:KeyInfo` and
    /// `CertificateValues` certificates; without a binding, the first
    /// `ds:KeyInfo` certificate. `None` when the binding names a
    /// certificate the signature does not carry.
    #[must_use]
    pub const fn signer_certificate(&self) -> Option<&OwnedCert> {
        self.signer.as_ref()
    }

    /// Every `ds:X509Certificate`, then every `CertificateValues`
    /// certificate, as DER, for the caller's path builder.
    #[must_use]
    pub fn embedded_certificates(&self) -> &[Vec<u8>] {
        &self.embedded_certificates
    }

    /// The `CertificateValues` certificates and the `RevocationValues`
    /// CRLs and OCSP responses.
    #[must_use]
    pub const fn embedded_material(&self) -> &ValidationMaterial {
        &self.material
    }

    /// The profile feature this verifier does not implement, when the
    /// signature uses one.
    #[must_use]
    pub const fn unsupported(&self) -> Option<XadesUnsupported> {
        self.unsupported
    }

    /// Every `SignatureTimeStamp` token, with the octets its imprint
    /// must digest.
    #[must_use]
    pub fn signature_timestamps(&self) -> &[SignatureTimestamp] {
        &self.signature_timestamps
    }

    /// Judge the signature against `container`.
    #[must_use]
    pub fn verify(&self, container: &AsicContainer) -> XadesVerdict {
        if let Some(unsupported) = self.unsupported {
            return XadesVerdict::Unsupported(unsupported);
        }
        XadesVerdict::Judged(XadesJudgement {
            document_intact: self.document_intact(container),
            signature_valid: self.signature_valid(),
            signature_timestamps_present: self.signature_timestamps.len(),
        })
    }

    /// Every `ArchiveTimeStamp` token, in document order, with the
    /// digests of the octets its imprint must digest over the data
    /// files in the current replay pass.
    ///
    /// # Errors
    /// Refuses unreadable or changed members and excessive replay work.
    pub fn archive_timestamps(
        &self,
        replay: &mut ArchiveReplay<'_>,
    ) -> Result<Vec<ArchiveTimestamp>, AsicReadError> {
        let references = if self
            .archive_timestamps
            .iter()
            .any(|plan| matches!(plan.after_references, ArchiveAfter::Computed(_)))
        {
            self.reference_hashers(replay)?
        } else {
            None
        };
        Ok(self
            .archive_timestamps
            .iter()
            .flat_map(|plan| {
                let input = match (&references, &plan.after_references) {
                    (_, ArchiveAfter::Uncomputable(reason)) => ArchiveInput::Uncomputable(*reason),
                    (None, ArchiveAfter::Computed(_)) => {
                        ArchiveInput::Uncomputable(ArchiveUncomputable::Reference)
                    }
                    (Some(hashers), ArchiveAfter::Computed(after)) => {
                        let mut hashers = hashers.clone();
                        hashers.update(after);
                        ArchiveInput::Computed(hashers.finish())
                    }
                };
                plan.tokens.iter().map(move |token| ArchiveTimestamp {
                    token: token.clone(),
                    imprint_input: input.clone(),
                    covered: plan.covered.clone(),
                    authority_material: plan.authority_material.clone(),
                })
            })
            .collect())
    }

    /// Hashers fed the octets every `ds:Reference` digests, in
    /// order, as reference verification computes them (EN 319 132-1
    /// sec.5.5.2.3 step 3): a same-document element after its
    /// canonicalisation transform, or a data file's content streamed
    /// in chunks. A data file is only ever a target without a
    /// transform; a reference with a transform over one makes the
    /// whole signature unsupported. `None` when one does not
    /// resolve.
    fn reference_hashers(
        &self,
        replay: &mut ArchiveReplay<'_>,
    ) -> Result<Option<ImprintHashers>, AsicReadError> {
        let mut hashers = ImprintHashers::new();
        for reference in &self.references {
            match &reference.target {
                Target::DataFile(uri) => {
                    let Some(file) = replay
                        .container
                        .data_files()
                        .iter()
                        .find(|entry| uri_names(uri, entry.name()))
                    else {
                        return Ok(None);
                    };
                    replay.feed(file, &mut |chunk| hashers.update(chunk))?;
                }
                Target::SignedProperties(element)
                | Target::Countersigned(element)
                | Target::SameDocument(element) => hashers.update(element),
                Target::Unresolvable => return Ok(None),
            }
        }
        Ok(Some(hashers))
    }

    /// Every reference matches, one covers the signed properties, and
    /// every data file is covered; for a counter-signature, one covers
    /// the `ds:SignatureValue` it counter-signs instead of the data
    /// files (EN 319 132-1 sec.5.2.7.2).
    fn document_intact(&self, container: &AsicContainer) -> bool {
        let mut verified_files = HashSet::new();
        let every_reference_matches = !self.references.is_empty()
            && self.references.iter().all(|reference| {
                let digest = &reference.digest;
                match &reference.target {
                    Target::DataFile(uri) => container
                        .data_files()
                        .iter()
                        .find(|entry| uri_names(uri, entry.name()))
                        .is_some_and(|entry| {
                            let ok = digest.matches_data_file(entry);
                            if ok {
                                verified_files.insert(entry.name());
                            }
                            ok
                        }),
                    Target::SignedProperties(octets)
                    | Target::Countersigned(octets)
                    | Target::SameDocument(octets) => digest.matches(octets),
                    Target::Unresolvable => false,
                }
            });
        let properties_covered = self
            .references
            .iter()
            .any(|reference| matches!(reference.target, Target::SignedProperties(_)));
        let covered = if self.counter_signature {
            self.references
                .iter()
                .any(|reference| matches!(reference.target, Target::Countersigned(_)))
        } else {
            container
                .data_files()
                .iter()
                .all(|entry| verified_files.contains(entry.name()))
        };
        every_reference_matches && properties_covered && covered
    }

    /// The signature verifies and the mandatory signer binding is
    /// present and holds (EN 319 132-1 sec.5.2.2).
    fn signature_valid(&self) -> bool {
        let (Some(algorithm), Some(signer)) = (self.signature_method, &self.signer) else {
            return false;
        };
        let verifies = signer
            .view()
            .spki
            .verify_message_signature(
                algorithm,
                refineid_cms::x509::SignedMessage::new(&self.signed_info),
                refineid_cms::x509::UnvalidatedSignature::new(&self.signature_value),
            )
            .is_ok();
        let bound = match &self.binding {
            SignerBinding::Digest(digest) => digest.matches(&signer.to_der()),
            SignerBinding::Absent | SignerBinding::Unverifiable => false,
        };
        verifies && bound
    }
}
