// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_cms::x509::SignedMessage;

use super::types::DocumentError;
use crate::asic::{self, ContainerPlan, DataObject};
use crate::cades::{
    self, DigestAlgorithm, Encapsulation, SignatureAlgorithm, SignerParameters, ToBeSigned,
};
use crate::pades::{self, Placeholder};
use crate::validation::ValidationMaterial;
use crate::xades;

/// Everything built, waiting on the one thing only the card can supply.
#[derive(Debug, Clone)]
pub struct DocumentPlan {
    /// Format-specific state.
    pub(super) state: State,
}

/// The half-built signature, per format.
#[derive(Debug, Clone)]
pub(super) enum State {
    /// `CAdES`, with the content kept when it travels inside.
    Cades {
        /// The document's name, as it was admitted.
        name: String,
        /// The signed attributes, which are what gets signed.
        attributes: ToBeSigned,
        /// Whether the content travels inside.
        encapsulation: Encapsulation,
        /// The document, needed only when attached.
        content: Vec<u8>,
    },
    /// `PAdES`, with the hole reserved in the PDF.
    Pades {
        /// The PDF's name, as it was admitted.
        name: String,
        /// The signed attributes.
        attributes: ToBeSigned,
        /// The PDF with the signature hole waiting.
        placeholder: Box<Placeholder>,
    },
    /// `ASiC-E` over a `CAdES`-signed manifest.
    AsicECades {
        /// The signed attributes.
        attributes: ToBeSigned,
        /// The container with its manifest built.
        container: ContainerPlan,
    },
    /// `ASiC-E` over an `XAdES`.
    AsicEXades {
        /// The signature with everything but the value.
        signature: xades::SignaturePlan,
        /// The files, needed again to write the archive.
        objects: Vec<DataObject>,
    },
}

impl DocumentPlan {
    /// The names of the data objects the plan admitted, in the order
    /// the signed document holds them: a container's entries in
    /// container order, or a single document's one name.
    #[must_use]
    pub fn data_object_names(&self) -> Vec<&str> {
        match self.state {
            State::Cades { ref name, .. } | State::Pades { ref name, .. } => vec![name.as_str()],
            State::AsicECades { ref container, .. } => container.object_names().collect(),
            State::AsicEXades { ref objects, .. } => {
                objects.iter().map(|object| object.name.as_str()).collect()
            }
        }
    }

    /// The octets the card must sign.
    ///
    /// For the CMS formats this is the DER SET of signed attributes;
    /// for `XAdES` it is the canonical `ds:SignedInfo`. In both cases
    /// it is the document only indirectly -- through a digest -- which
    /// is why nothing here needs the file again.
    #[must_use]
    pub fn to_be_signed(&self) -> SignedMessage<'_> {
        let octets = match self.state {
            State::Cades { ref attributes, .. }
            | State::Pades { ref attributes, .. }
            | State::AsicECades { ref attributes, .. } => attributes.as_bytes(),
            State::AsicEXades { ref signature, .. } => signature.signed_info(),
        };
        SignedMessage::new(octets)
    }

    /// The digest a Time Stamp Authority must sign for this signature.
    ///
    /// The two families timestamp different things, and neither is the
    /// signature octets as the card produced them. `CMS` timestamps the
    /// signature value in the encoding the structure stores -- DER for
    /// ECDSA, not the card's coordinate pair. `XAdES` timestamps the
    /// canonicalised `ds:SignatureValue` *element*, tags included
    /// (`EN 319 132-1 sec.5.2.3.1`). Sending the wrong one yields a
    /// token attesting a byte string that appears nowhere in the
    /// finished document, and no validator will connect it to the
    /// signature.
    ///
    /// # Errors
    /// [`DocumentError::MalformedEcdsaSignature`] if the signature is
    /// not a coordinate pair.
    pub fn timestamp_digest(
        &self,
        parameters: &SignerParameters<'_>,
        signature: &[u8],
        algorithm: DigestAlgorithm,
    ) -> Result<Vec<u8>, DocumentError> {
        match self.state {
            State::AsicEXades { .. } => {
                Ok(xades::SignaturePlan::timestamp_digest(signature, algorithm))
            }
            State::Cades { .. } | State::Pades { .. } | State::AsicECades { .. } => {
                let der = for_cms(parameters.signature_algorithm, signature)?;
                Ok(algorithm.digest(&der))
            }
        }
    }

    /// Assemble the finished document.
    ///
    /// `signature` is what the card returned for [`Self::to_be_signed`],
    /// in the card's own encoding; see the module docs.
    ///
    /// `parameters` must be the same ones [`super::plan`] was given. They are
    /// asked for again rather than stored because they borrow the
    /// certificate, and the caller already holds it for the whole card
    /// session.
    ///
    /// # Errors
    /// [`DocumentError::MalformedEcdsaSignature`] if an ECDSA signature
    /// cannot be split into two coordinates, or
    /// [`DocumentError::Pdf`] if the finished `CAdES` outgrew the space
    /// reserved for it in the PDF.
    pub fn finish(
        self,
        parameters: &SignerParameters<'_>,
        signature: &[u8],
        timestamps: &[Vec<u8>],
        material: &ValidationMaterial,
    ) -> Result<Vec<u8>, DocumentError> {
        match self.state {
            State::Cades {
                attributes,
                encapsulation,
                content,
                ..
            } => {
                let der = for_cms(parameters.signature_algorithm, signature)?;
                Ok(cades::signed_data(
                    parameters,
                    &attributes,
                    &der,
                    encapsulation,
                    &content,
                    material,
                    timestamps,
                ))
            }
            State::Pades {
                attributes,
                placeholder,
                ..
            } => {
                let der = for_cms(parameters.signature_algorithm, signature)?;
                // PAdES keeps its evidence in the document rather than
                // the CMS, so the material does not go into the
                // signature -- it is appended after it.
                let bare = ValidationMaterial::default();
                let cms = cades::signed_data(
                    parameters,
                    &attributes,
                    &der,
                    Encapsulation::Detached,
                    &[],
                    &bare,
                    timestamps,
                );
                let signed = placeholder.finish(&cms)?;
                Ok(pades::append_validation_store(
                    &signed,
                    &material.certificates,
                    &material.ocsp_responses,
                    &material.crls,
                )?)
            }
            State::AsicECades {
                attributes,
                container,
            } => {
                let der = for_cms(parameters.signature_algorithm, signature)?;
                let cms = cades::signed_data(
                    parameters,
                    &attributes,
                    &der,
                    Encapsulation::Detached,
                    &[],
                    material,
                    timestamps,
                );
                container
                    .finish(&cms)
                    .ok_or(DocumentError::ContainerTooLarge)
            }
            State::AsicEXades {
                signature: plan,
                objects,
            } => {
                // XML wants the raw pair, which is what the card gave
                // us, so this is the one path that converts nothing.
                let document = plan.finish(signature, timestamps, material);
                asic::xades_container(&objects, &document).ok_or(DocumentError::ContainerTooLarge)
            }
        }
    }

    /// The octets an archive timestamp must attest, for a format that
    /// is archived by a timestamp over octets built from the finished
    /// signature rather than over the finished file.
    ///
    /// - `ASiC-E` with `CAdES`: the `ASiCArchiveManifest` covering the
    ///   data objects, the `ASiCManifest` and the signature
    ///   (`ETSI EN 319 162-1` V1.1.1 clause 4.4.5 item 2 a) and clause
    ///   A.7). The manifest is also what [`Self::finish_archived`]
    ///   stores.
    /// - `ASiC-E` with `XAdES`: the input of an `ArchiveTimeStamp`
    ///   placed after the properties [`Self::finish`] writes
    ///   (`ETSI EN 319 162-1` V1.1.1 clause 4.4.5 item 1, `ETSI EN 319
    ///   132-1` V1.3.1 clause 5.5.2.3), which only feeds the digest.
    ///
    /// Both cover the signature, so they exist only after signing; the
    /// caller hands their digest to an authority and the token back to
    /// [`Self::finish_archived`] with the same arguments.
    ///
    /// - `CAdES`, attached or detached: the input of an
    ///   `archive-time-stamp-v3` (`ETSI EN 319 122-1` V1.3.1 clause
    ///   5.5.3) under the signer's digest, its `ats-hash-index-v3`
    ///   (clause 5.5.2) built from the same arguments.
    ///
    /// `None` for `PAdES`, which archives with a document timestamp
    /// over the finished file.
    #[must_use]
    pub fn archive_input(
        &self,
        parameters: &SignerParameters<'_>,
        signature: &[u8],
        timestamps: &[Vec<u8>],
        material: &ValidationMaterial,
    ) -> Option<Vec<u8>> {
        match self.state {
            State::AsicECades {
                ref attributes,
                ref container,
            } => {
                let der = for_cms(parameters.signature_algorithm, signature).ok()?;
                let cms = cades::signed_data(
                    parameters,
                    attributes,
                    &der,
                    Encapsulation::Detached,
                    &[],
                    material,
                    timestamps,
                );
                Some(container.archive_manifest(&cms, parameters.digest_algorithm))
            }
            State::AsicEXades {
                signature: ref plan,
                ref objects,
            } => Some(plan.archive_input(objects, signature, timestamps, material)),
            State::Cades {
                ref attributes,
                ref content,
                ..
            } => {
                let der = for_cms(parameters.signature_algorithm, signature).ok()?;
                Some(
                    cades::archive_input_v3(
                        parameters,
                        attributes,
                        &der,
                        content,
                        material,
                        timestamps,
                        parameters.digest_algorithm,
                    )
                    .input()
                    .to_vec(),
                )
            }
            State::Pades { .. } => None,
        }
    }

    /// Assemble a container or a CMS signature at level LTA, `token`
    /// being an RFC 3161 token over [`Self::archive_input`] of the same
    /// arguments.
    ///
    /// # Errors
    /// [`DocumentError::MalformedEcdsaSignature`] as for
    /// [`Self::finish`], [`DocumentError::ContainerTooLarge`],
    /// [`DocumentError::ArchiveTokenUnreadable`] for a `CAdES` token
    /// that cannot carry its hash index, or
    /// [`DocumentError::ArchiveUnsupported`] for `PAdES`.
    pub fn finish_archived(
        self,
        parameters: &SignerParameters<'_>,
        signature: &[u8],
        timestamps: &[Vec<u8>],
        material: &ValidationMaterial,
        archive_input: &[u8],
        token: &[u8],
    ) -> Result<Vec<u8>, DocumentError> {
        match self.state {
            State::AsicECades {
                attributes,
                container,
            } => {
                let der = for_cms(parameters.signature_algorithm, signature)?;
                let cms = cades::signed_data(
                    parameters,
                    &attributes,
                    &der,
                    Encapsulation::Detached,
                    &[],
                    material,
                    timestamps,
                );
                container
                    .finish_archived(&cms, archive_input, token)
                    .ok_or(DocumentError::ContainerTooLarge)
            }
            State::AsicEXades {
                signature: plan,
                objects,
            } => {
                let document = plan.finish_archived(signature, timestamps, material, token);
                asic::xades_container(&objects, &document).ok_or(DocumentError::ContainerTooLarge)
            }
            State::Cades {
                attributes,
                encapsulation,
                content,
                ..
            } => {
                let der = for_cms(parameters.signature_algorithm, signature)?;
                cades::signed_data_archived(
                    parameters,
                    &attributes,
                    &der,
                    encapsulation,
                    &content,
                    material,
                    timestamps,
                    token,
                    parameters.digest_algorithm,
                )
                .ok_or(DocumentError::ArchiveTokenUnreadable)
            }
            State::Pades { .. } => Err(DocumentError::ArchiveUnsupported),
        }
    }
}

/// Re-encode an ECDSA signature for CMS, and pass RSA through.
fn for_cms(algorithm: SignatureAlgorithm, signature: &[u8]) -> Result<Vec<u8>, DocumentError> {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1Sha256 | SignatureAlgorithm::RsaPkcs1Sha384 => {
            Ok(signature.to_vec())
        }
        SignatureAlgorithm::EcdsaSha256 | SignatureAlgorithm::EcdsaSha384 => {
            cades::ecdsa_signature_to_cms(signature).ok_or(DocumentError::MalformedEcdsaSignature {
                length: signature.len(),
            })
        }
    }
}
