//! One flow for every signature format the CLI offers.
//!
//! The four format modules each expose the same two-phase shape --
//! build, sign, assemble -- because the key is behind a PIN. Each also
//! wants that shape spelled slightly differently: `PAdES` reserves a
//! hole and patches it, `ASiC` writes an archive, `CAdES` returns a
//! structure. A caller that supports all of them would otherwise carry
//! a five-way match at every step.
//!
//! This collapses that into [`plan`] and [`DocumentPlan::finish`]. What
//! is left in the caller is a choice of [`Format`] and a card.
//!
//! # The signature encoding
//!
//! [`DocumentPlan::finish`] takes the signature **exactly as the card
//! returned it**: PKCS#1 for RSA, and the raw `r || s` pair for ECDSA
//! (FINEID S1 v4.2 sec.3.8.3). Which encoding each format wants differs
//! -- CMS needs DER, XML needs the raw pair -- and converting is this
//! module's job, not the caller's. A caller signing with something that
//! already produces DER has to undo that first; see
//! [`crate::xades::ecdsa_signature_to_xml`].

use crate::asic::{self, ContainerPlan, DataObject};
use crate::cades::{
    self, DigestAlgorithm, Encapsulation, SignatureAlgorithm, SignerParameters, SigningTime,
    ToBeSigned,
};
use crate::pades::{self, PdfError, Placeholder, SignatureMetadata};
use crate::validation::ValidationMaterial;
use crate::xades::{self, XadesError};

/// Which signature format to produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `CAdES` with the document inside the structure. One file in,
    /// one `.p7m` out, self-contained.
    Cades,
    /// `CAdES` with the document left outside. One file in, one `.p7s`
    /// out, which is meaningless without the original alongside.
    CadesDetached,
    /// `PAdES`: the signature goes inside the PDF, which stays a PDF
    /// and stays readable in anything.
    Pades,
    /// `ASiC-E` carrying a detached `CAdES` over a manifest.
    AsicECades,
    /// `ASiC-E` carrying an `XAdES`. Also what a `.bdoc` is; only the
    /// file extension differs.
    AsicEXades,
}

impl Format {
    /// Whether the format signs exactly one file.
    ///
    /// The `ASiC` containers carry a set; the rest sign a document.
    /// This is not a limitation to route around -- signing three files
    /// as `PAdES` is three signatures, which is a different assertion
    /// from one signature over three files.
    #[must_use]
    pub const fn is_single_file(self) -> bool {
        match self {
            Self::Cades | Self::CadesDetached | Self::Pades => true,
            Self::AsicECades | Self::AsicEXades => false,
        }
    }

    /// The conventional extension for the output.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Cades => "p7m",
            Self::CadesDetached => "p7s",
            Self::Pades => "pdf",
            // `.bdoc` is the same bytes under another name; the caller
            // names the file, so this offers the European spelling.
            Self::AsicECades | Self::AsicEXades => "asice",
        }
    }
}

/// What can go wrong before or after the card is asked to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentError {
    /// Nothing to sign.
    NoInput,
    /// More than one file was offered to a format that signs one.
    SingleFileOnly {
        /// The format that refused.
        format: Format,
        /// How many files were offered.
        offered: usize,
    },
    /// The PDF could not be prepared or the signature did not fit.
    Pdf(PdfError),
    /// The `XAdES` could not be built.
    Xades(XadesError),
    /// [`DocumentPlan::finish_archived`] was asked of `PAdES`, which
    /// archives with a document timestamp over the finished file.
    ArchiveUnsupported,
    /// The archive timestamp token is not a `ContentInfo` holding a
    /// `SignedData` with one `SignerInfo` in DER, so its
    /// `ats-hash-index-v3` cannot be added.
    ArchiveTokenUnreadable,
    /// A data object cannot be carried under the name it was given.
    ///
    /// A container reserves `mimetype` and everything under
    /// `META-INF/` for its own structure, and a name used twice leaves
    /// a reader to pick. Absolute paths, parent-directory components,
    /// backslashes and control characters have no single portable
    /// archive meaning. Any of those can displace a manifest or a
    /// signature after extraction.
    UnusableObjectName,
    /// The archive outgrew the 32-bit fields a ZIP can describe.
    ContainerTooLarge,
    /// An ECDSA signature that is not an even number of octets, so it
    /// cannot be split into two coordinates.
    MalformedEcdsaSignature {
        /// Length the card returned.
        length: usize,
    },
}

impl core::fmt::Display for DocumentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoInput => f.write_str("no input files"),
            Self::SingleFileOnly { format, offered } => write!(
                f,
                "{format:?} signs one file, but {offered} were given -- use asice to cover a set"
            ),
            Self::Pdf(error) => write!(f, "PDF: {error}"),
            Self::Xades(error) => write!(f, "XAdES: {error}"),
            Self::ArchiveUnsupported => {
                f.write_str("a PDF is archived with a document timestamp, not this way")
            }
            Self::ArchiveTokenUnreadable => {
                f.write_str("the archive timestamp token is not a DER SignedData with one signer")
            }
            Self::UnusableObjectName => f.write_str(
                "a file name is reserved, repeated, absolute, escaping, or not portable in a ZIP container",
            ),
            Self::ContainerTooLarge => {
                f.write_str("the container outgrew what a 32-bit ZIP can describe")
            }
            Self::MalformedEcdsaSignature { length } => {
                write!(f, "ECDSA signature of {length} octets is not a coordinate pair")
            }
        }
    }
}

impl core::error::Error for DocumentError {}

impl From<PdfError> for DocumentError {
    fn from(error: PdfError) -> Self {
        Self::Pdf(error)
    }
}

impl From<XadesError> for DocumentError {
    fn from(error: XadesError) -> Self {
        Self::Xades(error)
    }
}

/// Everything built, waiting on the one thing only the card can supply.
#[derive(Debug, Clone)]
pub struct DocumentPlan {
    /// Format-specific state.
    state: State,
}

/// The half-built signature, per format.
#[derive(Debug, Clone)]
enum State {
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
    pub fn to_be_signed(&self) -> &[u8] {
        match self.state {
            State::Cades { ref attributes, .. }
            | State::Pades { ref attributes, .. }
            | State::AsicECades { ref attributes, .. } => attributes.as_bytes(),
            State::AsicEXades { ref signature, .. } => signature.signed_info(),
        }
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
    /// `parameters` must be the same ones [`plan`] was given. They are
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

/// A [`SigningTime`] as the PDF date string `/M` wants.
///
/// `D:YYYYMMDDHHmmSS+00'00'` (ISO 32000-1 sec.7.9.4). The offset is
/// written out rather than left implicit: a PDF date with no zone is
/// local time by an unstated clock, which is not what was asserted.
fn pdf_date(time: SigningTime) -> String {
    format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}+00'00'",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}

/// Refuse names a container cannot carry.
///
/// `mimetype` and `META-INF/` belong to the container, and a repeated
/// name leaves a reader to choose which entry wins. Any of the three
/// lets an input file take the place of a manifest or a signature once
/// the archive is unpacked, so they are refused rather than mangled
/// into something unique.
fn check_object_names(objects: &[DataObject]) -> Result<(), DocumentError> {
    let mut seen: Vec<&str> = Vec::with_capacity(objects.len());
    for object in objects {
        let name = object.name.as_str();
        if unusable_object_name(name) || seen.contains(&name) {
            return Err(DocumentError::UnusableObjectName);
        }
        seen.push(name);
    }
    Ok(())
}

fn unusable_object_name(name: &str) -> bool {
    name.is_empty()
        || name.eq_ignore_ascii_case("mimetype")
        || name.eq_ignore_ascii_case("META-INF")
        || name.len() >= "META-INF/".len()
            && name
                .get(.."META-INF/".len())
                .is_some_and(|head| head.eq_ignore_ascii_case("META-INF/"))
        || name.starts_with('/')
        || name.contains('\\')
        || name
            .split('/')
            .any(|component| component.is_empty() || component == "." || component == "..")
        || name.chars().any(char::is_control)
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

/// Build a signature of `format` over `objects`.
///
/// `metadata` is used only by [`Format::Pades`]; the other formats have
/// nowhere to record a reason or a location.
///
/// # Errors
/// [`DocumentError::NoInput`] for an empty set,
/// [`DocumentError::SingleFileOnly`] when a one-file format is given
/// several, and the format's own errors otherwise.
pub fn plan(
    format: Format,
    objects: Vec<DataObject>,
    parameters: &SignerParameters<'_>,
    metadata: &SignatureMetadata,
) -> Result<DocumentPlan, DocumentError> {
    if objects.is_empty() {
        return Err(DocumentError::NoInput);
    }
    if format.is_single_file() && objects.len() > 1 {
        return Err(DocumentError::SingleFileOnly {
            format,
            offered: objects.len(),
        });
    }
    if !format.is_single_file() {
        check_object_names(&objects)?;
    }

    let state = match format {
        Format::Cades | Format::CadesDetached => {
            // `is_single_file` was checked above, so there is exactly
            // one; `first` rather than an index keeps that provable.
            let (name, content) = objects
                .into_iter()
                .next()
                .map(|o| (o.name, o.content))
                .unwrap_or_default();
            let digest = parameters.digest_algorithm.digest(&content);
            let attributes = cades::signed_attributes(parameters, &digest);
            let encapsulation = if format == Format::Cades {
                Encapsulation::Attached
            } else {
                Encapsulation::Detached
            };
            State::Cades {
                name,
                attributes,
                encapsulation,
                content,
            }
        }
        Format::Pades => {
            let (name, pdf) = objects
                .into_iter()
                .next()
                .map(|o| (o.name, o.content))
                .unwrap_or_default();
            // `PAdES` keeps the claimed signing time in the signature
            // dictionary's `/M`, and `EN 319 142-1 table 1` forbids the
            // `CAdES` `signing-time` attribute alongside it. Carrying
            // both would be two records of one fact with two chances to
            // disagree, and a validator that finds the attribute grades
            // the result `PAdES-BES` rather than the baseline profile.
            //
            // So the time the caller gave moves from one to the other
            // here. The caller still states it once.
            let mut pdf_metadata = metadata.clone();
            if pdf_metadata.signing_time.is_none() {
                pdf_metadata.signing_time = parameters.signing_time.map(pdf_date);
            }
            let placeholder =
                pades::prepare(&pdf, &pdf_metadata, pades::DEFAULT_SIGNATURE_CAPACITY)?;
            let digest = placeholder.digest(parameters.digest_algorithm);
            let mut cms_parameters = *parameters;
            cms_parameters.signing_time = None;
            let attributes = cades::signed_attributes(&cms_parameters, &digest);
            State::Pades {
                name,
                attributes,
                placeholder: Box::new(placeholder),
            }
        }
        Format::AsicECades => {
            let container = asic::plan(objects, parameters.digest_algorithm);
            let digest = container.digest(parameters.digest_algorithm);
            let attributes = cades::signed_attributes(parameters, &digest);
            State::AsicECades {
                attributes,
                container,
            }
        }
        Format::AsicEXades => {
            let signature = xades::plan(&objects, parameters)?;
            State::AsicEXades { signature, objects }
        }
    };
    Ok(DocumentPlan { state })
}

#[cfg(test)]
mod tests;

/// The routed formats, checked by the verifiers that judge each one.
///
/// The per-format modules each prove their own output. What is left
/// unproven by those is this module's wiring: it computes the digest
/// every format is planned around, so routing a format to the right
/// assembler with the wrong digest would pass every test above and
/// produce a document nothing accepts. Signing for real and handing
/// the result to `openssl` and `xmlsec1` is what closes that gap.
///
/// Ignored by default -- needs `openssl`, `xmlsec1` and `unzip`. Run:
///
/// ```text
/// cargo test -p refineid-lib-core --lib sign::document::interop -- --ignored --nocapture
/// ```
#[cfg(test)]
mod interop;
