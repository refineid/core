// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signing requests, card key slots, policy checks, and input loading.

use std::path::{Path, PathBuf};

use crate::asic::DataObject;
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters, SigningTime};
use crate::document::Format;
use crate::material::MaterialError;
use crate::pades::SignatureMetadata;
use crate::pin::PinRole;
use crate::uri::{Scheme, Uri};
use refineid_cms::x509::{
    Certificate, DateTime, EcCurve, MessageSignatureAlgorithm, PublicKeyAlgorithm,
};

use super::error::{MaterialPath, SignErrorKind};
use super::level::{BaselineLevel, SigningBuild};
use super::tsa::TimestampCredentials;

/// Which on-card key signs (FINEID S1 v4.2 §3.5): the key, the PIN
/// that gates it, and the certificate its public key pairs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignSlot {
    /// The authentication key: key reference `KeyRef::Auth`, gated by
    /// PIN 1, certificate EF.4331.
    Authentication,
    /// The qualified-signature key: key reference `KeyRef::Sign`, gated
    /// by PIN 2, certificate EF.4332.
    Qualified,
}

impl SignSlot {
    /// The PIN the key's VERIFY presents.
    #[must_use]
    pub const fn pin_role(self) -> PinRole {
        match self {
            Self::Authentication => PinRole::Pin1,
            Self::Qualified => PinRole::Pin2,
        }
    }

    /// The PIN's name as the activation letter prints it.
    #[must_use]
    pub const fn pin_label(self) -> &'static str {
        match self {
            Self::Authentication => "PIN1",
            Self::Qualified => "PIN2",
        }
    }

    /// The key's name in reports and errors.
    #[must_use]
    pub const fn key_label(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::Qualified => "qualified-signature",
        }
    }
}

/// A document signature rather than a bare one: the format and level
/// asked for, and what the signature records.
///
/// Carried by the reader path's options when the operator asked for a
/// format rather than raw signature bytes, and by every document the
/// phone signs ([`crate::remote::PhoneSignOptions`]). The difference
/// reaches all the way into the card session: a document signature
/// covers a structure that names the signing certificate, so it cannot
/// be built until the certificate has been read off the card.
#[derive(Debug, Clone)]
pub struct DocumentRequest {
    /// Which format to produce.
    pub format: Format,
    /// Files beyond the primary input. Only the container formats
    /// accept any; the rest refuse a set rather than sign the first.
    pub additional_inputs: Vec<PathBuf>,
    /// Claimed signing time, supplied by the caller.
    ///
    /// Read from the clock in the CLI layer rather than here, so this
    /// module stays deterministic and the claim stays the caller's to
    /// make.
    pub signing_time: SigningTime,
    /// What to record in the signature. Used by `PAdES` only.
    pub metadata: SignatureMetadata,
    /// Add an archive timestamp over the finished signature and its
    /// validation material, raising it to level LTA.
    ///
    /// This implies [`Self::long_term`] even when a direct API caller
    /// leaves that field false: an archive timestamp is added only
    /// after complete LT material has been collected and embedded.
    ///
    /// Every format archives: `PAdES` with a document timestamp,
    /// `ASiC-E` with `CAdES` with an `ASiCArchiveManifest` and its
    /// token, `ASiC-E` with `XAdES` with an `ArchiveTimeStamp`, and
    /// `CAdES` with an `archive-time-stamp-v3`.
    ///
    /// A release build signs only at LTA and refuses a request that
    /// leaves this false ([`SignErrorKind::BelowArchivalLevel`]).
    pub archive: bool,
    /// Collect and embed the chain and revocation answers, raising the
    /// signature to level LT.
    ///
    /// Costs a handful of network round trips at signing time and buys
    /// a signature that still checks when the responder is gone.
    /// [`Self::archive`] always enables this operation too, and both
    /// need [`Self::signer_anchors`].
    pub long_term: bool,
    /// The DER certificates the signer's path may end at when
    /// long-term material is collected: the certificate-issuing anchors
    /// the EU trusted lists name
    /// (`verification::TrustAnchors::from_trusted_lists_at`). The core
    /// ships no root to fall back on, so a request for long-term
    /// material with no anchor here is refused before the reader is
    /// opened ([`MaterialError::NoTrustAnchor`]).
    pub signer_anchors: Vec<Vec<u8>>,
    /// The DER certificates a timestamp authority's path may end at
    /// when long-term material is collected: the timestamping anchors
    /// the EU trusted lists name
    /// (`verification::TrustAnchors::from_trusted_lists_at`). The core
    /// never anchors a timestamp token on certificates the token itself
    /// embeds, so a request for long-term material with no timestamp
    /// anchor here is refused before the reader is opened
    /// ([`MaterialError::NoTrustAnchor`]).
    pub timestamp_anchors: Vec<Vec<u8>>,
    /// URLs of RFC 3161 Time Stamp Authorities, when the signature is
    /// to carry an attested time rather than a claimed one.
    ///
    /// Empty leaves the signature at baseline level `B`: the time in it
    /// is the signer's word. More than one is allowed and they are
    /// alternatives, not a sequence -- each attests the same signature,
    /// so the signature keeps a proven time for as long as any one of
    /// them is still trusted.
    pub timestamp_authorities: Vec<String>,
    /// Optional credentials for the sole configured timestamp authority.
    ///
    /// Credentials are deliberately limited to one authority so they can
    /// never be replayed to a fallback host.
    pub timestamp_credentials: Option<TimestampCredentials>,
    /// Which build is signing: what happens when the requested level
    /// cannot be reached. A shell passes [`SigningBuild::THIS`].
    pub build: SigningBuild,
}

impl DocumentRequest {
    /// Whether this request must collect and embed complete LT material.
    ///
    /// Kept at the API boundary rather than only in CLI argument
    /// normalization: callers may construct this public type directly,
    /// and LTA without the preceding LT evidence is not a valid level.
    pub(super) const fn requires_long_term_material(&self) -> bool {
        self.long_term || self.archive
    }

    /// Reject an impossible requested level before opening a reader or
    /// asking for a PIN. Archive still normalizes to LT through
    /// [`Self::requires_long_term_material`]; this only catches missing
    /// authorities, missing signer anchors and formats whose archive
    /// construction is absent.
    pub(crate) fn validate_signing_policy(&self) -> Result<(), SignErrorKind> {
        if self.requires_long_term_material() && self.timestamp_authorities.is_empty() {
            return Err(SignErrorKind::Timestamp(
                "LT and LTA signatures need at least one timestamp authority".to_owned(),
            ));
        }
        if self.build == SigningBuild::Release
            && self.requires_long_term_material()
            && self.signer_anchors.is_empty()
        {
            return Err(SignErrorKind::Material {
                path: MaterialPath::Signer,
                error: MaterialError::NoTrustAnchor,
            });
        }
        if self.build == SigningBuild::Release
            && self.requires_long_term_material()
            && self.timestamp_anchors.is_empty()
        {
            return Err(SignErrorKind::Material {
                path: MaterialPath::SignatureTimestamp {
                    authority: self
                        .timestamp_authorities
                        .first()
                        .cloned()
                        .unwrap_or_default(),
                },
                error: MaterialError::NoTrustAnchor,
            });
        }
        if self.timestamp_credentials.is_some() {
            if self.timestamp_authorities.len() != 1 {
                return Err(SignErrorKind::Timestamp(
                    "timestamp credentials require exactly one authority".to_owned(),
                ));
            }
            let authority = Uri::parse(self.timestamp_authorities[0].clone())
                .map_err(|error| SignErrorKind::Timestamp(error.to_string()))?;
            if authority.scheme() != Scheme::Https {
                return Err(SignErrorKind::Timestamp(
                    "timestamp credentials require HTTPS".to_owned(),
                ));
            }
        }
        if self.build == SigningBuild::Release && !self.archive {
            return Err(SignErrorKind::BelowArchivalLevel {
                format: self.format,
                requested: self.requested_level(),
            });
        }
        Ok(())
    }

    /// The baseline level this request asks for.
    #[must_use]
    pub const fn requested_level(&self) -> BaselineLevel {
        if self.archive {
            BaselineLevel::Lta
        } else if self.long_term {
            BaselineLevel::Lt
        } else if self.timestamp_authorities.is_empty() {
            BaselineLevel::B
        } else {
            BaselineLevel::T
        }
    }

    /// This request lowered to `level`: the same document, asking for
    /// no more than `level` adds.
    #[cfg(debug_assertions)]
    pub(super) fn lowered_to(&self, level: BaselineLevel) -> Self {
        let mut lowered = self.clone();
        lowered.archive = self.archive && level >= BaselineLevel::Lta;
        lowered.long_term = self.requires_long_term_material() && level >= BaselineLevel::Lt;
        if level == BaselineLevel::B {
            lowered.timestamp_authorities.clear();
            lowered.timestamp_credentials = None;
        }
        lowered
    }

    /// Refuse, before the private-key operation and so before any PIN
    /// prompt, a release-build request for long-term material whose
    /// signer path, at the claimed signing time, can never reach one of
    /// its anchors ([`crate::material::check_path_reachable`]): the issuer is
    /// neither among the anchors nor reachable through a CA Issuers
    /// address. Without it the material could not be collected after
    /// signing, and a release build saves nothing below the requested
    /// level. A development build lets the signing go on and saves the
    /// level it reaches.
    ///
    /// # Errors
    /// [`SignErrorKind::Material`] on the signer path.
    pub(crate) fn check_signer_path(&self, leaf_der: &[u8]) -> Result<(), SignErrorKind> {
        if self.build != SigningBuild::Release || !self.requires_long_term_material() {
            return Ok(());
        }
        let signer_path = |error| SignErrorKind::Material {
            path: MaterialPath::Signer,
            error,
        };
        let time = self.signing_time;
        let signing_time = DateTime::new(
            time.year,
            time.month,
            time.day,
            time.hour,
            time.minute,
            time.second,
        )
        .map_err(|error| {
            signer_path(MaterialError::Certificate(format!("signing time: {error}")))
        })?;
        let anchors: Vec<&[u8]> = self.signer_anchors.iter().map(Vec::as_slice).collect();
        crate::material::check_path_reachable(leaf_der, signing_time, &anchors).map_err(signer_path)
    }
}

/// Verify a card's signature over `signed_octets` against the public
/// key of the certificate that names the card's key, before anything
/// built on the signature is finished or written. A local card's
/// signature and a paired phone's go through this one check.
pub(crate) fn verify_against_certificate(
    cert: &Certificate<'_>,
    algorithm: MessageSignatureAlgorithm,
    signed_octets: refineid_cms::x509::SignedMessage<'_>,
    signature: refineid_cms::x509::UnvalidatedSignature<'_>,
) -> Result<(), String> {
    cert.spki
        .verify_message_signature(algorithm, signed_octets, signature)
        .map_err(|e| format!("{e}"))
}

/// Refuse a visible mark on a format other than `PAdES`.
///
/// Runs before PIN verification, so a misplaced mark cannot consume a
/// PIN retry.
pub(crate) fn ensure_visible_signature_format(
    request: &DocumentRequest,
) -> Result<(), SignErrorKind> {
    if request.metadata.visible_signature.is_some() && request.format != Format::Pades {
        return Err(SignErrorKind::VisibleSignatureFormat);
    }
    Ok(())
}

/// The signer parameters a document signature is built from.
///
/// Digest and signature algorithm are taken from the certificate
/// rather than chosen: the card will sign with the key the
/// certificate names, under the one chain `sign_dispatch_by_alg`
/// drives for that key shape. Naming a different digest here would
/// produce a structure that claims one thing and carries another.
pub(crate) const fn document_signer<'a>(
    cert: &'a Certificate<'a>,
    cert_algorithm: PublicKeyAlgorithm,
    slot: SignSlot,
    signing_time: SigningTime,
) -> Result<SignerParameters<'a>, SignErrorKind> {
    let (digest_algorithm, signature_algorithm) = match cert_algorithm {
        PublicKeyAlgorithm::Rsa { .. } => {
            (DigestAlgorithm::Sha256, SignatureAlgorithm::RsaPkcs1Sha256)
        }
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => {
            (DigestAlgorithm::Sha384, SignatureAlgorithm::EcdsaSha384)
        }
        PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other => {
            return Err(SignErrorKind::UnsupportedDocumentKey(slot));
        }
    };
    Ok(SignerParameters {
        certificate: cert,
        digest_algorithm,
        signature_algorithm,
        signing_time: Some(signing_time),
    })
}

/// Read every file the request covers, in the order it named them.
///
/// The primary input is already in memory, so it is reused rather
/// than read twice; a container that signed a file which changed
/// between the two reads would attest something that never existed.
pub(crate) fn load_data_objects(
    input: &Path,
    request: &DocumentRequest,
    input_bytes: &[u8],
) -> Result<Vec<DataObject>, SignErrorKind> {
    let mut objects = vec![data_object(input, input_bytes.to_vec())];
    for path in &request.additional_inputs {
        let content = std::fs::read(path).map_err(|source| SignErrorKind::InputRead {
            path: path.clone(),
            source,
        })?;
        objects.push(data_object(path, content));
    }
    Ok(objects)
}

/// Name and media type for one file inside a container.
///
/// The name is the file name alone: a container entry called
/// `/home/someone/dossier.pdf` would leak a path and break the
/// archive layout both.
fn data_object(path: &Path, content: Vec<u8>) -> DataObject {
    let name = path
        .file_name()
        .map_or_else(|| "file".to_owned(), |n| n.to_string_lossy().into_owned());
    DataObject {
        mime_type: media_type_for(path).to_owned(),
        name,
        content,
    }
}

/// Media type guessed from the extension.
///
/// A guess is all this can be, and it is recorded in the signature,
/// so the fallback is the honest one rather than a plausible one.
fn media_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .as_deref()
    {
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        Some("xml") => "text/xml",
        Some("html" | "htm") => "text/html",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("odt") => "application/vnd.oasis.opendocument.text",
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        _ => "application/octet-stream",
    }
}
