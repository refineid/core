// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::web_eid::{valid_web_origin, validate_web_digest};
use crate::CertificateFingerprint;
use std::collections::BTreeMap;

use super::super::{
    DisplayText, Envelope, MessageType, OPERATION_ID_SIZE, OperationId, OperationResultMessage,
    ProfileName, SESSION_ID_SIZE, SessionId, WireError, WireValue,
};
use super::request::{
    take_array, take_bytes, take_optional_text_array, take_text, take_text_array,
};
use super::types::{
    CardKeyProfile, CardOperationError, CardOperationResult, CertificateKind, SignatureAlgorithm,
};

/// Explicitly supported remote card operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CardOperation {
    /// Read the card's answer to reset and supported profiles.
    InspectCard,
    /// Read the public identity fields displayed by `RefineID`.
    ReadIdentity,
    /// Per-request travel disclosure. Local authorization, no PIN (§9.4).
    ReadTravelDocument(crate::TravelRequest),
    /// Read a public certificate.
    ReadCertificate {
        /// Which certificate to read.
        kind: CertificateKind,
    },
    /// Authenticate a browser challenge after local authorizer consent.
    BrowserAuthenticate {
        /// The requester's own label for what is asking, such as
        /// `<program> on <host>`. A TLS token cannot know the site, so it
        /// names none, and the authorizer does not show it (section 11
        /// item 1).
        origin: DisplayText,
        /// Expected public-key profile, verified again by the authorizer.
        key_profile: CardKeyProfile,
        /// Exact signature algorithm.
        algorithm: SignatureAlgorithm,
        /// Already-hashed challenge; never an arbitrary APDU.
        digest: Vec<u8>,
    },
    /// Origin-bound Web eID login under the custodian's PIN 1 policy (sections 9.2 and 11).
    WebEidAuthenticate {
        /// The browser-supplied HTTPS origin bound into the digest.
        origin: DisplayText,
        /// Selected authentication leaf, checked before PIN use.
        certificate_fingerprint: CertificateFingerprint,
        /// Hash of the UTF-8 Web eID challenge nonce.
        nonce_hash: Vec<u8>,
        /// Expected authentication key.
        key_profile: CardKeyProfile,
        /// Signature algorithm selected for this challenge.
        algorithm: SignatureAlgorithm,
        /// Already-hashed challenge.
        digest: Vec<u8>,
    },
    /// One SCS signature with its own per-request authorization (§9.5).
    ScsSign(super::ScsRequest),
    /// Sign a document digest after local authorizer consent.
    SignDocument {
        /// Human-readable document name shown by the authorizer; for a
        /// package, the package's own name (section 9.3).
        document_name: DisplayText,
        /// The files the document holds when it is a package, shown by the
        /// authorizer under its name; `None` for a single document
        /// (section 9.3).
        contained_files: Option<ContainedFiles>,
        /// Expected public-key profile, verified again by the authorizer.
        key_profile: CardKeyProfile,
        /// Exact signature algorithm.
        algorithm: SignatureAlgorithm,
        /// Already-hashed document bytes.
        digest: Vec<u8>,
    },
    /// Sign several document digests under one consent and one PIN 2 entry
    /// (section 9.3).
    BatchSignDocuments {
        /// Human-readable document names shown by the authorizer, in
        /// signing order.
        document_names: Vec<DisplayText>,
        /// Expected public-key profile, verified again by the authorizer.
        key_profile: CardKeyProfile,
        /// Exact signature algorithm.
        algorithm: SignatureAlgorithm,
        /// Already-hashed document bytes, paired with `document_names`.
        digests: Vec<Vec<u8>>,
    },
}

/// The directory an ASiC-E container reserves for its manifest and
/// signatures; no entry of `contained_files` lies under it (section 9.3).
const CONTAINER_RESERVED_DIRECTORY: &str = "META-INF/";

/// The files a package holds, as `sign_document`'s `contained_files`
/// carries them (section 9.3): the names of the data objects as the
/// container holds them, in container order, at least one, each a valid
/// [`DisplayText`], unique, none under `META-INF/` in any letter case.
///
/// Whether the request they travel in encodes in one frame is the
/// request's predicate, checked by
/// [`OperationRequest::validate`](super::OperationRequest::validate), which
/// sees the whole request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainedFiles(Vec<String>);

impl ContainedFiles {
    /// The entries of a package, in container order.
    ///
    /// # Errors
    /// [`CardOperationError::InvalidDisplayContext`] for an entry outside
    /// [`DisplayText`] bounds or containing a forbidden code point;
    /// [`CardOperationError::InvalidField`] naming `contained_files` for
    /// no entry, a repeated entry, or an entry under the container's
    /// reserved directory.
    pub fn reconstruct(names: Vec<String>) -> Result<Self, CardOperationError> {
        if names.is_empty() {
            return Err(CardOperationError::InvalidField("contained_files"));
        }
        let mut validated = Vec::with_capacity(names.len());
        for name in names {
            let text = DisplayText::reconstruct(name)
                .map_err(|_| CardOperationError::InvalidDisplayContext)?;
            let raw = text.into_string();
            let reserved = raw
                .get(..CONTAINER_RESERVED_DIRECTORY.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(CONTAINER_RESERVED_DIRECTORY));
            if reserved || validated.contains(&raw) {
                return Err(CardOperationError::InvalidField("contained_files"));
            }
            validated.push(raw);
        }
        Ok(Self(validated))
    }

    /// The entries, in container order; never empty.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.0
    }
}

impl CardOperation {
    /// Wire action for the operation, without constructing its payload.
    #[must_use]
    pub const fn action_name(&self) -> &'static str {
        match self {
            Self::InspectCard => "inspect_card",
            Self::ReadIdentity => "read_identity",
            Self::ReadTravelDocument(_) => "read_travel_document",
            Self::ReadCertificate { .. } => "read_certificate",
            Self::BrowserAuthenticate { .. } => "browser_authenticate",
            Self::WebEidAuthenticate { .. } => "web_eid_authenticate",
            Self::ScsSign(_) => "scs_sign",
            Self::SignDocument { .. } => "sign_document",
            Self::BatchSignDocuments { .. } => "batch_sign_documents",
        }
    }

    /// Whether the holder must authorize a private key command or disclosure.
    #[must_use]
    pub const fn is_consequential(&self) -> bool {
        matches!(
            self,
            Self::ReadTravelDocument(_)
                | Self::BrowserAuthenticate { .. }
                | Self::WebEidAuthenticate { .. }
                | Self::ScsSign(_)
                | Self::SignDocument { .. }
                | Self::BatchSignDocuments { .. }
        )
    }

    /// How many documents a batch signs; `None` for any other operation.
    #[must_use]
    pub fn batch_total(&self) -> Option<usize> {
        match self {
            Self::BatchSignDocuments { digests, .. } => Some(digests.len()),
            _ => None,
        }
    }

    /// Credential profile that owns this closed action schema.
    #[must_use]
    pub const fn required_profile(&self) -> ProfileName {
        match self {
            Self::ScsSign(request) => match request.fields().kind {
                CertificateKind::Authentication => ProfileName::Authentication,
                CertificateKind::Signature => ProfileName::DocumentSigning,
            },
            Self::InspectCard | Self::ReadIdentity | Self::ReadTravelDocument(_) => {
                ProfileName::CardStatus
            }
            Self::ReadCertificate {
                kind: CertificateKind::Authentication,
            }
            | Self::BrowserAuthenticate { .. }
            | Self::WebEidAuthenticate { .. } => ProfileName::Authentication,
            Self::ReadCertificate {
                kind: CertificateKind::Signature,
            }
            | Self::SignDocument { .. }
            | Self::BatchSignDocuments { .. } => ProfileName::DocumentSigning,
        }
    }

    pub(super) fn validate(&self) -> Result<(), CardOperationError> {
        match self {
            Self::WebEidAuthenticate {
                origin,
                certificate_fingerprint,
                nonce_hash,
                key_profile,
                algorithm,
                digest,
            } => {
                if !valid_web_origin(origin.as_str()) {
                    return Err(CardOperationError::InvalidDisplayContext);
                }
                algorithm.validate_digest(*key_profile, digest)?;
                if certificate_fingerprint.as_bytes().iter().all(|&b| b == 0) {
                    return Err(CardOperationError::InvalidField("certificate_fingerprint"));
                }
                validate_web_digest(
                    origin.as_str(),
                    *key_profile,
                    *algorithm,
                    nonce_hash,
                    digest,
                )
            }
            Self::BrowserAuthenticate {
                origin: _,
                key_profile,
                algorithm,
                digest,
            }
            | Self::SignDocument {
                document_name: _,
                contained_files: _,
                key_profile,
                algorithm,
                digest,
            } => algorithm.validate_digest(*key_profile, digest),
            Self::BatchSignDocuments {
                document_names,
                key_profile,
                algorithm,
                digests,
            } => {
                if digests.is_empty() || document_names.len() != digests.len() {
                    return Err(CardOperationError::InvalidField("digests"));
                }
                for digest in digests {
                    algorithm.validate_digest(*key_profile, digest)?;
                }
                ensure_batch_result_fits_one_frame(digests.len(), *key_profile)
            }
            _ => Ok(()),
        }
    }

    pub(super) fn wire_parts(
        &self,
    ) -> (
        &'static str,
        BTreeMap<String, WireValue>,
        BTreeMap<String, WireValue>,
    ) {
        let mut context = BTreeMap::new();
        let mut payload = BTreeMap::new();
        match self {
            Self::InspectCard | Self::ReadIdentity => {}
            Self::ReadTravelDocument(request) => payload = request.payload(),
            Self::ScsSign(request) => {
                context.insert(
                    "origin".into(),
                    WireValue::Text(request.fields().origin.as_str().into()),
                );
                payload = request.payload();
            }
            Self::ReadCertificate { kind } => {
                payload.insert("kind".into(), WireValue::Text(kind.wire_name().into()));
            }
            Self::WebEidAuthenticate {
                origin,
                certificate_fingerprint: _,
                nonce_hash: _,
                key_profile,
                algorithm,
                digest,
            }
            | Self::BrowserAuthenticate {
                origin,
                key_profile,
                algorithm,
                digest,
            } => {
                context.insert("origin".into(), WireValue::Text(origin.as_str().to_owned()));
                payload.insert(
                    "key_profile".into(),
                    WireValue::Text(key_profile.wire_name().into()),
                );
                payload.insert(
                    "algorithm".into(),
                    WireValue::Text(algorithm.wire_name().into()),
                );
                payload.insert("digest".into(), WireValue::Bytes(digest.clone()));
                if let Self::WebEidAuthenticate {
                    certificate_fingerprint,
                    nonce_hash,
                    ..
                } = self
                {
                    payload.insert(
                        "certificate_fingerprint".into(),
                        WireValue::Bytes(certificate_fingerprint.as_bytes().to_vec()),
                    );
                    payload.insert("nonce_hash".into(), WireValue::Bytes(nonce_hash.clone()));
                }
            }
            Self::SignDocument {
                document_name,
                contained_files,
                key_profile,
                algorithm,
                digest,
            } => {
                context.insert(
                    "document_name".into(),
                    WireValue::Text(document_name.as_str().to_owned()),
                );
                if let Some(files) = contained_files {
                    context.insert(
                        "contained_files".into(),
                        WireValue::Array(
                            files.names().iter().cloned().map(WireValue::Text).collect(),
                        ),
                    );
                }
                payload.insert(
                    "key_profile".into(),
                    WireValue::Text(key_profile.wire_name().into()),
                );
                payload.insert(
                    "algorithm".into(),
                    WireValue::Text(algorithm.wire_name().into()),
                );
                payload.insert("digest".into(), WireValue::Bytes(digest.clone()));
            }
            Self::BatchSignDocuments {
                document_names,
                key_profile,
                algorithm,
                digests,
            } => {
                context.insert(
                    "document_names".into(),
                    WireValue::Array(
                        document_names
                            .iter()
                            .map(|name| WireValue::Text(name.as_str().to_owned()))
                            .collect(),
                    ),
                );
                payload.insert(
                    "key_profile".into(),
                    WireValue::Text(key_profile.wire_name().into()),
                );
                payload.insert(
                    "algorithm".into(),
                    WireValue::Text(algorithm.wire_name().into()),
                );
                payload.insert(
                    "digests".into(),
                    WireValue::Array(digests.iter().cloned().map(WireValue::Bytes).collect()),
                );
            }
        }
        (self.action_name(), context, payload)
    }

    pub(super) fn from_wire_parts(
        action: &str,
        mut context: BTreeMap<String, WireValue>,
        mut payload: BTreeMap<String, WireValue>,
    ) -> Result<Self, CardOperationError> {
        let operation = match action {
            "inspect_card" => Self::InspectCard,
            "read_identity" => Self::ReadIdentity,
            "read_travel_document" => {
                Self::ReadTravelDocument(crate::TravelRequest::parse(&mut payload)?)
            }
            "read_certificate" => Self::ReadCertificate {
                kind: CertificateKind::parse(&take_text(&mut payload, "kind")?)?,
            },
            "browser_authenticate" => Self::BrowserAuthenticate {
                origin: DisplayText::reconstruct(take_text(&mut context, "origin")?)
                    .map_err(|_| CardOperationError::InvalidDisplayContext)?,
                key_profile: CardKeyProfile::parse(&take_text(&mut payload, "key_profile")?)?,
                algorithm: SignatureAlgorithm::parse(&take_text(&mut payload, "algorithm")?)?,
                digest: take_bytes(&mut payload, "digest")?,
            },
            "web_eid_authenticate" => Self::WebEidAuthenticate {
                certificate_fingerprint: CertificateFingerprint::from_array(
                    take_bytes(&mut payload, "certificate_fingerprint")?
                        .try_into()
                        .map_err(|_| CardOperationError::InvalidField("certificate_fingerprint"))?,
                ),
                nonce_hash: take_bytes(&mut payload, "nonce_hash")?,
                origin: DisplayText::reconstruct(take_text(&mut context, "origin")?)
                    .map_err(|_| CardOperationError::InvalidDisplayContext)?,
                key_profile: CardKeyProfile::parse(&take_text(&mut payload, "key_profile")?)?,
                algorithm: SignatureAlgorithm::parse(&take_text(&mut payload, "algorithm")?)?,
                digest: take_bytes(&mut payload, "digest")?,
            },
            "scs_sign" => Self::ScsSign(super::ScsRequest::parse(&mut context, &mut payload)?),
            "sign_document" => Self::SignDocument {
                document_name: DisplayText::reconstruct(take_text(&mut context, "document_name")?)
                    .map_err(|_| CardOperationError::InvalidDisplayContext)?,
                contained_files: take_optional_text_array(&mut context, "contained_files")?
                    .map(ContainedFiles::reconstruct)
                    .transpose()?,
                key_profile: CardKeyProfile::parse(&take_text(&mut payload, "key_profile")?)?,
                algorithm: SignatureAlgorithm::parse(&take_text(&mut payload, "algorithm")?)?,
                digest: take_bytes(&mut payload, "digest")?,
            },
            "batch_sign_documents" => Self::BatchSignDocuments {
                document_names: take_text_array(&mut context, "document_names")?
                    .into_iter()
                    .map(|name| {
                        DisplayText::reconstruct(name)
                            .map_err(|_| CardOperationError::InvalidDisplayContext)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                key_profile: CardKeyProfile::parse(&take_text(&mut payload, "key_profile")?)?,
                algorithm: SignatureAlgorithm::parse(&take_text(&mut payload, "algorithm")?)?,
                digests: take_array(&mut payload, "digests")?
                    .into_iter()
                    .map(|value| match value {
                        WireValue::Bytes(digest) => Ok(digest),
                        _ => Err(CardOperationError::InvalidField("digests")),
                    })
                    .collect::<Result<_, _>>()?,
            },
            _ => return Err(CardOperationError::UnknownAction),
        };
        if !context.is_empty() || !payload.is_empty() {
            return Err(CardOperationError::UnexpectedField);
        }
        operation.validate()?;
        Ok(operation)
    }
}

/// Check that the completed result of a batch of `count` signatures of
/// `key_profile` travels in one frame (section 7.2 item 4): the largest
/// `operation.result` envelope such a batch can produce is built and
/// encoded against the single-frame limit.
///
/// # Errors
/// [`CardOperationError::BatchTooLarge`] when that envelope exceeds one
/// frame; any other encoding failure as itself.
fn ensure_batch_result_fits_one_frame(
    count: usize,
    key_profile: CardKeyProfile,
) -> Result<(), CardOperationError> {
    let signature = vec![u8::MIN; key_profile.signature_size()];
    let result = CardOperationResult::Signatures(vec![signature; count]);
    let body = OperationResultMessage::completed(
        OperationId::from_array([u8::MIN; OPERATION_ID_SIZE]),
        &result,
    )
    .to_wire_body()?;
    let envelope = Envelope::reconstruct(
        MessageType::OperationResult,
        SessionId::from_array([u8::MIN; SESSION_ID_SIZE]),
        u64::MAX,
        body,
    )
    .map_err(CardOperationError::Wire)?;
    match envelope.encode() {
        Ok(_) => Ok(()),
        Err(WireError::OversizedPlaintext { .. }) => Err(CardOperationError::BatchTooLarge),
        Err(error) => Err(CardOperationError::Wire(error)),
    }
}
