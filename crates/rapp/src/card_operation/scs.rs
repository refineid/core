// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Signature Creation Service requests (RAPP §9.5).

use base64ct::{Base64UrlUnpadded, Encoding as _};
use core::fmt;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::BTreeMap;

use super::{
    CardKeyProfile, CardOperationError as Error, CertificateKind, SignatureAlgorithm,
    request::{take_bytes, take_text},
    web_eid::valid_web_origin,
};
use crate::{CertificateFingerprint, DisplayText, OperationId, WireValue};

type Body = BTreeMap<String, WireValue>;
/// RAPP §9.5 challenge nonce in printable ASCII octets.
const NONCE_BYTES: core::ops::RangeInclusive<usize> = 64..=1_024;
/// RAPP §9.5 per-field bound on begin evidence.
const JWS_MAX_BYTES: usize = 16_384;
/// RFC 7515 §7.1 compact serialization.
const SERVICE_SEGMENTS: usize = 3;
/// RFC 7515 §2 JWS Signing Input.
const INPUT_SEGMENTS: usize = 2;

/// Evidence specific to one direct SCS operation or one phase of a transaction.
#[derive(Clone, Eq, PartialEq)]
pub enum ScsForm {
    /// Direct authentication over the reported origin and nonce.
    Challenge {
        /// Challenge suffix after the semicolon.
        nonce: Vec<u8>,
    },
    /// Direct qualified signature over the supplied document digest.
    Document,
    /// Handshake signature under the selected role.
    Begin {
        /// Compact service JWS to verify on the custodian.
        service_request: Vec<u8>,
        /// Exact response JWS signing input.
        signing_input: Vec<u8>,
    },
    /// Authentication bound to the server key from a verified begin.
    ExecuteChallenge {
        /// Operation identifier of that begin on this session.
        agreement: OperationId,
        /// Challenge nonce before appending the server key.
        nonce: Vec<u8>,
    },
    /// Qualified document signature in an established transaction.
    ExecuteDocument {
        /// Operation identifier of the verified begin on this session.
        agreement: OperationId,
    },
    /// Qualified signature over CMS signed attributes.
    ExecuteCms {
        /// Operation identifier of the verified begin on this session.
        agreement: OperationId,
        /// Digest of the document represented in those attributes.
        document_digest: Vec<u8>,
    },
}

/// Public SCS parameters before checking the form, role and evidence together.
#[derive(Clone, Eq, PartialEq)]
pub struct UnvalidatedScsRequest {
    /// Requester-reported browser origin.
    pub origin: DisplayText,
    /// Role of the selected certificate.
    pub kind: CertificateKind,
    /// Key in the selected certificate.
    pub key_profile: CardKeyProfile,
    /// Exact signature scheme and hash.
    pub algorithm: SignatureAlgorithm,
    /// Authentication leaf of the selected document offer.
    pub authentication_fingerprint: CertificateFingerprint,
    /// Leaf for the requested role on the same document.
    pub certificate_fingerprint: CertificateFingerprint,
    /// Digest for the actual signature command.
    pub digest: Vec<u8>,
    /// Direct operation or transaction evidence.
    pub form: ScsForm,
}

/// Wire-validated SCS request. The custodian must still verify the live
/// selection, JWS, single-use agreement and CMS semantics as applicable
/// before requesting fresh consent (§9.5).
#[derive(Clone, Eq, PartialEq)]
pub struct ScsRequest(Box<UnvalidatedScsRequest>);

impl fmt::Debug for ScsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScsRequest([redacted])")
    }
}

impl ScsRequest {
    /// RAPP §9.5 agreement lifetime from begin admission on the local clock.
    pub(super) const AGREEMENT_LIFETIME_MS: u64 = 60_000;

    /// Check the same §9.5 constraints for a local or received request.
    ///
    /// # Errors
    /// Rejects inconsistent role, leaf, origin, algorithm, digest or evidence.
    pub fn reconstruct(fields: UnvalidatedScsRequest) -> Result<Self, Error> {
        if !valid_web_origin(fields.origin.as_str()) {
            return Err(Error::InvalidDisplayContext);
        }
        let authentication = fields.kind == CertificateKind::Authentication;
        if fields
            .authentication_fingerprint
            .as_bytes()
            .iter()
            .all(|&b| b == 0)
        {
            return Err(Error::InvalidField("authentication_fingerprint"));
        }
        if fields
            .certificate_fingerprint
            .as_bytes()
            .iter()
            .all(|&b| b == 0)
            || (fields.authentication_fingerprint == fields.certificate_fingerprint)
                != authentication
        {
            return Err(Error::InvalidField("certificate_fingerprint"));
        }
        fields
            .algorithm
            .validate_digest(fields.key_profile, &fields.digest)?;
        match fields.algorithm {
            SignatureAlgorithm::EcdsaSha256 | SignatureAlgorithm::RsaPkcs1Sha256 => {
                fields.validate_form::<Sha256>()?;
            }
            SignatureAlgorithm::EcdsaSha384 | SignatureAlgorithm::RsaPkcs1Sha384 => {
                fields.validate_form::<Sha384>()?;
            }
            SignatureAlgorithm::EcdsaSha512 | SignatureAlgorithm::RsaPkcs1Sha512 => {
                fields.validate_form::<Sha512>()?;
            }
            SignatureAlgorithm::EcdsaSha224 | SignatureAlgorithm::RsaPssSha256 => {
                return Err(Error::KeyAlgorithmMismatch);
            }
        }
        Ok(Self(Box::new(fields)))
    }

    /// Parameters checked together at reconstruction.
    #[must_use]
    pub const fn fields(&self) -> &UnvalidatedScsRequest {
        &self.0
    }

    pub(super) const fn agreement(&self) -> Option<OperationId> {
        match self.fields().form {
            ScsForm::ExecuteChallenge { agreement, .. }
            | ScsForm::ExecuteDocument { agreement }
            | ScsForm::ExecuteCms { agreement, .. } => Some(agreement),
            _ => None,
        }
    }

    pub(super) fn parse(context: &mut Body, payload: &mut Body) -> Result<Self, Error> {
        let agreement = |body: &mut Body| {
            OperationId::reconstruct(&take_bytes(body, "agreement")?)
                .map_err(|_| Error::InvalidField("agreement"))
        };
        let form = match take_text(payload, "form")?.as_str() {
            "challenge" => ScsForm::Challenge {
                nonce: take_bytes(payload, "nonce")?,
            },
            "document" => ScsForm::Document,
            "begin" => ScsForm::Begin {
                service_request: take_bytes(payload, "service_request")?,
                signing_input: take_bytes(payload, "signing_input")?,
            },
            "execute_challenge" => ScsForm::ExecuteChallenge {
                agreement: agreement(payload)?,
                nonce: take_bytes(payload, "nonce")?,
            },
            "execute_document" => ScsForm::ExecuteDocument {
                agreement: agreement(payload)?,
            },
            "execute_cms" => ScsForm::ExecuteCms {
                agreement: agreement(payload)?,
                document_digest: take_bytes(payload, "document_digest")?,
            },
            _ => return Err(Error::InvalidField("form")),
        };
        let mut fingerprint = |name| {
            CertificateFingerprint::reconstruct(&take_bytes(payload, name)?)
                .map_err(|_| Error::InvalidField(name))
        };
        Self::reconstruct(UnvalidatedScsRequest {
            form,
            authentication_fingerprint: fingerprint("authentication_fingerprint")?,
            certificate_fingerprint: fingerprint("certificate_fingerprint")?,
            origin: DisplayText::reconstruct(take_text(context, "origin")?)
                .map_err(|_| Error::InvalidDisplayContext)?,
            kind: CertificateKind::parse(&take_text(payload, "kind")?)?,
            key_profile: CardKeyProfile::parse(&take_text(payload, "key_profile")?)?,
            algorithm: SignatureAlgorithm::parse(&take_text(payload, "algorithm")?)?,
            digest: take_bytes(payload, "digest")?,
        })
    }

    pub(super) fn payload(&self) -> Body {
        let fields = self.fields();
        let mut body = Body::from([
            (
                "kind".into(),
                WireValue::Text(fields.kind.wire_name().into()),
            ),
            (
                "key_profile".into(),
                WireValue::Text(fields.key_profile.wire_name().into()),
            ),
            (
                "algorithm".into(),
                WireValue::Text(fields.algorithm.wire_name().into()),
            ),
            (
                "authentication_fingerprint".into(),
                WireValue::Bytes(fields.authentication_fingerprint.as_bytes().to_vec()),
            ),
            (
                "certificate_fingerprint".into(),
                WireValue::Bytes(fields.certificate_fingerprint.as_bytes().to_vec()),
            ),
            ("digest".into(), WireValue::Bytes(fields.digest.clone())),
        ]);
        let form = match &fields.form {
            ScsForm::Challenge { nonce } => {
                body.insert("nonce".into(), WireValue::Bytes(nonce.clone()));
                "challenge"
            }
            ScsForm::Document => "document",
            ScsForm::Begin {
                service_request,
                signing_input,
            } => {
                body.insert(
                    "service_request".into(),
                    WireValue::Bytes(service_request.clone()),
                );
                body.insert(
                    "signing_input".into(),
                    WireValue::Bytes(signing_input.clone()),
                );
                "begin"
            }
            ScsForm::ExecuteChallenge { agreement, nonce } => {
                body.insert(
                    "agreement".into(),
                    WireValue::Bytes(agreement.as_bytes().to_vec()),
                );
                body.insert("nonce".into(), WireValue::Bytes(nonce.clone()));
                "execute_challenge"
            }
            ScsForm::ExecuteDocument { agreement } => {
                body.insert(
                    "agreement".into(),
                    WireValue::Bytes(agreement.as_bytes().to_vec()),
                );
                "execute_document"
            }
            ScsForm::ExecuteCms {
                agreement,
                document_digest,
            } => {
                body.insert(
                    "agreement".into(),
                    WireValue::Bytes(agreement.as_bytes().to_vec()),
                );
                body.insert(
                    "document_digest".into(),
                    WireValue::Bytes(document_digest.clone()),
                );
                "execute_cms"
            }
        };
        body.insert("form".into(), WireValue::Text(form.into()));
        body
    }
}

impl UnvalidatedScsRequest {
    fn validate_form<H: Digest>(&self) -> Result<(), Error> {
        match (&self.form, self.kind) {
            (
                ScsForm::Challenge { nonce } | ScsForm::ExecuteChallenge { nonce, .. },
                CertificateKind::Authentication,
            ) => {
                if !NONCE_BYTES.contains(&nonce.len())
                    || !nonce
                        .iter()
                        .all(|&b| (b' '..=b'~').contains(&b) && b != b';')
                {
                    return Err(Error::InvalidField("nonce"));
                }
                if matches!(self.form, ScsForm::Challenge { .. }) {
                    let digest = H::new()
                        .chain_update(self.origin.as_str())
                        .chain_update(b";")
                        .chain_update(nonce)
                        .finalize();
                    if self.digest != digest.as_slice() {
                        return Err(Error::InvalidField("digest"));
                    }
                }
            }
            (
                ScsForm::Begin {
                    service_request,
                    signing_input,
                },
                _,
            ) => {
                let expected = match self.key_profile {
                    CardKeyProfile::EcdsaP256 => SignatureAlgorithm::EcdsaSha256,
                    CardKeyProfile::EcdsaP384 => SignatureAlgorithm::EcdsaSha384,
                    CardKeyProfile::Rsa2048 | CardKeyProfile::Rsa3072 => {
                        SignatureAlgorithm::RsaPkcs1Sha256
                    }
                };
                if self.algorithm != expected {
                    return Err(Error::KeyAlgorithmMismatch);
                }
                if !compact(service_request, SERVICE_SEGMENTS) {
                    return Err(Error::InvalidField("service_request"));
                }
                if !compact(signing_input, INPUT_SEGMENTS) {
                    return Err(Error::InvalidField("signing_input"));
                }
                if self.digest != H::digest(signing_input).as_slice() {
                    return Err(Error::InvalidField("digest"));
                }
            }
            (
                ScsForm::ExecuteCms {
                    document_digest, ..
                },
                CertificateKind::Signature,
            ) => {
                if document_digest.len() != self.digest.len() {
                    return Err(Error::WrongDigestLength);
                }
            }
            (ScsForm::Document | ScsForm::ExecuteDocument { .. }, CertificateKind::Signature) => {}
            _ => return Err(Error::InvalidField("kind")),
        }
        Ok(())
    }
}

fn compact(bytes: &[u8], segments: usize) -> bool {
    if bytes.len() > JWS_MAX_BYTES {
        return false;
    }
    let Ok(text) = core::str::from_utf8(bytes) else {
        return false;
    };
    let mut parts = text.split('.');
    // RFC 7515 §2 and RFC 4648 §3.5 require canonical unpadded segments,
    // including zero unused bits. The signature covers the original ASCII.
    parts.clone().count() == segments
        && parts
            .all(|segment| !segment.is_empty() && Base64UrlUnpadded::decode_vec(segment).is_ok())
}
