// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The signing seam behind the SCS protocol surface.
//!
//! The dispatcher and the transaction flow are pure protocol logic;
//! everything that touches a card -- certificates, key algorithms, the
//! PIN-gated sign itself -- crosses this seam. The production backend
//! drives a card session; tests supply canned material so the whole
//! protocol surface is exercised without hardware.

use refineid_cms::{
    VerifiedSignature,
    x509::{MessageSignatureAlgorithm, OwnedCert, SignedMessage, UnvalidatedSignature},
};
use refineid_digest::{Digest, HashAlg};

use crate::purpose::SignPurpose;
use crate::values;

/// The kind of signing operation being performed.
///
/// Backends use this together with [`SignRequest::effective_digest`] to
/// present meaningful consent information to the user before prompting
/// for a PIN (DVV SCS specification v1.3 sec.2.1, 2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOperation {
    /// A `/begin` handshake response JWT signed by the service.
    BeginHandshake,
    /// An authentication challenge (`origin;nonce;serverKey`).
    AuthenticationChallenge,
    /// A raw document or payload signature.
    Document,
    /// A CMS/PAdES signature where the card signs DER `SignedAttributes`
    /// containing the document's digest.
    CmsPades,
}

/// One signature the SCS has been asked to produce.
///
/// The payload, the key that signs it, and the origin that asked are
/// bound together because the end user has to be told all three before
/// a PIN is asked for: which site wants a signature, and what it is
/// about to sign (DVV SCS specification v1.3 sec.2.1). Carrying the
/// origin here rather than passing it alongside keeps the two from
/// being confused at a call site that signs a derived payload.
pub struct SignRequest<'a> {
    pub(crate) purpose: SignPurpose,
    pub(crate) message: SignedMessage<'a>,
    pub(crate) origin: Option<&'a str>,
    pub(crate) operation: SignOperation,
    pub(crate) digest: Consent,
    pub(crate) leaf: &'a OwnedCert,
    pub(crate) algorithm: MessageSignatureAlgorithm,
}

pub(crate) enum Consent {
    Message(HashAlg),
    Document(Digest),
}

/// A verified response borrowed from the exact outstanding request.
/// A backend cannot return a reply from another operation.
///
/// ```compile_fail
/// use refineid_scs::VerifiedReply;
/// fn save(reply: VerifiedReply<'_>) -> VerifiedReply<'static> { reply }
/// ```
pub struct VerifiedReply<'a> {
    request: &'a SignRequest<'a>,
    signature: VerifiedSignature,
}

impl VerifiedReply<'_> {
    pub(crate) fn finish(
        self,
        expected: &SignRequest<'_>,
    ) -> Result<VerifiedSignature, BackendFailure> {
        if core::ptr::eq(self.request, expected) {
            Ok(self.signature)
        } else {
            Err(BackendFailure::SigningUnavailable(
                "wrong signing request".into(),
            ))
        }
    }
}

impl<'a> SignRequest<'a> {
    /// Verify the card response at ingress against this request's key and message.
    ///
    /// # Errors
    /// Reject mismatched keys, messages, algorithms and unsupported formats.
    pub fn verify(
        &'a self,
        raw: UnvalidatedSignature<'_>,
    ) -> Result<VerifiedReply<'a>, BackendFailure> {
        let signature = VerifiedSignature::verify(self.leaf, self.algorithm, self.message, raw)
            .map_err(|_| {
                BackendFailure::SigningUnavailable(
                    "signature does not match the selected certificate and message".into(),
                )
            })?;
        Ok(VerifiedReply {
            request: self,
            signature,
        })
    }

    /// Key role selected by the protocol.
    #[must_use]
    pub const fn purpose(&self) -> SignPurpose {
        self.purpose
    }
    /// The selected certificate. Check it against the live key in the transaction.
    #[must_use]
    pub const fn expected_leaf(&self) -> &'a OwnedCert {
        self.leaf
    }
    /// The site to show to the cardholder.
    #[must_use]
    pub const fn origin(&self) -> Option<&'a str> {
        self.origin
    }
    /// Operation shown in the consent dialog.
    #[must_use]
    pub const fn operation(&self) -> SignOperation {
        self.operation
    }
    /// Exact input sent to the signer, including CMS attributes when applicable.
    #[must_use]
    pub const fn message(&self) -> SignedMessage<'a> {
        self.message
    }
    /// Hash to apply to the signing input.
    #[must_use]
    pub const fn hash(&self) -> HashAlg {
        match self.digest {
            Consent::Message(hash) => hash,
            Consent::Document(digest) => digest.alg(),
        }
    }
    /// Document digest shown for consent. CMS attributes are signed separately.
    #[must_use]
    pub fn effective_digest(&self) -> Digest {
        match self.digest {
            Consent::Document(digest) => digest,
            Consent::Message(hash) => hash.digest(self.message.as_bytes()),
        }
    }
}

/// Why the signing backend refused an SCS sign.
///
/// The protocol maps these to the specification's reason codes: a
/// credential refusal answers 401, everything else 500 (DVV SCS
/// specification v1.3 sec.2.6.3). The text rides in `reasonText` and
/// never carries a credential or a serial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendFailure {
    /// The credential was refused, missing, or not entered.
    CredentialRefused(String),
    /// The card, reader, or sign chain failed.
    SigningUnavailable(String),
}

impl BackendFailure {
    /// The specification reason code for this failure.
    pub(crate) fn reason_code(&self) -> u16 {
        match self {
            Self::CredentialRefused(_) => values::REASON_UNAUTHORIZED,
            Self::SigningUnavailable(_) => values::REASON_INTERNAL_ERROR,
        }
    }

    /// The reason-text prefix plus detail for this failure.
    pub(crate) fn reason_text(&self) -> String {
        match self {
            Self::CredentialRefused(detail) => "Unauthorized: ".to_owned() + detail,
            Self::SigningUnavailable(detail) => "Internal Server Error: ".to_owned() + detail,
        }
    }
}

impl core::fmt::Display for BackendFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.reason_text())
    }
}

impl core::error::Error for BackendFailure {}

/// The signing seam behind the SCS protocol surface.
pub trait SigningBackend: Send + Sync {
    /// Return the parsed certificate chain for the selected role, leaf first.
    /// An empty chain means no certificate is available.
    fn certificate_chain(&self, purpose: SignPurpose) -> Vec<OwnedCert>;

    /// Sign `request` with the `purpose` key after hashing its data.
    ///
    /// Confirm the selected leaf in the card transaction before presenting
    /// a credential. Pass raw RSA or P-384 r || s to SignRequest::verify.
    fn sign<'a>(&self, request: &'a SignRequest<'a>) -> Result<VerifiedReply<'a>, BackendFailure>;
}

#[cfg(test)]
mod tests;
