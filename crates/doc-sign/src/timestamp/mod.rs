// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! RFC 3161 timestamps: turning a claimed time into an attested one.
//!
//! A signature carries the time its maker says it was made. Nothing in
//! the card, the certificate or the signature proves that claim -- the
//! clock it came from is the signer's, and a signer who can set their
//! own clock can date a signature whenever they like.
//!
//! A timestamp replaces the claim with someone else's assertion. A
//! Time Stamp Authority signs "this digest existed at this time", and
//! because the digest is over the signature, the signature must have
//! existed by then. That is what raises a baseline signature from level
//! B to level T.
//!
//! # Why it matters after the certificate expires
//!
//! Without a timestamp a signature is only checkable while the signing
//! certificate is valid. Afterwards a verifier cannot tell a signature
//! made in good time from one made after the key was revoked, and has
//! to treat both the same. With one, the verifier has a trusted time to
//! evaluate the certificate against, and the signature keeps its
//! meaning past the certificate's expiry.
//!
//! # What is checked, and what is not
//!
//! [`verified_token`] (and the [`token`] wrapper over it) checks
//! that the token answers *this* request: that its
//! `messageImprint` is the digest that was sent, and that the nonce
//! comes back unchanged. [`verify_token`] checks a token found in a
//! document, whose own `TSTInfo` names the imprint algorithm. Both
//! verify the token's CMS signature
//! with the one embedded TSA certificate selected by CMS
//! `SignerIdentifier` and the signed ESS certificate hash. The
//! certificate must be an end entity whose sole critical Extended Key
//! Usage is `id-kp-timeStamping`, with compatible Key Usage, and it must
//! be valid at the token's `genTime`. Transport security remains useful
//! defence in depth, but none of these checks relies on it.
//!
//! What is not checked in this core parser is the dynamic trust path:
//! whether the authenticated TSA certificate chains to an anchor the
//! caller trusts for timestamping. [`verified_token`] returns the
//! signer certificate and `genTime` so the client can apply its own
//! authority trust decision without weakening the cryptographic checks
//! performed here.
//!
//! # Conformance
//!
//! - RFC 3161: `TimeStampReq`, `TimeStampResp`, `PKIStatusInfo`.
//! - `ETSI EN 319 122-1` / `EN 319 142-1`: the token travels as the
//!   unsigned attribute `id-aa-signatureTimeStampToken`, over the
//!   signature value.

mod asn1;
mod ess;
mod extensions;
mod protocol;
mod signer;
mod tst_info;

use crate::validation::ValidationMaterial;
use refineid_cms::x509::{DateTime, OwnedCert};

pub(crate) use ess::verify_signing_certificate_attribute;
pub use protocol::{claimed_generation_time, request, token, verified_token, verify_token};
pub(crate) use signer::select_signer_certificate;

#[cfg(test)]
use asn1::{
    BER_FALSE, DER_TRUE, TAG_BOOLEAN, TAG_CONTEXT_0_CONSTRUCTED, TAG_OCTET_STRING, TAG_SEQUENCE,
    positive_integer,
};
#[cfg(test)]
use extensions::{
    parse_basic_constraints, parse_extensions, parse_subject_alt_names, parse_timestamp_extensions,
};
#[cfg(test)]
use signer::{tsa_certificate_is_usable, tsa_name_matches_certificate};
#[cfg(test)]
use tst_info::parse_tst_info;

/// What can go wrong between asking for a timestamp and having one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampError {
    /// The response is not a well-formed `TimeStampResp`.
    Malformed(&'static str),
    /// The TSA refused. Carries the `PKIStatus` it returned.
    Rejected {
        /// `PKIStatus` from RFC 3161 sec.2.4.2: 2 rejection,
        /// 3 waiting, 4 revocation warning, 5 revocationNotification.
        status: u64,
    },
    /// The status said granted but no token came with it.
    NoToken,
    /// The token attests a digest other than the one requested. Over
    /// plain HTTP, this is what a substituted answer looks like.
    ImprintMismatch,
    /// The nonce did not come back, or came back changed: the answer
    /// belongs to some other request.
    NonceMismatch,
    /// The token's CMS signature did not verify under any embedded
    /// certificate.
    TokenSignatureInvalid,
    /// No embedded certificate matched the CMS `SignerIdentifier`.
    NoMatchingTsaCertificate,
    /// More than one distinct embedded certificate matched the CMS
    /// `SignerIdentifier`.
    AmbiguousTsaCertificate,
    /// The signed ESS certificate-binding attribute was absent,
    /// ambiguous, malformed, or did not identify the selected signer.
    SigningCertificateAttributeInvalid,
    /// `TSTInfo.tsa`, when present, did not exactly identify the CMS signer.
    TsaNameMismatch,
    /// The token did not carry an embedded TSA certificate that is valid
    /// for timestamp signing at `genTime`.
    NoUsableTsaCertificate,
}

impl core::fmt::Display for TimestampError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Malformed(what) => write!(f, "malformed timestamp response: {what}"),
            Self::Rejected { status } => {
                write!(f, "the timestamp authority refused (PKIStatus {status})")
            }
            Self::NoToken => f.write_str("the timestamp authority granted but sent no token"),
            Self::ImprintMismatch => {
                f.write_str("the token attests a digest other than the one requested")
            }
            Self::NonceMismatch => f.write_str("the token does not echo the nonce sent"),
            Self::TokenSignatureInvalid => f.write_str("the token's CMS signature does not verify"),
            Self::NoMatchingTsaCertificate => {
                f.write_str("the token has no certificate matching its signer identifier")
            }
            Self::AmbiguousTsaCertificate => {
                f.write_str("the token has multiple certificates matching its signer identifier")
            }
            Self::SigningCertificateAttributeInvalid => f.write_str(
                "the token's signed ESS certificate binding is absent, malformed, or mismatched",
            ),
            Self::TsaNameMismatch => {
                f.write_str("the token's TSTInfo tsa name does not identify its signer")
            }
            Self::NoUsableTsaCertificate => {
                f.write_str("the token has no embedded TSA certificate valid for timestamp signing")
            }
        }
    }
}

impl core::error::Error for TimestampError {}

/// A cryptographically verified RFC 3161 token and its authenticated
/// signer metadata.
///
/// The CMS signature, signer identifier, ESS certificate binding, TSA
/// certificate profile, and certificate validity at `generated_at` have
/// all been checked. This does not prove that the signer chains to a
/// caller-approved trust anchor or is authorised by a trusted list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTimestampToken {
    /// Original `TimeStampToken` CMS `ContentInfo` DER, in transit to
    /// the unsigned attribute it is embedded as.
    token: Vec<u8>,
    /// The certificate that authenticated the token.
    signer_certificate: OwnedCert,
    /// Every distinct, parseable X.509 certificate embedded in the CMS
    /// `SignedData`, in encoded order. This includes the signer certificate;
    /// byte-identical duplicates are removed. Trust-path validation remains
    /// the caller's responsibility.
    embedded_certificates: Vec<OwnedCert>,
    /// The CRLs and `id-ri-ocsp-response` entries of the token's
    /// `SignedData.crls`, for the caller's path judgement.
    embedded_revocation: ValidationMaterial,
    /// Authenticated `TSTInfo.genTime`.
    generated_at: DateTime,
}

impl VerifiedTimestampToken {
    /// The CRLs and OCSP responses the token's `SignedData.crls`
    /// carries (RFC 5652 sec.10.2.1, RFC 5940), unverified: evidence
    /// for the caller judging the authority's path.
    #[must_use]
    pub const fn embedded_revocation(&self) -> &ValidationMaterial {
        &self.embedded_revocation
    }

    /// The `TimeStampToken` `ContentInfo` DER, in transit to the
    /// unsigned attribute it is embedded as.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The certificate that authenticated the token.
    #[must_use]
    pub const fn signer_certificate(&self) -> &OwnedCert {
        &self.signer_certificate
    }

    /// Every distinct, parseable certificate the token embeds, the
    /// signer's included, in encoded order.
    #[must_use]
    pub fn embedded_certificates(&self) -> &[OwnedCert] {
        &self.embedded_certificates
    }

    /// Authenticated `TSTInfo.genTime`.
    #[must_use]
    pub const fn generated_at(&self) -> DateTime {
        self.generated_at
    }

    /// A token assembled from its parts without verification, for
    /// tests of the code that consumes verified tokens; compiled for
    /// this crate's tests and behind the `testkit` feature.
    #[cfg(any(test, feature = "testkit"))]
    #[must_use]
    pub fn from_parts_for_test(
        token: Vec<u8>,
        signer_certificate: OwnedCert,
        embedded_certificates: Vec<OwnedCert>,
        generated_at: DateTime,
    ) -> Self {
        Self {
            token,
            signer_certificate,
            embedded_certificates,
            embedded_revocation: ValidationMaterial::default(),
            generated_at,
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod verify_token_tests;
