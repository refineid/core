// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ASN.1 tag markers and error types for CMS `SignedData` parsing
//! and verification.

use refineid_ber::BerTag;

use crate::ecdsa::EcdsaError;
use crate::rsa::RsaVerifyError;
use crate::x509::X509Error;

/// `[0] EXPLICIT` (the constructed context-class tag, number 0).
///
/// The CMS context-specific wrapper used in
/// `ContentInfo.content`, `SignedData.certificates`, and
/// `SignerInfo.signedAttrs` (RFC 5652 §3 / §5). The byte is
/// the same in all three contexts; the parent structure
/// decides the semantic.
#[derive(Debug, Clone, Copy)]
pub struct Asn1ContentExplicit0;
impl BerTag for Asn1ContentExplicit0 {
    const TAG: u16 = 0xA0;
}

/// `[1] IMPLICIT` (the constructed context-class tag, number 1):
/// `SignedData.crls`, `SignerInfo.unsignedAttrs`, and the `other`
/// alternative of `RevocationInfoChoice` (RFC 5652 sec.10.2.1).
#[derive(Debug, Clone, Copy)]
pub struct Asn1ContentImplicit1;
impl BerTag for Asn1ContentImplicit1 {
    const TAG: u16 = 0xA1;
}

/// `SignerIdentifier.subjectKeyIdentifier [0] IMPLICIT OCTET STRING`.
#[derive(Debug, Clone, Copy)]
pub(super) struct SignerSubjectKeyIdentifier;
impl BerTag for SignerSubjectKeyIdentifier {
    const TAG: u16 = 0x80;
}

/// ASN.1 universal `NULL` (X.690 sec.8.8), the only parameter form an
/// RSA `AlgorithmIdentifier` may carry.
#[derive(Debug, Clone, Copy)]
pub(super) struct Asn1Null;
impl BerTag for Asn1Null {
    const TAG: u16 = 0x05;
}

/// Error returned from the CMS parser / verifier.
///
/// Variant sizes differ deliberately: `UnexpectedStructure` carries
/// a 16-byte `&'static str` fat pointer while the other payload
/// variants stay near pointer size. Boxing the static-str pointer
/// would add an indirection without meaningfully shrinking the
/// type's stack footprint, and the message-naming-the-shape pattern
/// is consistent with `X509Error` / `EmrtdError` elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsError {
    /// BER / TLV decode failure during structural parse.
    Ber(refineid_ber::BerError),
    /// Structural shape mismatch (wrong tag, wrong nesting,
    /// missing required field). Tier 0 `&'static str` from a
    /// fixed compile-time set naming the unexpected sub-shape.
    UnexpectedStructure(&'static str),
    /// `digestAlgorithm` OID didn't match the SHA-2 variants
    /// refineid supports ([`super::HashAlgorithm`]).
    UnsupportedDigestAlgorithm,
    /// `signatureAlgorithm` OID didn't match the RSA / ECDSA
    /// variants refineid supports.
    UnsupportedSignatureAlgorithm,
    /// The signature algorithm names a hash other than the
    /// signerInfo's `digestAlgorithm`.
    AlgorithmMismatch,
    /// An `AlgorithmIdentifier` carries parameters its algorithm does
    /// not define: anything but NULL or absent for SHA-2 and RSA,
    /// anything at all for ECDSA.
    AlgorithmParameters,
    /// The `messageDigest` attribute's length is not the digest
    /// algorithm's output length.
    MessageDigestLength,
    /// The `SignedData` is detached -- it carries no `eContent` --
    /// where the operation needs the content attached.
    DetachedContent,
    /// The `SignedData` carries `eContent` where the caller supplies
    /// the content as detached.
    AttachedContent,
    /// Signer cert exists but its SPKI didn't parse into a
    /// supported RSA key or P-256 / P-384 EC key.
    BadSignerKey,
    /// The signer's key is RSA where the scheme is ECDSA, or EC where
    /// the scheme is RSA.
    SignatureKeyMismatch,
    /// The signature value does not have the shape the key fixes: an
    /// RSA value of another length than the modulus, or an ECDSA
    /// value that is not one canonical DER pair within the curve
    /// order.
    SignatureShape,
    /// `messageDigest` signed attribute didn't equal
    /// `Hash(eContent)`. Signature wasn't verified after this
    /// check failed (one of two PA preconditions per RFC 5652).
    SignerHashMismatch,
    /// RSA signature verification (against the signer's
    /// PKCS#1 v1.5 key) failed.
    Rsa(RsaVerifyError),
    /// ECDSA signature verification (against the signer's
    /// SEC1 uncompressed point) failed.
    Ecdsa(EcdsaError),
}

impl From<refineid_ber::BerError> for CmsError {
    fn from(e: refineid_ber::BerError) -> Self {
        Self::Ber(e)
    }
}

impl From<X509Error> for CmsError {
    fn from(_e: X509Error) -> Self {
        Self::UnexpectedStructure("x509 sub-parse failed")
    }
}

impl core::fmt::Display for CmsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ber(e) => write!(f, "CMS BER: {e}"),
            Self::UnexpectedStructure(s) => write!(f, "CMS: {s}"),
            Self::UnsupportedDigestAlgorithm => write!(f, "CMS: unsupported digest algorithm"),
            Self::UnsupportedSignatureAlgorithm => {
                write!(f, "CMS: unsupported signature algorithm")
            }
            Self::AlgorithmMismatch => {
                write!(
                    f,
                    "CMS: signature algorithm hash differs from digestAlgorithm"
                )
            }
            Self::AlgorithmParameters => {
                write!(f, "CMS: AlgorithmIdentifier parameters not allowed")
            }
            Self::MessageDigestLength => {
                write!(
                    f,
                    "CMS: messageDigest length differs from the digest length"
                )
            }
            Self::DetachedContent => write!(f, "CMS: detached SignedData carries no eContent"),
            Self::AttachedContent => {
                write!(f, "CMS: SignedData carries eContent, not detached content")
            }
            Self::BadSignerKey => write!(f, "CMS: signer key is not a supported RSA or EC key"),
            Self::SignatureKeyMismatch => {
                write!(f, "CMS: signature scheme does not fit the signer key")
            }
            Self::SignatureShape => write!(f, "CMS: signature value does not fit the signer key"),
            Self::SignerHashMismatch => write!(f, "CMS: messageDigest attr != hash(eContent)"),
            Self::Rsa(e) => write!(f, "CMS: RSA verify: {e}"),
            Self::Ecdsa(e) => write!(f, "CMS: ECDSA verify: {e}"),
        }
    }
}

impl core::error::Error for CmsError {}
