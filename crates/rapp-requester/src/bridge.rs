// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bridge between the transport-agnostic `refineid-remote` signing seam and
//! `refineid-rapp` wire operations.
//!
//! Centralizing these conversions here prevents platform crates (`unix`,
//! `windows`) from duplicating the same match tables and ensures raw
//! `CKM_ECDSA` digest lengths are only mapped to RAPP v26.12.26's wire
//! algorithm names at the RAPP wire boundary, never earlier.

use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm};
use refineid_rapp::{CardKeyProfile, CardOperation, SignatureAlgorithm};
use refineid_remote::{
    DigestLength, DisplayText, RemoteKeyProfile, RemoteSignatureAlgorithm, RsaPkcs1Hash, Sha2Alg,
    SignatureRequest, SignatureScheme, UnvalidatedDigest,
};

/// RSA-2048 modulus length in bits.
const RSA_2048_BITS: usize = 2_048;

/// RSA-3072 modulus length in bits.
const RSA_3072_BITS: usize = 3_072;

/// NIST P-256 (secp256r1) subgroup order width in bytes (NIST SP 800-186 section 3.2.1.3).
const P256_ORDER_BYTES: usize = 32;

/// NIST P-384 (secp384r1) subgroup order width in bytes (NIST SP 800-186 section 3.2.1.4).
const P384_ORDER_BYTES: usize = 48;

/// Converts a `refineid-remote` key profile into its `refineid-rapp` wire
/// counterpart.
#[must_use]
pub const fn card_key_profile(profile: RemoteKeyProfile) -> CardKeyProfile {
    match profile {
        RemoteKeyProfile::EcdsaP256 => CardKeyProfile::EcdsaP256,
        RemoteKeyProfile::EcdsaP384 => CardKeyProfile::EcdsaP384,
        RemoteKeyProfile::Rsa2048 => CardKeyProfile::Rsa2048,
        RemoteKeyProfile::Rsa3072 => CardKeyProfile::Rsa3072,
    }
}

/// Converts a `refineid-remote` wire signature algorithm into its
/// `refineid-rapp` counterpart.
#[must_use]
pub const fn signature_algorithm(algorithm: RemoteSignatureAlgorithm) -> SignatureAlgorithm {
    match algorithm {
        RemoteSignatureAlgorithm::EcdsaSha224 => SignatureAlgorithm::EcdsaSha224,
        RemoteSignatureAlgorithm::EcdsaSha256 => SignatureAlgorithm::EcdsaSha256,
        RemoteSignatureAlgorithm::EcdsaSha384 => SignatureAlgorithm::EcdsaSha384,
        RemoteSignatureAlgorithm::EcdsaSha512 => SignatureAlgorithm::EcdsaSha512,
        RemoteSignatureAlgorithm::RsaPkcs1Sha256 => SignatureAlgorithm::RsaPkcs1Sha256,
        RemoteSignatureAlgorithm::RsaPkcs1Sha384 => SignatureAlgorithm::RsaPkcs1Sha384,
        RemoteSignatureAlgorithm::RsaPkcs1Sha512 => SignatureAlgorithm::RsaPkcs1Sha512,
        RemoteSignatureAlgorithm::RsaPssSha256 => SignatureAlgorithm::RsaPssSha256,
    }
}

/// Extracts the RAPP [`RemoteKeyProfile`] from a parsed X.509 certificate's
/// `SubjectPublicKeyInfo`, or `None` for unsupported keys.
#[must_use]
pub fn key_profile_of_certificate(cert: &OwnedCert) -> Option<RemoteKeyProfile> {
    match cert.view().spki.algorithm() {
        PublicKeyAlgorithm::Ec(EcCurve::Secp256r1) => Some(RemoteKeyProfile::EcdsaP256),
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => Some(RemoteKeyProfile::EcdsaP384),
        PublicKeyAlgorithm::Rsa {
            modulus_bits: RSA_2048_BITS,
        } => Some(RemoteKeyProfile::Rsa2048),
        PublicKeyAlgorithm::Rsa {
            modulus_bits: RSA_3072_BITS,
        } => Some(RemoteKeyProfile::Rsa3072),
        PublicKeyAlgorithm::Rsa { .. } | PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other => {
            None
        }
    }
}

/// Maps a [`SignatureScheme`] onto the RAPP v26.12.26 wire
/// [`SignatureAlgorithm`].
///
/// Every [`SignatureScheme`] variant belongs to the closed RAPP v26.12.26
/// registry, so this mapping is total. For `SignatureScheme::EcdsaRaw(length)`
/// (PKCS#11 `CKM_ECDSA`, where no hash was named), RAPP v26.12.26 §9.2 uses
/// the curve-independent `"ecdsa_sha*"` wire labels solely to carry the
/// digest byte length on the wire; this mapping happens once here at the wire
/// boundary.
#[must_use]
pub const fn wire_algorithm_for_scheme(scheme: SignatureScheme) -> SignatureAlgorithm {
    match scheme {
        SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha256) => SignatureAlgorithm::RsaPkcs1Sha256,
        SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha384) => SignatureAlgorithm::RsaPkcs1Sha384,
        SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha512) => SignatureAlgorithm::RsaPkcs1Sha512,
        SignatureScheme::RsaPssSha256 => SignatureAlgorithm::RsaPssSha256,
        SignatureScheme::EcdsaHashed(Sha2Alg::Sha224)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes28) => SignatureAlgorithm::EcdsaSha224,
        SignatureScheme::EcdsaHashed(Sha2Alg::Sha256)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes32) => SignatureAlgorithm::EcdsaSha256,
        SignatureScheme::EcdsaHashed(Sha2Alg::Sha384)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes48) => SignatureAlgorithm::EcdsaSha384,
        SignatureScheme::EcdsaHashed(Sha2Alg::Sha512)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes64) => SignatureAlgorithm::EcdsaSha512,
    }
}

/// Validate curve-specific ECDSA truncation sentinel policy (NIST FIPS 186-5
/// section 6.4 step 3) where a curve-independent [`SignatureRequest`] meets a
/// concrete [`RemoteKeyProfile`].
///
/// The original digest already passed [`SignatureRequest`] sentinel checks.
/// When an ECDSA digest is wider than the target curve's subgroup order
/// (such as a 48- or 64-byte digest with P-256, or a 64-byte digest with
/// P-384), ECDSA uses the leftmost `ceil(log2(n)) / 8` octets; reject
/// requests whose truncated prefix is a degenerate sentinel while preserving
/// the original digest on the wire.
fn curve_prefix_is_valid(request: &SignatureRequest, key_profile: RemoteKeyProfile) -> bool {
    let curve_order_bytes = match key_profile {
        RemoteKeyProfile::EcdsaP256 => P256_ORDER_BYTES,
        RemoteKeyProfile::EcdsaP384 => P384_ORDER_BYTES,
        RemoteKeyProfile::Rsa2048 | RemoteKeyProfile::Rsa3072 => return true,
    };
    match request.digest().get(..curve_order_bytes) {
        Some(prefix) if request.digest().len() > curve_order_bytes => {
            !UnvalidatedDigest::new(prefix).is_degenerate()
        }
        _ => true,
    }
}

/// Builds a RAPP `browser_authenticate` [`CardOperation`] from a
/// key-independent [`SignatureRequest`], the offered certificate's
/// [`RemoteKeyProfile`], and the requester's [`DisplayText`] context.
///
/// Returns `None` if `request.scheme()` is incompatible with `key_profile`,
/// if an ECDSA digest wider than `key_profile`'s subgroup order truncates to
/// a degenerate sentinel, or if `context` fails RAPP display-text
/// construction.
#[must_use]
pub fn browser_authenticate_operation(
    request: &SignatureRequest,
    key_profile: RemoteKeyProfile,
    context: &DisplayText,
) -> Option<CardOperation> {
    if !request.scheme().supports_key_profile(key_profile)
        || !curve_prefix_is_valid(request, key_profile)
    {
        return None;
    }
    let algorithm = wire_algorithm_for_scheme(request.scheme());
    let origin = refineid_rapp::DisplayText::reconstruct(context.as_str().to_owned()).ok()?;
    Some(CardOperation::BrowserAuthenticate {
        origin,
        key_profile: card_key_profile(key_profile),
        algorithm,
        digest: request.digest().to_vec(),
    })
}

#[cfg(test)]
mod tests;
