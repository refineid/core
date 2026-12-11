// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bridge between the transport-agnostic `refineid-remote` signing seam and
//! `refineid-rapp` wire operations.
//!
//! Centralizing these conversions here prevents platform crates (`unix`,
//! `windows`) from duplicating the same match tables and ensures raw
//! `CKM_ECDSA` digest lengths are only mapped to RAPP v26.11.8's wire
//! algorithm names at the RAPP wire boundary, never earlier.

use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm};
use refineid_rapp::{CardKeyProfile, CardOperation, SignatureAlgorithm};
use refineid_remote::{
    DigestHash, DigestLength, DisplayText, RemoteKeyProfile, RemoteSignatureAlgorithm,
    SignatureRequest, SignatureScheme,
};

/// RSA-2048 modulus length in bits.
const RSA_2048_BITS: usize = 2_048;

/// RSA-3072 modulus length in bits.
const RSA_3072_BITS: usize = 3_072;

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

/// Maps a [`SignatureScheme`] onto the RAPP v26.11.8 wire
/// [`SignatureAlgorithm`].
///
/// For `SignatureScheme::EcdsaRaw(length)` (PKCS#11 `CKM_ECDSA`, where no
/// hash was named), RAPP v26.11.8 §9.2 uses the curve-independent
/// `"ecdsa_sha*"` wire labels solely to carry the digest byte length on the
/// wire; this mapping happens once here at the wire boundary.
#[must_use]
pub const fn wire_algorithm_for_scheme(scheme: SignatureScheme) -> Option<SignatureAlgorithm> {
    match scheme {
        SignatureScheme::RsaPkcs1(DigestHash::Sha256) => Some(SignatureAlgorithm::RsaPkcs1Sha256),
        SignatureScheme::RsaPkcs1(DigestHash::Sha384) => Some(SignatureAlgorithm::RsaPkcs1Sha384),
        SignatureScheme::RsaPkcs1(DigestHash::Sha512) => Some(SignatureAlgorithm::RsaPkcs1Sha512),
        SignatureScheme::RsaPss(DigestHash::Sha256) => Some(SignatureAlgorithm::RsaPssSha256),
        SignatureScheme::EcdsaHashed(DigestHash::Sha224)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes28) => Some(SignatureAlgorithm::EcdsaSha224),
        SignatureScheme::EcdsaHashed(DigestHash::Sha256)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes32) => Some(SignatureAlgorithm::EcdsaSha256),
        SignatureScheme::EcdsaHashed(DigestHash::Sha384)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes48) => Some(SignatureAlgorithm::EcdsaSha384),
        SignatureScheme::EcdsaHashed(DigestHash::Sha512)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes64) => Some(SignatureAlgorithm::EcdsaSha512),
        SignatureScheme::RsaPkcs1(DigestHash::Sha224)
        | SignatureScheme::RsaPss(DigestHash::Sha224 | DigestHash::Sha384 | DigestHash::Sha512) => {
            None
        }
    }
}

/// Builds a RAPP `browser_authenticate` [`CardOperation`] from a
/// key-independent [`SignatureRequest`], the offered certificate's
/// [`RemoteKeyProfile`], and the requester's [`DisplayText`] context.
///
/// Returns `None` if `request.scheme()` is incompatible with `key_profile`
/// or has no registered RAPP v26.11.8 wire algorithm.
#[must_use]
pub fn browser_authenticate_operation(
    request: &SignatureRequest,
    key_profile: RemoteKeyProfile,
    context: &DisplayText,
) -> Option<CardOperation> {
    if !request.scheme().supports_key_profile(key_profile) {
        return None;
    }
    let algorithm = wire_algorithm_for_scheme(request.scheme())?;
    let origin = refineid_rapp::DisplayText::reconstruct(context.as_str().to_owned()).ok()?;
    Some(CardOperation::BrowserAuthenticate {
        origin,
        key_profile: card_key_profile(key_profile),
        algorithm,
        digest: request.digest().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use refineid_rapp::{CardKeyProfile, CardOperation, SignatureAlgorithm};
    use refineid_remote::{DigestHash, DisplayText, RemoteKeyProfile, SignatureRequest};

    use super::browser_authenticate_operation;

    const SHA384_LEN: usize = 48;
    const SHA256_LEN: usize = 32;
    const FILL: u8 = 0x42;

    #[test]
    fn raw_ecdsa_48_byte_digest_maps_for_both_p256_and_p384() {
        let request = SignatureRequest::ecdsa_raw(vec![FILL; SHA384_LEN]).expect("raw 48-byte");
        let context = DisplayText::new("Firefox on laptop".to_owned()).expect("context");

        for (profile, expected_profile) in [
            (RemoteKeyProfile::EcdsaP256, CardKeyProfile::EcdsaP256),
            (RemoteKeyProfile::EcdsaP384, CardKeyProfile::EcdsaP384),
        ] {
            let op = browser_authenticate_operation(&request, profile, &context)
                .expect("compatible ECDSA profile");
            let expected = CardOperation::BrowserAuthenticate {
                origin: refineid_rapp::DisplayText::reconstruct("Firefox on laptop".to_owned())
                    .expect("valid origin"),
                key_profile: expected_profile,
                algorithm: SignatureAlgorithm::EcdsaSha384,
                digest: vec![FILL; SHA384_LEN],
            };
            assert_eq!(op, expected);
        }

        assert_eq!(
            browser_authenticate_operation(&request, RemoteKeyProfile::Rsa3072, &context),
            None
        );
    }

    #[test]
    fn rsa_pkcs1_request_rejects_ecdsa_profile() {
        let request =
            SignatureRequest::rsa_pkcs1(DigestHash::Sha256, vec![FILL; SHA256_LEN]).expect("rsa");
        let context = DisplayText::new("Firefox on laptop".to_owned()).expect("context");
        assert!(
            browser_authenticate_operation(&request, RemoteKeyProfile::Rsa3072, &context).is_some()
        );
        assert_eq!(
            browser_authenticate_operation(&request, RemoteKeyProfile::EcdsaP384, &context),
            None
        );
    }
}
