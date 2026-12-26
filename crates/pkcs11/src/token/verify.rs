// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Host-side software signature verification for `C_Verify`.

use refineid_cms::container::{EcdsaP384, RsaPkcs1Sha256, RsaPssSha256, Signature};
use refineid_cms::x509::UnvalidatedSignature;
use refineid_digest::{
    EcdsaVerifyPrehash, SHA1_LEN, SHA224_LEN, SHA256_LEN, SHA384_LEN, SHA512_LEN, UnvalidatedDigest,
};

use crate::ck::{
    CKR_DATA_LEN_RANGE, CKR_DEVICE_ERROR, CKR_OK, CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE,
    CkRv,
};
use crate::sign::{
    Mechanism, UnvalidatedDigestInfo, UnvalidatedPkcs11Input, parse_sha256_digest_info_strict_null,
};

use super::objects::{TokenKeyMaterial, TokenObjects};

impl TokenObjects {
    /// Software signature verification against the cached
    /// certificate public key -- pure host-side computation, no
    /// card IO, no PIN. Serves `C_Verify` so `pkcs11-tool
    /// --verify` and libp11-style consumers work without the
    /// caller re-extracting the public key.
    ///
    /// CKM_RSA_PKCS_PSS verifies a bare SHA-256 digest with digest-sized salt.
    /// `CKM_RSA_PKCS` requires canonical RFC 8017 section 9.2
    /// SHA-256 `DigestInfo` with explicit `NULL` parameters (whereas
    /// `C_Sign` also accepts legacy absent-parameter `DigestInfo`).
    /// `CKM_ECDSA` accepts the five standard SHA-1/SHA-2 precomputed
    /// digest widths (20, 28, 32, 48, or 64 bytes, without inferring
    /// a hash name from byte length) with raw `r || s` signatures
    /// (whereas local `C_Sign` admits any non-empty non-degenerate
    /// prehash per PKCS#11 v3.2 section 6.3.6).
    pub(crate) fn verify_signature(
        &self,
        input: UnvalidatedPkcs11Input<'_>,
        signature: UnvalidatedSignature<'_>,
    ) -> CkRv {
        let mechanism = match input {
            UnvalidatedPkcs11Input::RsaPssSha256(_) => Mechanism::RsaPssSha256,
            UnvalidatedPkcs11Input::RsaPkcs(_) => Mechanism::RsaPkcs,
            UnvalidatedPkcs11Input::Ecdsa(_) => Mechanism::Ecdsa,
        };
        if signature.len() != mechanism.signature_len() {
            return CKR_SIGNATURE_LEN_RANGE;
        }
        match input {
            UnvalidatedPkcs11Input::RsaPssSha256(input) => {
                let digest = match crate::sign::pss_digest(input) {
                    Ok(digest) => digest,
                    Err(error) => return error,
                };
                let TokenKeyMaterial::Rsa(key) = self.key_material() else {
                    return CKR_DEVICE_ERROR;
                };
                let sig = Signature::<RsaPssSha256>::new(signature.as_bytes().to_vec());
                match key.verify_pss_sha256_digest(digest, &sig) {
                    Ok(()) => CKR_OK,
                    Err(_) => CKR_SIGNATURE_INVALID,
                }
            }
            UnvalidatedPkcs11Input::RsaPkcs(digest_info) => {
                self.verify_rsa_pkcs(digest_info, signature)
            }
            UnvalidatedPkcs11Input::Ecdsa(digest) => self.verify_ecdsa(digest, signature),
        }
    }

    /// `CKM_RSA_PKCS` software verify: requires the canonical RFC 8017
    /// section 9.2 SHA-256 `DigestInfo` encoding (with explicit `NULL`
    /// parameters) so `C_Verify` verifies the exact caller input rather
    /// than collapsing absent- and NULL-parameter encodings.
    fn verify_rsa_pkcs(
        &self,
        data: UnvalidatedDigestInfo<'_>,
        signature: UnvalidatedSignature<'_>,
    ) -> CkRv {
        let digest = match parse_sha256_digest_info_strict_null(data) {
            Ok(digest) => digest,
            Err(rv) => return rv,
        };
        let TokenKeyMaterial::Rsa(key) = self.key_material() else {
            return CKR_DEVICE_ERROR;
        };
        let sig = Signature::<RsaPkcs1Sha256>::new(signature.as_bytes().to_vec());
        match key.verify_pkcs1v15_sha256_digest(digest, &sig) {
            Ok(()) => CKR_OK,
            Err(_mismatch) => CKR_SIGNATURE_INVALID,
        }
    }

    /// `CKM_ECDSA` software verify: PKCS#11 attaches no hash name to
    /// `CKM_ECDSA`, so this path verifies the precomputed digest at its
    /// byte length (accepting the five standard SHA-1/SHA-2 widths)
    /// without fabricating a named hash type from length.
    ///
    /// Preserves key-presence precedence (`CKR_DEVICE_ERROR` when the
    /// cached certificate carries no EC public key) and verifies existing
    /// signatures without imposing signing-only degenerate-sentinel
    /// restrictions on the digest value.
    fn verify_ecdsa(
        &self,
        data: UnvalidatedDigest<'_>,
        signature: UnvalidatedSignature<'_>,
    ) -> CkRv {
        let TokenKeyMaterial::P384(point) = self.key_material() else {
            return CKR_DEVICE_ERROR;
        };
        if !matches!(
            data.len(),
            SHA1_LEN | SHA224_LEN | SHA256_LEN | SHA384_LEN | SHA512_LEN
        ) {
            return CKR_DATA_LEN_RANGE;
        }
        let Ok(prehash) = EcdsaVerifyPrehash::from_unvalidated(data) else {
            return CKR_DATA_LEN_RANGE;
        };
        let sig = Signature::<EcdsaP384>::new(signature.as_bytes().to_vec());
        match point.point().verify_p384_prehash_raw(sig, prehash) {
            Ok(()) => CKR_OK,
            Err(_mismatch) => CKR_SIGNATURE_INVALID,
        }
    }
}
