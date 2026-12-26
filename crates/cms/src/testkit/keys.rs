// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic ECDSA and RFC 9500 RSA signing keys for tests.

use super::der::{NULL, OBJECT_IDENTIFIER, SEQUENCE, bit_string, magnitude, positive_integer, tlv};
use crate::ecdsa::signing::SigningKey;
use crate::oid::{Oid, known};
use crate::rsa::signing::RsaSigningKey;
use crate::signed_data::HashAlgorithm;
use base64ct::{Base64, Encoding as _};
use refineid_ber::{BerTlv, Sequence};

/// RFC 9500 sec.2.1, `testRSA2048` in encoded form: the base64 body of
/// the PKCS#1 `RSAPrivateKey` the RFC prints, its armour lines left
/// out. The key is published so that tests need not invent one.
const RFC9500_TEST_RSA_2048: &str = concat!(
    "MIIEowIB", "AAKCAQEA", "sPnoGUOn", "rpiSqt4X", "ynxA+HRP", "7S+BSObI", "6qJ7fQAV", "SPtRkqso",
    "tWxQYLEY", "zNEx5ZSH", "TGypibVs", "JylvCfuT", "oDTfMul8", "b/CZjP2O", "b0LdpYrN", "H6l5hvFE",
    "89FU1nZQ", "F15oVLOp", "UgA7wGiH", "uEVawrGf", "ey92UE68", "mOyUVXGw", "eJIVDdxq", "dMoPvNNU",
    "l86BU02v", "lBiESxOu", "ox+dWmuV", "V7vfYZ79", "Toh/LUK4", "3YvJh+rh", "v4nKuF7i", "HjVjBd9s",
    "B6iDjj70", "HFldzOQ9", "r8SRI+9N", "irupPTkF", "5AKNe6kU", "hKJ1luB7", "S27ZkvB3", "tSTT3P59",
    "3VVJvnzO", "jaA1z6Cz", "+4+eRvcy", "sqhrRgFl", "wI9TEwID", "AQABAoIB", "AEEYiyDP", "29vCzx/+",
    "dS3LqnI5", "BjUuJhXU", "nc6AWX/P", "CgVAO+8A", "+gZRgvct", "7PtZb0sM", "6P9ZcLrw", "eomlGezI",
    "FrL0/6xQ", "aa8bBr/v", "e/a8155O", "gcjFo6fZ", "Ew3Dz7ra", "5fbSiPmu", "4/b/kvrg", "+Br1l77J",
    "aun6uUAs", "1f5B9wW+", "vbR7tzbT", "/mxaUeDi", "BzKpe15G", "wcvbJtdI", "VMa2YErt", "Rjc1/5B2",
    "BGVXyvlJ", "v0SIlcIE", "MsHgnAFO", "p1ZgQ08a", "DzvilLq8", "XVMOahAh", "P1O2A3X8", "hKdXPyrx",
    "IVWE9bS9", "ptTo+eF6", "eNl+d7ht", "pKGEZHUx", "inoQpWEB", "Tv+iOoHs", "VunkEJ3v", "jLP3lyI/",
    "fY0NQ1EC", "gYEA3RBX", "AjgvIys2", "gfU3keIm", "F8e/TprL", "ge1I2vbW", "mV2j6rZC", "g5r/AS0u",
    "pii5CvJ5", "/T5vfJPN", "gPBy8B/y", "RDs+6PJO", "1GmnlhOk", "G9JAIPkv", "0RBZvR0P", "MBtbp6nT",
    "Y3yo1lwa", "mBVBfY6r", "c0sLTzos", "Zh2aGoLz", "rHNMQFMG", "aauORzBF", "pY5lU50C", "gYEAzPHl",
    "u5DI6Xge", "p1vr8QvC", "UuEesCOg", "Jg8Yh1Uq", "VoY/SmQh", "6MYAv1I9", "bLGwrb3W", "W/7kqIoD",
    "fj0aQV5b", "uVZI2loM", "omtU9KY5", "SFIsPV+J", "uUpy7/+V", "E01ZQM5F", "dY8wiYCQ", "iVZYju9X",
    "Wz5LxMNo", "z+gT7pwl", "LCsC4N+R", "8aoBk404", "aF1gum8C", "gYAJ7VTq", "7Zj4TFV7", "Soa/T1eE",
    "k9y8a+kd", "oYk3BASp", "CHJ29M5R", "2KEA7YV9", "wrBklHTz", "8VzSTFTb", "KHEQ5W5c", "sAhoL5Fo",
    "qoHzFFi3", "Qx7MHESQ", "b9qHyolH", "EMNx6Qds", "HUn7rlEn", "aTTyrXh3", "ifQtD6C0", "yTmFXUIS",
    "CW9wKApO", "rnyKJ9nI", "0HcuZQKB", "gQCMtoV6", "e9VGX4AE", "fpuHvAAn", "MYQFgeBi", "YTkBKltQ",
    "XwozhH63", "uMMomUmt", "SG87Sz1T", "mrXadjAh", "y8gsG6I0", "pWaN7QgB", "uFnzQ/HO", "kwTm+qKw",
    "AsrZt4ze", "XNwsH7QX", "HEJCFnCm", "qw9QzEoZ", "TrNtHJHp", "NboBuVnY", "coueZEJr", "P8OnUG3r",
    "UjmopwKB", "gAqB2KYY", "MUqAOvYc", "BnEfLDmy", "Zv9BTVNH", "bR2lKkMY", "qv5LlvDa", "BxVfilE0",
    "2riO4p6B", "aAdvzXjK", "eRrGNEKo", "HNBpOSfY", "COM16NjL", "8hIZB1Ca", "V3WbT5oY", "+jp7Mzd5",
    "7d56RZOE", "+ERK2uz/", "7JX9VSsM", "/LbH9pJi", "bd4e8mik", "DS9ntciq", "OH/3",
);

/// Position of `n` in `RSAPrivateKey` (RFC 8017 appendix A.1.2),
/// after `version`.
const RSA_PRIVATE_KEY_MODULUS: usize = 1;
/// Position of `publicExponent`.
const RSA_PRIVATE_KEY_PUBLIC_EXPONENT: usize = 2;
/// Position of `privateExponent`.
const RSA_PRIVATE_KEY_PRIVATE_EXPONENT: usize = 3;

/// Salt length of the RSA-PSS profile [`TestKey::sign_pss_sha256`]
/// signs: the SHA-256 output length.
pub const PSS_SALT_LEN: usize = refineid_digest::SHA256_LEN;

/// The two curves the verifier accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestCurve {
    /// NIST P-256, signing with SHA-256.
    P256,
    /// NIST P-384, signing with SHA-384.
    P384,
}

/// What a [`TestKey`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestKeyKind {
    /// An ECDSA key on this curve.
    Ecdsa(TestCurve),
    /// The RFC 9500 `testRSA2048` key, signing RSASSA-PKCS1-v1_5.
    Rsa,
}

/// The private half of a [`TestKey`].
#[derive(Debug, Clone)]
enum KeyMaterial {
    /// An ECDSA key.
    Ecdsa {
        /// The signing key.
        key: SigningKey,
        /// Which curve it is on.
        curve: TestCurve,
    },
    /// An RSA key.
    Rsa(RsaSigningKey),
}

/// A test signing key: ECDSA derived from an ASCII seed, or the
/// published RFC 9500 RSA key.
#[derive(Debug, Clone)]
pub struct TestKey {
    /// The key.
    material: KeyMaterial,
}

impl TestKey {
    /// The key on `curve` derived from `seed`; the same seed gives the
    /// same key.
    #[must_use]
    pub fn derive(curve: TestCurve, seed: &[u8]) -> Self {
        let curve_oid = match curve {
            TestCurve::P256 => known::SECP256R1,
            TestCurve::P384 => known::SECP384R1,
        };
        let hash = match curve {
            TestCurve::P256 => HashAlgorithm::Sha256,
            TestCurve::P384 => HashAlgorithm::Sha384,
        };
        Self {
            material: KeyMaterial::Ecdsa {
                key: SigningKey::derive(curve_oid, hash, seed),
                curve,
            },
        }
    }

    /// The RFC 9500 sec.2.1 key `testRSA2048`.
    ///
    /// # Panics
    /// Never: the constant is the RFC's key.
    #[must_use]
    pub fn rsa_2048() -> Self {
        let der = Base64::decode_vec(RFC9500_TEST_RSA_2048).expect("fixture text is base64");
        let key = BerTlv::<Sequence>::parse(&der).expect("RSAPrivateKey is a SEQUENCE");
        let integers: Vec<&[u8]> = key
            .iter_children()
            .map(|field| magnitude(field.expect("RSAPrivateKey field").value()))
            .collect();
        let field = |index: usize| *integers.get(index).expect("RSAPrivateKey field present");
        let key = RsaSigningKey::from_parts(
            field(RSA_PRIVATE_KEY_MODULUS),
            field(RSA_PRIVATE_KEY_PUBLIC_EXPONENT),
            field(RSA_PRIVATE_KEY_PRIVATE_EXPONENT),
        )
        .expect("the RFC 9500 key is an RSA key");
        Self {
            material: KeyMaterial::Rsa(key),
        }
    }

    /// What the key is.
    #[must_use]
    pub const fn kind(&self) -> TestKeyKind {
        match &self.material {
            KeyMaterial::Ecdsa { curve, .. } => TestKeyKind::Ecdsa(*curve),
            KeyMaterial::Rsa(_) => TestKeyKind::Rsa,
        }
    }

    /// The hash this key signs with by default: the curve's for
    /// ECDSA, SHA-256 for RSA.
    #[must_use]
    pub const fn hash(&self) -> HashAlgorithm {
        match self.kind() {
            TestKeyKind::Ecdsa(TestCurve::P256) | TestKeyKind::Rsa => HashAlgorithm::Sha256,
            TestKeyKind::Ecdsa(TestCurve::P384) => HashAlgorithm::Sha384,
        }
    }

    /// The `SubjectPublicKeyInfo` DER: `id-ecPublicKey` with a named
    /// curve (RFC 5480 sec.2), or `rsaEncryption` with NULL
    /// parameters (RFC 3279 sec.2.3.1).
    #[must_use]
    pub fn spki(&self) -> Vec<u8> {
        match &self.material {
            KeyMaterial::Ecdsa { key, curve } => {
                let curve = match curve {
                    TestCurve::P256 => known::SECP256R1,
                    TestCurve::P384 => known::SECP384R1,
                };
                let mut algorithm = tlv(OBJECT_IDENTIFIER, known::EC_PUBLIC_KEY.as_bytes());
                algorithm.extend_from_slice(&tlv(OBJECT_IDENTIFIER, curve.as_bytes()));
                let mut body = tlv(SEQUENCE, &algorithm);
                body.extend_from_slice(&bit_string(key.public_point().as_bytes()));
                tlv(SEQUENCE, &body)
            }
            KeyMaterial::Rsa(key) => {
                let mut algorithm = tlv(OBJECT_IDENTIFIER, known::RSA_ENCRYPTION.as_bytes());
                algorithm.extend_from_slice(&tlv(NULL, &[]));
                let mut public = positive_integer(key.modulus().as_bytes());
                public.extend_from_slice(&positive_integer(key.exponent().as_bytes()));
                let mut body = tlv(SEQUENCE, &algorithm);
                body.extend_from_slice(&bit_string(&tlv(SEQUENCE, &public)));
                tlv(SEQUENCE, &body)
            }
        }
    }

    /// The signature over `message` under [`Self::hash`]: DER ECDSA,
    /// or RSASSA-PKCS1-v1_5.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_with(self.hash(), message)
    }

    /// The signature over `message` hashed with `hash`: DER ECDSA, or
    /// RSASSA-PKCS1-v1_5.
    #[must_use]
    pub fn sign_with(&self, hash: HashAlgorithm, message: &[u8]) -> Vec<u8> {
        match &self.material {
            KeyMaterial::Ecdsa { key, .. } => key.sign(hash, message).into_bytes(),
            KeyMaterial::Rsa(key) => key.sign_pkcs1v15(hash, message),
        }
    }

    /// The signature over `message` under [`Self::hash`] in the form
    /// a card returns it: the fixed-width `r || s` for ECDSA, the
    /// PKCS#1 value for RSA.
    #[must_use]
    pub fn sign_raw(&self, message: &[u8]) -> Vec<u8> {
        self.sign_raw_with(self.hash(), message)
    }

    /// Raw card response with the digest negotiated by the caller.
    #[must_use]
    pub fn sign_raw_with(&self, hash: HashAlgorithm, message: &[u8]) -> Vec<u8> {
        match &self.material {
            KeyMaterial::Ecdsa { key, .. } => key.sign_raw(hash, message),
            KeyMaterial::Rsa(key) => key.sign_pkcs1v15(hash, message),
        }
    }

    /// The signature over `digest`, a digest under [`Self::hash`] the
    /// caller computed, in the form a card returns it after PSO:HASH:
    /// the fixed-width `r || s` for ECDSA, the PKCS#1 value for RSA.
    #[must_use]
    pub fn sign_digest_raw(&self, digest: &[u8]) -> Vec<u8> {
        match &self.material {
            KeyMaterial::Ecdsa { key, .. } => key.sign_raw_digest(self.hash(), digest),
            KeyMaterial::Rsa(key) => key.sign_pkcs1v15_digest(self.hash(), digest),
        }
    }

    /// The RSASSA-PSS signature over `message` with SHA-256, MGF1
    /// with SHA-256 and `salt` (RFC 8017 sec.8.1), which the profile
    /// fixes at [`PSS_SALT_LEN`] octets and a test may vary; `None` for
    /// an ECDSA key.
    #[must_use]
    pub fn sign_pss_sha256(&self, message: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
        match &self.material {
            KeyMaterial::Ecdsa { .. } => None,
            KeyMaterial::Rsa(key) => Some(key.sign_pss_sha256(message, salt)),
        }
    }

    /// An ISO/IEC 9796-2 DS1 signature over `challenge_m2` under `hash`
    /// with deterministic `M1` padding; `None` for an ECDSA key.
    #[must_use]
    pub fn sign_iso9796_2_ds1(
        &self,
        hash: refineid_digest::HashAlg,
        challenge_m2: &[u8],
    ) -> Option<Vec<u8>> {
        match &self.material {
            KeyMaterial::Ecdsa { .. } => None,
            KeyMaterial::Rsa(key) => key.sign_iso9796_2_ds1(hash, challenge_m2),
        }
    }

    /// Access the underlying RSA signing key for negative unit tests in `rsa`.
    #[cfg(test)]
    pub(crate) const fn rsa_signing_key(&self) -> Option<&RsaSigningKey> {
        match &self.material {
            KeyMaterial::Ecdsa { .. } => None,
            KeyMaterial::Rsa(key) => Some(key),
        }
    }

    /// The signature algorithm OID of [`Self::sign`].
    #[must_use]
    pub const fn signature_oid(&self) -> Oid<'static> {
        match self.kind() {
            TestKeyKind::Ecdsa(TestCurve::P256) => known::ECDSA_WITH_SHA256,
            TestKeyKind::Ecdsa(TestCurve::P384) => known::ECDSA_WITH_SHA384,
            TestKeyKind::Rsa => known::SHA256_WITH_RSA,
        }
    }

    /// The `AlgorithmIdentifier` of [`Self::sign`]: parameters absent
    /// for ECDSA (RFC 5758 sec.3.2), NULL for RSA (RFC 4055 sec.5).
    #[must_use]
    pub fn algorithm_identifier(&self) -> Vec<u8> {
        let mut body = tlv(OBJECT_IDENTIFIER, self.signature_oid().as_bytes());
        if self.kind() == TestKeyKind::Rsa {
            body.extend_from_slice(&tlv(NULL, &[]));
        }
        tlv(SEQUENCE, &body)
    }
}
