// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The selected document decides the digest and response encoding.
use super::{Challenge, Failure, LoginDigest, Origin, OwnedCert};
use refineid_card_ops::document::AuthenticationKey;
use refineid_cms::x509::{EcCurve, VerifiableDigest};
use refineid_digest::{Sha256, Sha384};
use refineid_rapp::{
    CardKeyProfile, CardOperation, CertificateFingerprint, DisplayText, SignatureAlgorithm,
};
use refineid_web_eid::Binding;

pub(super) enum Proof {
    Es256(Binding<sha2::Sha256>),
    Es384(Binding<sha2::Sha384>),
    Rsa2048(Binding<sha2::Sha256>),
    Rsa3072(Binding<sha2::Sha256>),
}

impl Proof {
    pub(super) fn bind(
        key: &AuthenticationKey,
        origin: Origin<'_>,
        nonce: Challenge<'_>,
    ) -> Result<Self, Failure> {
        // RSA profiles supported by Web eID readers and RAPP section 9.2.
        const RSA_2048_BITS: usize = 2048;
        const RSA_3072_BITS: usize = 3072;
        match key {
            AuthenticationKey::Ec(point) => match point.curve() {
                EcCurve::Secp256r1 => Ok(Self::Es256(nonce.sha256(origin))),
                EcCurve::Secp384r1 => Ok(Self::Es384(nonce.sha384(origin))),
                _ => Err(Failure::Unavailable),
            },
            AuthenticationKey::Rsa(key) => match key.modulus.bit_length() {
                RSA_2048_BITS => Ok(Self::Rsa2048(nonce.sha256(origin))),
                RSA_3072_BITS => Ok(Self::Rsa3072(nonce.sha256(origin))),
                _ => Err(Failure::Unavailable),
            },
        }
    }

    pub(super) const fn jose(&self) -> &'static str {
        match self {
            Self::Es256(_) => "ES256",
            Self::Es384(_) => "ES384",
            Self::Rsa2048(_) | Self::Rsa3072(_) => "RS256",
        }
    }

    const fn profile(&self) -> CardKeyProfile {
        match self {
            Self::Es256(_) => CardKeyProfile::EcdsaP256,
            Self::Es384(_) => CardKeyProfile::EcdsaP384,
            Self::Rsa2048(_) => CardKeyProfile::Rsa2048,
            Self::Rsa3072(_) => CardKeyProfile::Rsa3072,
        }
    }

    pub(super) const fn width(&self) -> usize {
        self.profile().signature_size()
    }

    pub(super) fn digest(&self) -> LoginDigest {
        match self {
            Self::Es256(b) => LoginDigest::Es256(Sha256::from_bytes((*b.digest()).into())),
            Self::Es384(b) => LoginDigest::Es384(Sha384::from_bytes((*b.digest()).into())),
            Self::Rsa2048(b) | Self::Rsa3072(b) => {
                LoginDigest::Rs256(Sha256::from_bytes((*b.digest()).into()))
            }
        }
    }

    pub(super) fn verifier(&self) -> VerifiableDigest {
        match self.digest() {
            LoginDigest::Es256(d) => VerifiableDigest::EcdsaSha256(d),
            LoginDigest::Es384(d) => VerifiableDigest::EcdsaSha384(d),
            LoginDigest::Rs256(d) => VerifiableDigest::RsaPkcs1Sha256(d),
        }
    }

    pub(super) fn operation(
        &self,
        origin: Origin<'_>,
        certificate: &OwnedCert,
    ) -> Result<CardOperation, Failure> {
        let (algorithm, nonce_hash, digest) = match self {
            Self::Es256(b) => (
                SignatureAlgorithm::EcdsaSha256,
                b.nonce_hash().as_slice(),
                b.digest().as_slice(),
            ),
            Self::Es384(b) => (
                SignatureAlgorithm::EcdsaSha384,
                b.nonce_hash().as_slice(),
                b.digest().as_slice(),
            ),
            Self::Rsa2048(b) | Self::Rsa3072(b) => (
                SignatureAlgorithm::RsaPkcs1Sha256,
                b.nonce_hash().as_slice(),
                b.digest().as_slice(),
            ),
        };
        Ok(CardOperation::WebEidAuthenticate {
            origin: DisplayText::reconstruct(origin.as_str().to_owned())
                .map_err(|_| Failure::Invalid)?,
            certificate_fingerprint: CertificateFingerprint::of_certificate(&certificate.to_der()),
            key_profile: self.profile(),
            algorithm,
            nonce_hash: nonce_hash.to_vec(),
            digest: digest.to_vec(),
        })
    }
}
