// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Single-use [`SigningKey`] capability and pre-hashed signature chains.

use refineid_apdu::CardTransport;
use refineid_digest::{Sha256, Sha384, Sha512};

use crate::commands::{
    ExternalHashValue, MseSet, PsoComputeDigitalSignature, PsoHashExternal, SHA384_LEN,
    SignatureAlgRef, expected_length_le,
};
use crate::container::{
    EcdsaP256, EcdsaP384, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256,
    RsaPssSha384, RsaPssSha512, Signature, SignatureLength,
};
use crate::{
    ECDSA_P256_SIG_BYTES, ECDSA_P384_SIG_BYTES, KeyTarget, RSA_3072_SIG_BYTES, SignError, SignOps,
    SignScheme,
};

/// Construct a typed [`Signature`] from card bytes and reject structurally
/// degenerate zero signatures.
fn finish_signature<Alg: SignatureLength, E>(
    bytes: Vec<u8>,
) -> Result<Signature<Alg>, SignError<E>> {
    let signature = Signature::<Alg>::from_card_bytes(bytes)?;
    if signature.is_degenerate() {
        return Err(SignError::MalformedSignature);
    }
    Ok(signature)
}

/// A card private key ready to sign one digest: the transport, borrowed
/// exclusively, with the card in the context the key is reached from.
///
/// Obtained from [`SignOps::authentication_key`],
/// [`SignOps::authentication_key_with_reference`], or, for the
/// qualified key, from [`SignOps::unlock_qualified_key`],
/// [`QualifiedSignSession::sign_once`](crate::QualifiedSignSession::sign_once), or
/// [`Pin2ChannelSignOps::qualified_key_after_pin2_pace`](crate::Pin2ChannelSignOps::qualified_key_after_pin2_pace) -- there is no
/// other constructor, so the qualified key cannot be named without PIN 2
/// presented for it, by VERIFY or by the PACE that opened the channel,
/// and its directory current. Each signing method consumes the key, so
/// one key signs one digest.
#[must_use = "a signing key does nothing until it signs"]
pub struct SigningKey<'t, T: CardTransport> {
    pub(crate) transport: &'t mut T,
    pub(crate) scheme: SignScheme,
    pub(crate) key: KeyTarget,
}

impl<T: CardTransport> core::fmt::Debug for SigningKey<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("scheme", &self.scheme)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl<T: CardTransport> SigningKey<'_, T> {
    /// Sign a SHA-256 digest with an RSA-3072 key, returning its 384-byte
    /// signature.
    ///
    /// The length is fixed to RSA-3072 because that is the only RSA size the
    /// two key references [`KeyRef`](crate::KeyRef) names carry on the cards that expose
    /// them; a card exposing an RSA-4096 signing key here would first need
    /// this length generalised to the key's modulus width.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`RSA_3072_SIG_BYTES`].
    pub fn sign_prehashed_sha256_rsa(
        self,
        digest: Sha256,
    ) -> Result<Signature<RsaPkcs1Sha256>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA256_RSA_PKCS1,
            ExternalHashValue::Sha256(digest.into_bytes()),
            expected_length_le(RSA_3072_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Sign a SHA-384 digest with an RSA-3072 key under
    /// RSASSA-PKCS1-v1_5, returning its 384-byte signature.
    ///
    /// Qualified document signatures use SHA-384 for both RSA and ECDSA
    /// card profiles.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`RSA_3072_SIG_BYTES`].
    pub fn sign_prehashed_sha384_rsa(
        self,
        digest: Sha384,
    ) -> Result<Signature<RsaPkcs1Sha384>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA384_RSA_PKCS1,
            ExternalHashValue::Sha384(digest.into_bytes()),
            expected_length_le(RSA_3072_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Sign a SHA-512 digest with an RSA-3072 key under
    /// RSASSA-PKCS1-v1_5, returning its 384-byte signature.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`RSA_3072_SIG_BYTES`].
    pub fn sign_prehashed_sha512_rsa(
        self,
        digest: Sha512,
    ) -> Result<Signature<RsaPkcs1Sha512>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA512_RSA_PKCS1,
            ExternalHashValue::Sha512(digest.into_bytes()),
            expected_length_le(RSA_3072_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Sign a SHA-256 digest with an RSA-3072 key under RSASSA-PSS,
    /// returning its 384-byte signature.
    ///
    /// The card applies the PSS padding itself, so the chain matches the
    /// pre-hashed PKCS#1 path -- only the algorithm reference differs.
    /// PSS uses a card-generated salt, so signing the same digest twice
    /// yields different bytes. As for the PKCS#1 path, the length is fixed
    /// to RSA-3072, the only RSA size the key references expose.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`RSA_3072_SIG_BYTES`].
    pub fn sign_prehashed_sha256_rsa_pss(
        self,
        digest: Sha256,
    ) -> Result<Signature<RsaPssSha256>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA256_RSA_PSS,
            ExternalHashValue::Sha256(digest.into_bytes()),
            expected_length_le(RSA_3072_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Sign a SHA-384 digest with an RSA-3072 key under RSASSA-PSS,
    /// returning its 384-byte signature.
    ///
    /// The card applies PSS with SHA-384, MGF1-SHA-384, and a 48-byte
    /// salt.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`RSA_3072_SIG_BYTES`].
    pub fn sign_prehashed_sha384_rsa_pss(
        self,
        digest: Sha384,
    ) -> Result<Signature<RsaPssSha384>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA384_RSA_PSS,
            ExternalHashValue::Sha384(digest.into_bytes()),
            expected_length_le(RSA_3072_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Sign a SHA-512 digest with an RSA-3072 key under RSASSA-PSS,
    /// returning its 384-byte signature.
    ///
    /// The card applies PSS with SHA-512, MGF1-SHA-512, and a 64-byte
    /// salt.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`RSA_3072_SIG_BYTES`].
    pub fn sign_prehashed_sha512_rsa_pss(
        self,
        digest: Sha512,
    ) -> Result<Signature<RsaPssSha512>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA512_RSA_PSS,
            ExternalHashValue::Sha512(digest.into_bytes()),
            expected_length_le(RSA_3072_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Sign a SHA-256 digest with a P-256 key, returning the raw ECDSA
    /// `r || s` signature.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`ECDSA_P256_SIG_BYTES`].
    pub fn sign_prehashed_sha256_ecdsa_p256(
        self,
        digest: Sha256,
    ) -> Result<Signature<EcdsaP256>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA256_ECDSA,
            ExternalHashValue::Sha256(digest.into_bytes()),
            expected_length_le(ECDSA_P256_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Sign a SHA-256 digest with a P-384 key, returning the raw ECDSA
    /// `r || s` signature.
    ///
    /// TLS 1.2 peers may negotiate ECDSA with SHA-256 even when the
    /// certificate carries a P-384 key. The curve fixes the signature
    /// width; the negotiated hash fixes this method's digest width and
    /// algorithm reference.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`ECDSA_P384_SIG_BYTES`].
    pub fn sign_prehashed_sha256_ecdsa(
        self,
        digest: Sha256,
    ) -> Result<Signature<EcdsaP384>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA256_ECDSA,
            ExternalHashValue::Sha256(digest.into_bytes()),
            expected_length_le(ECDSA_P384_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Sign a SHA-384 digest with a P-384 key, returning the raw ECDSA
    /// `r || s` signature.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`ECDSA_P384_SIG_BYTES`].
    pub fn sign_prehashed_sha384_ecdsa(
        self,
        digest: [u8; SHA384_LEN],
    ) -> Result<Signature<EcdsaP384>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA384_ECDSA,
            ExternalHashValue::Sha384(digest),
            expected_length_le(ECDSA_P384_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Sign a SHA-512 digest with a P-384 key, returning the raw ECDSA
    /// `r || s` signature.
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`ECDSA_P384_SIG_BYTES`].
    pub fn sign_prehashed_sha512_ecdsa(
        self,
        digest: Sha512,
    ) -> Result<Signature<EcdsaP384>, SignError<T::Error>> {
        let bytes = self.drive_chain(
            SignatureAlgRef::SHA512_ECDSA,
            ExternalHashValue::Sha512(digest.into_bytes()),
            expected_length_le(ECDSA_P384_SIG_BYTES),
        )?;
        finish_signature(bytes)
    }

    /// Drive the resolved signing chain end to end and return the raw
    /// signature bytes: MSE:Set, then either PSO:HASH plus an empty
    /// PSO:CDS (citizen and EstEID 2025) or a single inline-digest
    /// PSO:CDS (organizational).
    fn drive_chain(
        self,
        alg_ref: SignatureAlgRef,
        hash: ExternalHashValue,
        le: u8,
    ) -> Result<Vec<u8>, SignError<T::Error>> {
        let key_ref = match self.key {
            KeyTarget::Fixed(key) => {
                key.reference(self.scheme)
                    .ok_or(SignError::UnsupportedKey {
                        scheme: self.scheme,
                        key,
                    })?
            }
            KeyTarget::Directory(reference) => reference.as_u8(),
        };
        let mse = MseSet { alg_ref, key_ref }
            .into_apdu()
            .map_err(SignError::Command)?;
        self.transport.exchange(&mse, "MSE:Set")?;
        let signature = match self.scheme {
            SignScheme::Citizen | SignScheme::Estonian => {
                let load = PsoHashExternal { hash }
                    .into_apdu()
                    .map_err(SignError::Command)?;
                self.transport.exchange(&load, "PSO:HASH")?;
                PsoComputeDigitalSignature.into_apdu(le)
            }
            SignScheme::Organizational => PsoComputeDigitalSignature
                .into_apdu_with_digest(hash, le)
                .map_err(SignError::Command)?,
        };
        Ok(self.transport.exchange(&signature, "PSO:CDS")?.body)
    }
}
