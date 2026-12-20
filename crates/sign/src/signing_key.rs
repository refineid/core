// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Single-use [`SigningKey`] capability and pre-hashed signature chains.

use refineid_apdu::CardTransport;
use refineid_digest::{EcdsaPrehash, Sha256, Sha384, Sha512, UnvalidatedDigest};

use crate::commands::{
    ExternalHashValue, MseSet, PsoComputeDigitalSignature, PsoHashExternal, SignatureAlgRef,
    expected_length_le,
};
use crate::container::{
    EcdsaP256, EcdsaP384, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256,
    RsaPssSha384, RsaPssSha512, Signature, SignatureLength,
};
use crate::prehash::P384PrehashInt;
use crate::{
    ECDSA_P256_SIG_BYTES, ECDSA_P384_SIG_BYTES, KeyTarget, RSA_3072_SIG_BYTES, SignError, SignOps,
    SignScheme,
};

/// One validated pre-hashed signing operation tying together the card
/// algorithm reference, digest payload, and expected signature length so
/// incompatible combinations cannot be passed to [`SigningKey::drive_chain`].
#[derive(Debug, Clone, Copy)]
enum SigningOperation {
    RsaPkcs1Sha256(Sha256),
    RsaPkcs1Sha384(Sha384),
    RsaPkcs1Sha512(Sha512),
    RsaPssSha256(Sha256),
    RsaPssSha384(Sha384),
    RsaPssSha512(Sha512),
    EcdsaP256Sha256(Sha256),
    EcdsaP384Sha256(Sha256),
    EcdsaP384Sha384(Sha384),
    EcdsaP384Sha512(Sha512),
    EcdsaP384Prehash(P384PrehashInt),
}

impl SigningOperation {
    /// Card-side digital-signature algorithm reference for MSE:SET.
    const fn alg_ref(self) -> SignatureAlgRef {
        match self {
            Self::RsaPkcs1Sha256(_) => SignatureAlgRef::SHA256_RSA_PKCS1,
            Self::RsaPkcs1Sha384(_) => SignatureAlgRef::SHA384_RSA_PKCS1,
            Self::RsaPkcs1Sha512(_) => SignatureAlgRef::SHA512_RSA_PKCS1,
            Self::RsaPssSha256(_) => SignatureAlgRef::SHA256_RSA_PSS,
            Self::RsaPssSha384(_) => SignatureAlgRef::SHA384_RSA_PSS,
            Self::RsaPssSha512(_) => SignatureAlgRef::SHA512_RSA_PSS,
            Self::EcdsaP256Sha256(_) | Self::EcdsaP384Sha256(_) => SignatureAlgRef::SHA256_ECDSA,
            Self::EcdsaP384Sha384(_) | Self::EcdsaP384Prehash(_) => SignatureAlgRef::SHA384_ECDSA,
            Self::EcdsaP384Sha512(_) => SignatureAlgRef::SHA512_ECDSA,
        }
    }

    /// Digest or fitted ECDSA prehash payload shipped to the card.
    const fn external_hash(self) -> ExternalHashValue {
        match self {
            Self::RsaPkcs1Sha256(digest)
            | Self::RsaPssSha256(digest)
            | Self::EcdsaP256Sha256(digest)
            | Self::EcdsaP384Sha256(digest) => ExternalHashValue::Sha256(digest),
            Self::RsaPkcs1Sha384(digest)
            | Self::RsaPssSha384(digest)
            | Self::EcdsaP384Sha384(digest) => ExternalHashValue::Sha384(digest),
            Self::RsaPkcs1Sha512(digest)
            | Self::RsaPssSha512(digest)
            | Self::EcdsaP384Sha512(digest) => ExternalHashValue::Sha512(digest),
            Self::EcdsaP384Prehash(prehash) => ExternalHashValue::P384Prehash(prehash),
        }
    }

    /// Expected signature length in bytes, used to derive the PSO:CDS Le byte.
    const fn expected_sig_bytes(self) -> usize {
        match self {
            Self::RsaPkcs1Sha256(_)
            | Self::RsaPkcs1Sha384(_)
            | Self::RsaPkcs1Sha512(_)
            | Self::RsaPssSha256(_)
            | Self::RsaPssSha384(_)
            | Self::RsaPssSha512(_) => RSA_3072_SIG_BYTES,
            Self::EcdsaP256Sha256(_) => ECDSA_P256_SIG_BYTES,
            Self::EcdsaP384Sha256(_)
            | Self::EcdsaP384Sha384(_)
            | Self::EcdsaP384Sha512(_)
            | Self::EcdsaP384Prehash(_) => ECDSA_P384_SIG_BYTES,
        }
    }

    /// The PSO:CDS expected-length byte derived from [`Self::expected_sig_bytes`].
    fn expected_le(self) -> u8 {
        expected_length_le(self.expected_sig_bytes())
    }

    /// Reject degenerate digest sentinels before transmitting any card APDU.
    ///
    /// [`Self::EcdsaP384Prehash`] already holds a validated [`P384PrehashInt`]
    /// and is not re-checked. [`Self::EcdsaP384Sha512`] validates both the
    /// full 64-byte SHA-512 digest and its leftmost 48-byte P-384 integer
    /// (NIST FIPS 186-5 section 6.4 step 3) while keeping the original
    /// 64-byte SHA-512 payload and `SHA512_ECDSA` algorithm reference on the
    /// card wire.
    fn check_non_degenerate<E>(self) -> Result<(), SignError<E>> {
        match self {
            Self::EcdsaP384Prehash(_) => Ok(()),
            Self::EcdsaP384Sha512(digest) => {
                let prehash =
                    EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(digest.as_bytes()))
                        .map_err(|_| SignError::DegenerateDigest)?;
                let _fitted = P384PrehashInt::from_ecdsa_prehash(prehash)
                    .map_err(|_| SignError::DegenerateDigest)?;
                Ok(())
            }
            Self::RsaPkcs1Sha256(_)
            | Self::RsaPkcs1Sha384(_)
            | Self::RsaPkcs1Sha512(_)
            | Self::RsaPssSha256(_)
            | Self::RsaPssSha384(_)
            | Self::RsaPssSha512(_)
            | Self::EcdsaP256Sha256(_)
            | Self::EcdsaP384Sha256(_)
            | Self::EcdsaP384Sha384(_) => {
                if UnvalidatedDigest::new(self.external_hash().as_bytes()).is_degenerate() {
                    return Err(SignError::DegenerateDigest);
                }
                Ok(())
            }
        }
    }
}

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
/// Obtained from [`SignOps::authentication_key`](crate::SignOps::authentication_key),
/// [`SignOps::authentication_key_with_reference`](crate::SignOps::authentication_key_with_reference), or, for the
/// qualified key, from [`SignOps::unlock_qualified_key`](crate::SignOps::unlock_qualified_key),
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
        let bytes = self.drive_chain(SigningOperation::RsaPkcs1Sha256(digest))?;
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
        let bytes = self.drive_chain(SigningOperation::RsaPkcs1Sha384(digest))?;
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
        let bytes = self.drive_chain(SigningOperation::RsaPkcs1Sha512(digest))?;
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
        let bytes = self.drive_chain(SigningOperation::RsaPssSha256(digest))?;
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
        let bytes = self.drive_chain(SigningOperation::RsaPssSha384(digest))?;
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
        let bytes = self.drive_chain(SigningOperation::RsaPssSha512(digest))?;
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
        let bytes = self.drive_chain(SigningOperation::EcdsaP256Sha256(digest))?;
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
        let bytes = self.drive_chain(SigningOperation::EcdsaP384Sha256(digest))?;
        finish_signature(bytes)
    }

    /// Sign an explicitly identified SHA-384 digest with a P-384 key,
    /// returning the raw ECDSA `r || s` signature.
    ///
    /// Use [`Self::sign_prehashed_ecdsa_p384`] when the caller supplies an
    /// unnamed precomputed digest (such as PKCS#11 `CKM_ECDSA`).
    ///
    /// # Errors
    ///
    /// Any stage failure, or a signature length other than
    /// [`ECDSA_P384_SIG_BYTES`].
    pub fn sign_prehashed_sha384_ecdsa(
        self,
        digest: Sha384,
    ) -> Result<Signature<EcdsaP384>, SignError<T::Error>> {
        let bytes = self.drive_chain(SigningOperation::EcdsaP384Sha384(digest))?;
        finish_signature(bytes)
    }

    /// Sign an unnamed precomputed ECDSA digest previously converted to
    /// P-384's 48-byte subgroup-order integer width via
    /// [`P384PrehashInt::from_ecdsa_prehash`] (NIST FIPS 186-5 section 6.4
    /// step 3), returning the raw ECDSA `r || s` signature.
    ///
    /// The fitted 48-byte integer is shipped under the card's 48-byte P-384
    /// ECDSA algorithm reference (`SignatureAlgRef::SHA384_ECDSA`, FINEID S1
    /// v4.2 section 3.6.3 Table 6 / FINEID S4-1 v4.2 section 4.2).
    ///
    /// # Errors
    ///
    /// Any card stage failure, or a signature length other than
    /// [`ECDSA_P384_SIG_BYTES`].
    pub fn sign_prehashed_ecdsa_p384(
        self,
        prehash: P384PrehashInt,
    ) -> Result<Signature<EcdsaP384>, SignError<T::Error>> {
        let bytes = self.drive_chain(SigningOperation::EcdsaP384Prehash(prehash))?;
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
        let bytes = self.drive_chain(SigningOperation::EcdsaP384Sha512(digest))?;
        finish_signature(bytes)
    }

    /// Drive the resolved signing chain end to end and return the raw
    /// signature bytes: MSE:Set, then either PSO:HASH plus an empty
    /// PSO:CDS (citizen and EstEID 2025) or a single inline-digest
    /// PSO:CDS (organizational).
    fn drive_chain(self, operation: SigningOperation) -> Result<Vec<u8>, SignError<T::Error>> {
        operation.check_non_degenerate()?;
        let hash = operation.external_hash();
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
        let alg_ref = operation.alg_ref();
        let le = operation.expected_le();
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
