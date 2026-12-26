// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Algorithm-typed signature bytes and the decipher containers.
//!
//! Binding a signature to the scheme that produced it keeps an RSA
//! signature from being handed where an ECDSA one is expected, and vice
//! versa. Generic consumers use `Alg: SignatureLength`. The constructor
//! reports [`SignatureError::Width`] for a mismatched encoding and
//! [`SignatureError::Degenerate`] for a zero RSA value or ECDSA component.
//! Once admitted, the signature retains the algorithm's structured parts.

use zeroize::ZeroizeOnDrop;

use crate::{ECDSA_P256_SIG_BYTES, ECDSA_P384_SIG_BYTES, RSA_3072_MODULUS_BYTES};

/// RSASSA-PKCS1-v1_5 over SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPkcs1Sha256;

/// RSASSA-PKCS1-v1_5 over SHA-384.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPkcs1Sha384;

/// RSASSA-PKCS1-v1_5 over SHA-512.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPkcs1Sha512;

/// RSASSA-PSS over SHA-256. The card performs the PSS encoding and the
/// private-key operation from the host-supplied digest; the salt is the
/// card's, so two signatures over the same digest differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPssSha256;

/// RSASSA-PSS over SHA-384 with MGF1-SHA-384 and a 48-byte salt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPssSha384;

/// RSASSA-PSS over SHA-512 with MGF1-SHA-512 and a 64-byte salt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPssSha512;

/// ECDSA over NIST P-384 (secp384r1), raw `r || s`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaP384;

/// ECDSA over NIST P-256 (secp256r1), raw `r || s`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaP256;

mod sealed {
    use super::{
        ECDSA_P256_SIG_BYTES, ECDSA_P384_SIG_BYTES, RSA_3072_MODULUS_BYTES, SignatureError,
    };

    pub trait Sealed {
        type Parts: Parts;
    }

    pub trait Parts: Clone + Eq {
        const WIDTH: usize;
        fn admit(bytes: Vec<u8>) -> Result<Self, SignatureError>;
        fn wire(&self) -> &[u8];

        fn into_wire(self) -> Vec<u8> {
            self.wire().to_vec()
        }
    }

    /// The modulus-wide RSA signature representative (RFC 8017 section 8).
    #[derive(Clone, PartialEq, Eq)]
    pub struct Representative(Box<[u8; RSA_3072_MODULUS_BYTES]>);

    impl Parts for Representative {
        const WIDTH: usize = RSA_3072_MODULUS_BYTES;

        fn admit(bytes: Vec<u8>) -> Result<Self, SignatureError> {
            let block: Box<[u8; RSA_3072_MODULUS_BYTES]> = bytes
                .into_boxed_slice()
                .try_into()
                .map_err(|bytes: Box<[u8]>| SignatureError::Width {
                    got: bytes.len(),
                    expected: Self::WIDTH,
                })?;
            if block.iter().all(|&b| b == 0) {
                return Err(SignatureError::Degenerate);
            }
            Ok(Self(block))
        }

        fn wire(&self) -> &[u8] {
            self.0.as_slice()
        }

        fn into_wire(self) -> Vec<u8> {
            let bytes: Box<[u8]> = self.0;
            bytes.into_vec()
        }
    }

    /// Raw ECDSA signatures encode the fixed-width integers r and s in order
    /// (PKCS#11 v2.40 mechanisms section 2.3.1).
    const COMPONENTS: usize = 2;

    #[derive(Clone, PartialEq, Eq)]
    pub struct Scalars<const N: usize>([[u8; N]; COMPONENTS]);

    impl<const N: usize> Parts for Scalars<N> {
        const WIDTH: usize = N * COMPONENTS;

        fn admit(bytes: Vec<u8>) -> Result<Self, SignatureError> {
            let width = SignatureError::Width {
                got: bytes.len(),
                expected: Self::WIDTH,
            };
            let ([r, s], []) = bytes.as_chunks::<N>() else {
                return Err(width);
            };
            if r.iter().all(|&b| b == 0) || s.iter().all(|&b| b == 0) {
                return Err(SignatureError::Degenerate);
            }
            Ok(Self([*r, *s]))
        }

        fn wire(&self) -> &[u8] {
            self.0.as_flattened()
        }
    }

    impl Sealed for super::RsaPkcs1Sha256 {
        type Parts = Representative;
    }
    impl Sealed for super::RsaPkcs1Sha384 {
        type Parts = Representative;
    }
    impl Sealed for super::RsaPkcs1Sha512 {
        type Parts = Representative;
    }
    impl Sealed for super::RsaPssSha256 {
        type Parts = Representative;
    }
    impl Sealed for super::RsaPssSha384 {
        type Parts = Representative;
    }
    impl Sealed for super::RsaPssSha512 {
        type Parts = Representative;
    }
    impl Sealed for super::EcdsaP384 {
        type Parts = Scalars<{ ECDSA_P384_SIG_BYTES / COMPONENTS }>;
    }
    impl Sealed for super::EcdsaP256 {
        type Parts = Scalars<{ ECDSA_P256_SIG_BYTES / COMPONENTS }>;
    }
}

use sealed::Parts as _;

/// The registered marker fixes the signature encoding at compile time.
pub trait SignatureLength: sealed::Sealed {
    /// Width of the complete signature on the wire.
    const SIG_BYTES: usize = Self::Parts::WIDTH;
}

impl<Alg: sealed::Sealed> SignatureLength for Alg {}

/// Structural refusal at the signature input boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    /// The supplied signature has the wrong width for the selected algorithm.
    Width {
        /// Observed wire length.
        got: usize,
        /// Registered wire length.
        expected: usize,
    },
    /// A zero RSA representative or a zero ECDSA component.
    Degenerate,
}

impl core::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Width { got, expected } => write!(
                f,
                "signature is {got} bytes, the algorithm fixes {expected}"
            ),
            Self::Degenerate => f.write_str("degenerate signature"),
        }
    }
}

impl core::error::Error for SignatureError {}

/// Structurally checked output. Authenticity requires a separate verification.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature<Alg: SignatureLength> {
    parts: Alg::Parts,
}

impl<Alg: SignatureLength> core::fmt::Debug for Signature<Alg> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Signature")
    }
}

impl<Alg: SignatureLength> Signature<Alg> {
    /// Admit a card response under the requested algorithm.
    ///
    /// # Errors
    /// Reject incorrect widths and zero representatives or components.
    pub fn from_card_bytes(bytes: Vec<u8>) -> Result<Self, SignatureError> {
        Alg::Parts::admit(bytes).map(|parts| Self { parts })
    }

    /// Borrow the algorithm's wire representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.parts.wire()
    }

    /// Encode the signature for an owning wire consumer.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.parts.into_wire()
    }

    /// Width on the wire.
    #[must_use]
    pub const fn len(&self) -> usize {
        Alg::SIG_BYTES
    }

    /// All supported algorithms require a nonempty signature.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

/// The cryptogram is not exactly one RSA-3072 modulus-wide block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptogramLengthError {
    /// The length that was offered.
    pub got: usize,
    /// The modulus width the decipher key fixes.
    pub expected: usize,
}

impl core::fmt::Display for CryptogramLengthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "cryptogram is {} bytes, the modulus is {} wide",
            self.got, self.expected
        )
    }
}

impl core::error::Error for CryptogramLengthError {}

/// An RSA cryptogram for PSO:DECIPHER: exactly one modulus-wide block.
///
/// The padding scheme inside the block is named by the algorithm
/// reference at the decipher call, not recoverable from the bytes, so
/// the type carries the one predicate the border can check -- the
/// RSA-3072 modulus width this crate commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaCryptogram {
    block: Box<[u8; RSA_3072_MODULUS_BYTES]>,
}

impl RsaCryptogram {
    /// Wrap an encrypted block, checking the modulus width.
    ///
    /// # Errors
    ///
    /// [`CryptogramLengthError`] when the length is not
    /// [`RSA_3072_MODULUS_BYTES`].
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, CryptogramLengthError> {
        let block = bytes
            .into_boxed_slice()
            .try_into()
            .map_err(|bytes: Box<[u8]>| CryptogramLengthError {
                got: bytes.len(),
                expected: RSA_3072_MODULUS_BYTES,
            })?;
        Ok(Self { block })
    }

    /// Borrow the cryptogram bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.block.as_slice()
    }
}

/// Plaintext recovered by PSO:DECIPHER.
///
/// The recovered content is the secret the whole decipher exists to
/// deliver, so the container zeroises its storage on drop and its
/// `Debug` shows only the length -- the same custody the transport
/// applies to the response body that carried it.
#[derive(ZeroizeOnDrop)]
pub struct RecoveredPlaintext {
    bytes: Vec<u8>,
}

impl RecoveredPlaintext {
    /// Wrap the card-recovered plaintext; only the decipher chain
    /// produces one.
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Borrow the recovered plaintext.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Plaintext length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `true` when the card returned no plaintext.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl core::fmt::Debug for RecoveredPlaintext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveredPlaintext")
            .field("len", &self.bytes.len())
            .finish()
    }
}

#[cfg(test)]
mod tests;
