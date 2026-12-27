// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card-side signing and RSA decipher for FINEID.
//!
//! The card holds the private key and performs the private-key
//! operation; the host computes the digest and drives the MANAGE
//! SECURITY ENVIRONMENT / PERFORM SECURITY OPERATION choreography. The
//! shape follows the card family the session resolved (see
//! [`SignScheme`]): the citizen card loads the digest with PSO:HASH and
//! signs an empty PSO:CDS, while the organizational card carries the
//! digest inline in a single PSO:CDS and issues no PSO:HASH. Both
//! families set the digital-signature template for either key. The
//! signing commands carry no credential material and use the plain
//! transport path.
//!
//! A signature is made through a [`SigningKey`]. The authentication key
//! is named with PIN 1 already verified by the caller. The qualified key
//! exists only where PIN 2 was presented for it, and only in the
//! directory it lives in -- DF.ESIGN on the organizational card: from
//! [`SignOps::unlock_qualified_key`], which enters that directory and
//! sends VERIFY PIN 2 there, from [`QualifiedSignSession::open`] paired
//! with [`QualifiedSignSession::sign_once`] for split-call native ABIs
//! that separate PIN authentication from signing while keeping the
//! verified transport sealed against intervening commands, or from
//! [`Pin2ChannelSignOps::qualified_key_after_pin2_pace`] on a secure
//! channel PIN 2 itself opened, which enters the directory and sends no
//! PIN at all. A channel the Card Access Number or PIN 1 opened has no
//! such method, so it cannot reach the qualified key without a VERIFY.
//!
//! The pre-hashed signing chains all fit the short-form command:
//! RSASSA-PKCS1-v1_5 and RSASSA-PSS over SHA-256, SHA-384, or SHA-512
//! for the RSA keys, and ECDSA over P-256 (SHA-256) or P-384 (SHA-256
//! or SHA-384) for the newer keys. PSS is a
//! card-native scheme -- the card applies the padding from the digest, so
//! the choreography is the pre-hashed chain with a different algorithm
//! reference, not a host-encoded block.
//!
//! RSA decipher is the other private-key operation here: `decipher_rsa`
//! sets the confidentiality template and ships the modulus-wide cryptogram
//! by command chaining (its data field exceeds the short form), and the
//! card returns the recovered plaintext.

pub mod commands;
pub mod container;
pub mod dispatch;
mod ops;
mod prehash;
mod qualified;
mod scheme;
mod signing_key;

#[cfg(test)]
use commands::SHA384_LEN;
pub use container::{
    CryptogramLengthError, EcdsaP256, EcdsaP384, RecoveredPlaintext, RsaCryptogram, RsaPkcs1Sha256,
    RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256, RsaPssSha384, RsaPssSha512, Signature,
    SignatureError, SignatureLength,
};
pub use ops::SignOps;
pub use prehash::{DegeneratePrehash, P384_ORDER_BYTES, P384PrehashInt};
pub use qualified::{
    Pin2ChannelError, Pin2ChannelSignOps, QualifiedSignSession, QualifiedUnlockError,
};
use refineid_pkcs15::KeyReference;
pub use scheme::{
    ECDSA_P256_SIG_BYTES, ECDSA_P384_SIG_BYTES, ESTONIAN_QUALIFIED_KEY_REF, KEY_REF_AUTH,
    KEY_REF_SIGN, KeyRef, ORG_QUALIFIED_KEY_REF, RSA_3072_MODULUS_BYTES, RSA_3072_SIG_BYTES,
    SignError, SignScheme,
};
pub use signing_key::SigningKey;

/// How [`SigningKey`] identifies the key reference passed to MSE:SET.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyTarget {
    /// Fixed FINEID or default EstEID 2025 authentication or
    /// qualified-signature key role.
    Fixed(KeyRef),
    /// Key reference discovered from the card's EF.PrKDF.
    Directory(KeyReference),
}

#[cfg(test)]
mod tests;
