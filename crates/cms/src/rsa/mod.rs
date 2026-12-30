// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! RSA signature verification for certificates, documents and card responses.
//!
//! Public key operations use crypto-bigint. PKCS#1 v1.5 and RSA-PSS
//! verification follow RFC 8017 sections 8.2 and 8.1. Only the test
//! signer, compiled for tests and the testkit feature, uses a private key.

mod iso9796;
mod key;
mod pkcs1;
mod pss;

pub use iso9796::Iso9796Ds1Recovered;
pub use key::{
    RsaModulus, RsaModulusError, RsaPublicExponent, RsaPublicExponentError, RsaPublicKey,
    RsaVerifyError,
};
pub(crate) use pkcs1::{verify_pkcs1v15_sha384, verify_pkcs1v15_sha512};

#[cfg(any(test, feature = "testkit"))]
use iso9796::{
    ISO9796_DS1_EXPLICIT_TRAILER_LEN, ISO9796_DS1_IMPLICIT_TRAILER_LEN, ISO9796_DS1_LEADING_BYTE,
    ISO9796_DS1_LEADING_LEN, ISO9796_DS1_TRAILER_EXPLICIT_END, ISO9796_DS1_TRAILER_IMPLICIT_SHA1,
    ISO10118_HFI_SHA256, ISO10118_HFI_SHA384, ISO10118_HFI_SHA512,
};
#[cfg(any(test, feature = "testkit"))]
use key::{BITS_PER_BYTE, BOXED_UINT_LIMB_BITS};
#[cfg(any(test, feature = "testkit"))]
use pkcs1::{
    EMSA_PKCS1_V15_BLOCK_TYPE, EMSA_PKCS1_V15_LEADING_BYTE, EMSA_PKCS1_V15_PS_FILL,
    EMSA_PKCS1_V15_PS_OFFSET, EMSA_PKCS1_V15_SEPARATOR, SHA256_DIGEST_INFO, SHA384_DIGEST_INFO,
    SHA512_DIGEST_INFO,
};
#[cfg(any(test, feature = "testkit"))]
use pss::emsa_pss_encode;
#[cfg(any(test, feature = "testkit"))]
use refineid_digest::HashAlg;

#[cfg(test)]
use key::{BITS_PER_BYTE_USIZE, LEADING_ZERO_BYTE};
#[cfg(test)]
use pss::verify_pss_encoded;

/// RSA signing with a published test key, for fixtures only.
///
/// Compiled for this crate's tests and behind the `testkit` feature.
/// Signing is the textbook `m^d mod n` over `crypto-bigint`, with no
/// blinding and no CRT: the keys it holds are public test keys.
#[cfg(any(test, feature = "testkit"))]
#[allow(
    clippy::expect_used,
    reason = "testkit-only fixture signer; panics on invalid synthetic fixture"
)]
pub(crate) mod signing;

#[cfg(test)]
mod tests;
