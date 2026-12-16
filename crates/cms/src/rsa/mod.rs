// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! RSA-PKCS1v15-SHA256 signature verification.
//!
//! Just enough RSA to verify a CRL or OCSP response signed by
//! the DVV CA chain. No key generation, no signing, no
//! private-key handling -- this module never holds a secret. The
//! one exception is the test signer in `signing`, compiled only
//! for tests and the `testkit` feature, which signs with a
//! published test key.
//!
//! Builds on `crypto-bigint`'s `BoxedUint` + `BoxedMontyForm`
//! for arbitrary-precision modular exponentiation. Padding +
//! `DigestInfo` matching follow RFC 8017 §8.2.
//!
//! Constant-time hardening is *not* a goal here -- this verifier
//! only sees CA-published signatures, so timing leaks on the
//! padding/DigestInfo compare don't reveal anything secret.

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
use pss::emsa_pss_sha256_encode;
#[cfg(any(test, feature = "testkit"))]
use refineid_digest::HashAlg;

#[cfg(test)]
use key::{BITS_PER_BYTE_USIZE, LEADING_ZERO_BYTE};
#[cfg(test)]
use pss::{SHA256_OUTPUT_BYTES, verify_pss_encoded_sha256};
#[cfg(test)]
use refineid_digest::{SHA384_LEN, SHA512_LEN};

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
