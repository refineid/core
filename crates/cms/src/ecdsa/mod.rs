// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ECDSA signature verification over NIST P-256 and P-384.
//!
//! A key is accepted only on a named curve this module supports, P-256
//! (`secp256r1`) or P-384 (`secp384r1`), referenced by its OID (RFC 5480
//! sec. 2.1.1: PKIX keys use `namedCurve`, and explicit `ECParameters`
//! are refused).
//!
//! Curve arithmetic, SEC 1 point validation, and prehash ECDSA
//! verification delegate to [`p256::ecdsa`] and [`p384::ecdsa`] (both
//! configured with `NORMALIZE_S = false`, accepting standard X.509 / CMS
//! / PKCS#11 signatures across the full `[1, n-1]` scalar range).
//! Deterministic RFC 6979 test signing behind `testkit` delegates to
//! `ecdsa::hazmat::sign_prehashed_rfc6979`.

mod point;
mod verify;

pub(crate) use point::extract_ec_pubkey;
pub use point::{EcdsaError, Sec1ParseError, Sec1UncompressedPoint};
pub(crate) use verify::{EcdsaDigest, verify_prehashed};

#[cfg(any(test, feature = "testkit"))]
use point::{NamedCurve, P256_FIELD_LEN, P384_FIELD_LEN};
#[cfg(any(test, feature = "testkit"))]
use verify::pad_scalar;

#[cfg(test)]
use point::SEC1_UNCOMPRESSED_TAG;
#[cfg(test)]
use verify::VerifiedPublicKey;

/// Test-only deterministic RFC 6979 ECDSA signing backed by [`ecdsa`],
/// [`p256`], and [`p384`].
///
/// Compiled only for unit tests and the `testkit` feature; never linked
/// into production builds.
#[cfg(any(test, feature = "testkit"))]
#[allow(
    clippy::expect_used,
    reason = "testkit-only fixture signer; panics on invalid synthetic fixture"
)]
pub(crate) mod signing;

#[cfg(test)]
mod tests;
