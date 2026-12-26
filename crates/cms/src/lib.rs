// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Strict-DER CMS `SignedData` parsing and offline signature verification.
//!
//! The host-side certificate and signature checks: X.509 parsing
//! and chain hops, CMS `SignedData` signer verification, and the RSA
//! and ECDSA primitives under them. Parsing uses [`refineid_ber`] and
//! [`spki::der`]; RSA verification builds on [`crypto_bigint`] and
//! NIST P-256 / P-384 ECDSA verification builds on [`p256`] and
//! [`p384`] with no platform crypto dependency, so every platform
//! verifies bytes identically.

pub mod container;
pub mod ecdsa;
#[cfg(test)]
mod hex;
pub mod identity;
pub mod oid;
pub mod rsa;
pub mod signed_data;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
mod verified;
pub mod x509;
pub use verified::VerifiedSignature;
