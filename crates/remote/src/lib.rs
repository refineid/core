// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed reader operations and signing requests shared by `refineid-pkcs11`, `refineid-doc-sign`,
//! and remote RAPP requesters.
//!
//! This crate holds transport-independent dispatch and zero-crypto
//! signing-request vocabulary (`SignatureRequest`, `SignaturePayload`,
//! `SignatureScheme`, `RsaPkcs1Hash`, `RsaPkcs1Digest`, `Sha2Alg`,
//! `Sha2Digest`, `UnnamedDigest`, `DigestLength`, `DisplayText`,
//! `RemoteKeyProfile`, and `RemoteSignatureAlgorithm`) so PKCS#11 and
//! document signing can exchange validated signing requests with a remote
//! host without depending on Noise, sockets, or the full RAPP protocol
//! engine (`refineid-rapp`).
//!
//! No CAN, PIN, or PUK value has any representation here: RAPP never
//! transports them.

mod display;
mod error;
mod reader;
mod registry;
mod signing;

pub use display::{DISPLAY_TEXT_MAX, DisplayText};
pub use error::RemoteOperationError;
pub use reader::{DocumentReader, ReaderOperation};
pub use registry::{RemoteKeyProfile, RemoteSignatureAlgorithm};
pub use signing::{
    DigestLength, RsaPkcs1Digest, RsaPkcs1Hash, SHA224_LEN, Sha2Alg, Sha2Digest, Sha256, Sha384,
    Sha512, SignaturePayload, SignatureRequest, SignatureScheme, UnnamedDigest, UnvalidatedDigest,
};

#[cfg(test)]
mod tests;
