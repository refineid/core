// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CMS `SignedData` parser (RFC 5652), scoped to one-signer
//! verification.
//!
//! Surface:
//!
//! - [`SignedData::parse`] -- accepts either the bare
//!   `SignedData` SEQUENCE or the outer `ContentInfo`-wrapped
//!   form.
//! - [`SignedData`] holds the encapsulated content when it is
//!   attached, the embedded certificates and revocation information,
//!   and the sole signerInfo with its signed and unsigned attributes.
//! - [`SignedData::verify`] verifies the signature and the
//!   `messageDigest` binding against attached content;
//!   [`SignedData::verify_detached`] does the same against content
//!   the caller supplies; [`SignedData::judge`] reports the content
//!   binding and the signature as two separate facts.
//!
//! The signerInfo's algorithms are refined at the border: the digest
//! algorithm is a SHA-2 [`HashAlgorithm`], the signature algorithm is
//! a [`SignatureScheme`] whose hash is the digest algorithm, and every
//! `AlgorithmIdentifier` carries exactly the parameters its RFC fixes.
//!
//! Not in scope: countersignatures and non-X.509 certificate
//! choices. Multiple signerInfos are rejected because every
//! caller in this crate verifies one unambiguous signer.

mod algorithm;
mod attributes;
mod error;
mod parse;
mod signer_info;
mod types;
mod verify;

pub use algorithm::{HashAlgorithm, SignatureScheme};
pub use error::{Asn1ContentExplicit0, Asn1ContentImplicit1, CmsError};
pub use types::{
    CmsAttribute, EncodedTlv, OwnedSignedData, RevocationInfo, RevocationInfoChoice, SignedData,
    SignerIdentifier, SignerInfo, SignerInfoFields,
};
pub use verify::SignerJudgement;

#[cfg(test)]
use types::CmsHelpers;

#[cfg(test)]
mod tests;
