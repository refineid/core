// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! `CAdES`-B `SignedData`, signed by a card that holds the key.
//!
//! [`refineid_cms`] reads a `SignedData`; this writes one. The two are
//! separate because they have opposite problems. The reader is handed a
//! finished structure and must not trust it. The writer must produce
//! bytes another implementation will verify, and gets no second chance:
//! a signature over the wrong octets is indistinguishable from a
//! tampered document.
//!
//! # Why the API is in two halves
//!
//! The signature comes from the card, which is on the other side of a
//! PIN prompt and an APDU exchange. So the structure cannot be built in
//! one call: [`signed_attributes`] produces exactly the octets to be
//! hashed and sent to PSO:CDS, and [`signed_data`] takes the signature
//! back and assembles the result. Nothing in between touches a key.
//!
//! # The trap in RFC 5652 section 5.4
//!
//! `signedAttrs` appears in `SignerInfo` under an implicit `[0]` tag,
//! but the octets that get signed are the *same attributes re-tagged as
//! a universal SET*. Sign the implicit `[0]` form and every verifier
//! rejects it. [`ToBeSigned`] therefore hands out the universal SET
//! form and [`signed_data`] re-tags for the structure, so the two can
//! never be confused at a call site.
//!
//! # Conformance
//!
//! - RFC 5652 (CMS): `SignedData`, `SignerInfo`, `Attribute`.
//! - RFC 5035 (ESS): `SigningCertificateV2`, mandatory for `CAdES`.
//! - ETSI EN 319 122-1 (`CAdES`): the baseline B-B profile is
//!   `content-type` + `message-digest` + `signing-time` +
//!   `signing-certificate-v2`, which is what this builds.
//!
//! Long-term levels (B-T and up) add a timestamp token as an unsigned
//! attribute. Not built here: a timestamp needs a TSA round trip, which
//! is a network operation and belongs above this module.

mod assemble;
mod attributes;
mod types;

pub use assemble::{ArchiveInputV3, archive_input_v3, signed_data, signed_data_archived};
pub use attributes::{ecdsa_signature_to_cms, signed_attributes};
pub use types::{
    DigestAlgorithm, Encapsulation, SignatureAlgorithm, SignerParameters, SigningTime, ToBeSigned,
};

#[cfg(test)]
use crate::ber::tlv;
#[cfg(test)]
use types::{TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE};

#[cfg(test)]
mod tests;

/// End-to-end interoperability against OpenSSL.
///
/// Structural tests prove the encoder agrees with its author. These
/// prove it agrees with an independent implementation, which is the
/// only thing that matters for a signature format: the verifier is
/// never us.
///
/// Ignored by default because they shell out to `openssl`. Run with:
///
/// ```text
/// cargo test -p refineid-lib-core --lib sign::cades::openssl -- --ignored
/// ```
#[cfg(test)]
mod openssl_interop;
