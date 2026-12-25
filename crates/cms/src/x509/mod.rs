// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Minimal X.509 v3 certificate parser, scoped to what
//! card-status needs.
//!
//! Extracts: serial number, issuer DN bytes, subject DN bytes,
//! the subject's common name, the validity window, the CRL
//! distribution-point URLs, and the OCSP responder URLs carried
//! in v3 extensions.
//!
//! Layered on `ber`; no full ASN.1 stack pulled in. The
//! parser is deliberately narrow: it does **not** verify
//! signatures, does **not** parse public-key parameters (that
//! lives in `crypto::*` once the PIN-protected paths port), and
//! does **not** interpret name attributes beyond the subject CN.
//! Fields hold references into the input DER -- the caller owns
//! the backing buffer.

mod algorithm;
mod cert;
mod eku;
mod error;
mod extensions;
mod name;
mod owned;
mod path_extensions;
mod spki;
mod tbs;
mod verify;

/// X.509 validity / revocation instants are surfaced as the `der`
/// crate's [`DateTime`] (`der::DateTime`), re-exported here so the
/// whole workspace shares one canonical time type. Both `UTCTime`
/// (`17`) and `GeneralizedTime` (`18`) decode into it; the x509-cert
/// decoders normalise a `UTCTime` `YY` per RFC 5280 §4.1.2.5.1
/// (`YY < 50 -> 20YY`, else `19YY`).
///
/// `der::DateTime` is anchored to the Unix epoch, so its floor is
/// 1970-01-01 and it carries `Ord` / `unix_duration` directly. X.509
/// postdates 1970, so the floor never excludes a real certificate
/// instant.
pub use ::spki::der::DateTime;

pub use algorithm::{
    MessageSignatureAlgorithm, SignatureAlgorithm, extract_rsa_public_key,
    parse_hash_algorithm_identifier, parse_signature_algorithm_identifier,
};
pub use cert::Certificate;
pub use eku::{
    ExtendedKeyUsage, ExtendedKeyUsageMeta, ExtendedKeyUsageOwned, extract_extended_key_usage,
    extract_extended_key_usage_meta,
};
pub use error::{
    SIGNATURE_BIT_STRING_UNUSED_BITS, SerialNumber, SignatureOctets, SignedMessage,
    UnvalidatedSignature, X509ContextExplicit0, X509ContextExplicit3, X509Error,
};
pub use extensions::{
    BasicConstraints, ExtensionMeta, KeyUsage, KeyUsageMeta, extract_basic_constraints,
    extract_key_usage, extract_key_usage_meta,
};
pub use name::Name;
pub use owned::OwnedCert;
pub use path_extensions::{PathExtensionError, PathExtensionProfile, path_extension_profile};
pub use spki::{EcCurve, OwnedSpki, PublicKeyAlgorithm, SpkiDer, parse_subject_public_key_info};
pub use verify::{
    DigestCheckError, TbsSignature, VerifiableDigest, VerifyError, verify_tbs_signature,
};

#[cfg(test)]
use crate::oid::{Oid, known};
#[cfg(test)]
use extensions::{DER_BOOLEAN_FALSE, DER_BOOLEAN_TRUE, OID_KEY_USAGE, find_extension_with_meta};
#[cfg(test)]
use path_extensions::parse_path_basic_constraints;

#[cfg(test)]
mod tests;
