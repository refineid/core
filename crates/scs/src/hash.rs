// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The SCS digest-name gate: the protocol's exact spellings to the
//! shared [`HashAlg`](refineid_digest::HashAlg).
//!
//! Matching is exact: the surface accepts SHA-256, SHA-384 and
//! SHA-512 spelled exactly so (v1.3 sec.2.5.2; SHA-1 support was
//! removed in v1.2). The value that crosses is the shared algorithm
//! type, so its digest length rides along by construction.

use refineid_digest::HashAlg;

/// The protocol's SHA-1 spelling.
const SHA1_NAME: &str = "SHA1";

/// The protocol's SHA-256 spelling.
const SHA256_NAME: &str = "SHA256";

/// The protocol's SHA-384 spelling.
const SHA384_NAME: &str = "SHA384";

/// The protocol's SHA-512 spelling.
const SHA512_NAME: &str = "SHA512";

/// Parse the protocol's digest-name spelling; `None` when the surface
/// does not serve it.
#[must_use]
pub fn hash_named(name: &str) -> Option<HashAlg> {
    match name {
        SHA256_NAME => Some(HashAlg::Sha256),
        SHA384_NAME => Some(HashAlg::Sha384),
        SHA512_NAME => Some(HashAlg::Sha512),
        _ => None,
    }
}

/// The protocol's digest-name spelling for `hash`.
#[must_use]
pub const fn scs_name(hash: HashAlg) -> &'static str {
    match hash {
        HashAlg::Sha1 => SHA1_NAME,
        HashAlg::Sha256 => SHA256_NAME,
        HashAlg::Sha384 => SHA384_NAME,
        HashAlg::Sha512 => SHA512_NAME,
    }
}

/// Compute the digest of `data` with `hash`.
#[must_use]
pub fn digest(hash: HashAlg, data: &[u8]) -> Vec<u8> {
    hash.digest(data)
}

#[cfg(test)]
mod tests;
