// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{digest, hash_named, scs_name};
use refineid_digest::HashAlg;

/// Digest computation delegates to the shared algorithm.
#[test]
fn compute_digest() {
    assert_eq!(
        digest(HashAlg::Sha256, b"abc"),
        refineid_digest::Sha256::of(b"abc").as_bytes()
    );
}

/// The three served spellings parse; anything else does not.
#[test]
fn exact_spellings_parse() {
    for (name, hash) in [
        ("SHA256", HashAlg::Sha256),
        ("SHA384", HashAlg::Sha384),
        ("SHA512", HashAlg::Sha512),
    ] {
        assert_eq!(hash_named(name), Some(hash), "{name}");
        assert_eq!(scs_name(hash), name, "{name:?}");
    }
    for name in ["", "SHA1", "sha256", "SHA-256", "SHA224", "MD5"] {
        assert_eq!(hash_named(name), None, "{name:?}");
    }
}
