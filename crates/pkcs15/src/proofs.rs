// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Kani proof harnesses for the PKCS#15 parsing borders.
//!
//! The `TokenInfo.version` INTEGER decodes to a `u32` exactly when it
//! fits one and is refused otherwise, and the password length range
//! holds its predicate for every pair of bounds. The EF.TokenInfo and
//! EF.AOD parsers build their child lists in vectors whose symbolic
//! execution does not finish at a bound that reaches an accepted object,
//! so those parsers are left to the fuzz target.

use refineid_ber::BerError;

use crate::PasswordLengthRange;
use crate::token_info::unsigned_version;

/// Longest version INTEGER content the version harness decodes: one
/// octet past the five octets a minimal DER encoding of `u32::MAX`
/// (leading zero sign octet plus four magnitude octets, X.690 section 8.3.2)
/// takes.
const MAX_VERSION_OCTETS: usize = 6;

/// Most-significant sign bit of an ASN.1 DER INTEGER content octet
/// (ITU-T X.690 section 8.3.3).
const DER_INTEGER_SIGN_BIT: u8 = 0x80;

/// Every prefix of `storage`, shortest first: each of concrete length
/// and symbolic contents.
fn prefixes<const N: usize>(storage: &[u8; N]) -> impl Iterator<Item = &[u8]> {
    (0..=N).map(|len| &storage[..len])
}

/// Independent X.690 section 8.3.2 specification of the canonical big-endian
/// magnitude of a non-negative DER `INTEGER` that fits in `u32`, or `None`
/// when `content` is empty, negative, non-minimal, or exceeds `u32::MAX`.
fn canonical_u32_magnitude(content: &[u8]) -> Option<&[u8]> {
    let (&first, rest) = content.split_first()?;
    if first & DER_INTEGER_SIGN_BIT != 0 {
        return None;
    }
    let magnitude = if first == 0 {
        match rest.first() {
            None => content,
            Some(&next) if next & DER_INTEGER_SIGN_BIT != 0 => rest,
            Some(_) => return None,
        }
    } else {
        content
    };
    (magnitude.len() <= core::mem::size_of::<u32>()).then_some(magnitude)
}

#[kani::proof]
fn version_fits_or_is_refused() {
    let storage: [u8; MAX_VERSION_OCTETS] = kani::any();
    for content in prefixes(&storage) {
        let expected = canonical_u32_magnitude(content);
        match unsigned_version(content) {
            Ok(version) => {
                assert!(expected.is_some());
                if let Some(magnitude) = expected {
                    let wire = version.to_be_bytes();
                    assert!(wire.ends_with(magnitude));
                    assert!(
                        wire[..wire.len() - magnitude.len()]
                            .iter()
                            .all(|&octet| octet == 0)
                    );
                }
            }
            Err(error) => assert!(expected.is_none() && error == BerError::IntegerOutOfRange),
        }
    }
}

#[kani::proof]
fn length_range_predicate() {
    let min: u8 = kani::any();
    let max: u8 = kani::any();
    match PasswordLengthRange::new(min, max) {
        Some(range) => {
            assert!(min >= 1 && min <= max);
            assert!(range.contains(range.min()) && range.contains(range.max()));
            assert!(range.intersection(range) == Some(range));
        }
        None => assert!(min == 0 || min > max),
    }
}
