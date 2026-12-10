// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! OS CSPRNG wrapper for nonces and random draws.

/// The OS CSPRNG error type.
pub type Failure = getrandom::Error;

/// Fill `buf` with OS CSPRNG bytes.
#[inline]
pub fn fill(buf: &mut [u8]) -> Result<(), Failure> {
    getrandom::fill(buf)
}

/// Draw a fresh `N`-byte array from the OS CSPRNG.
#[inline]
pub fn array<const N: usize>() -> Result<[u8; N], Failure> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}
