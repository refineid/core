// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Algorithm-typed byte containers.
//!
//! Binding ciphertext and message-authentication bytes to the algorithm
//! that produced them makes a cross-algorithm mix a compile error: a
//! CBC ciphertext cannot be handed to a routine expecting some other
//! mode, and a truncated CMAC tag cannot stand in for a full one.

use core::marker::PhantomData;

/// Marker for AES-CBC ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AesCbc;

/// Marker for an AES-CMAC tag truncated to the secure-messaging length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmacAesTruncated;

/// Ciphertext bytes bound to the cipher that produced them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ciphertext<Alg> {
    bytes: Vec<u8>,
    algorithm: PhantomData<fn() -> Alg>,
}

impl<Alg> Ciphertext<Alg> {
    /// Wrap ciphertext bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            algorithm: PhantomData,
        }
    }

    /// Borrow the ciphertext bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Message-authentication bytes bound to the algorithm that produced
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mac<Alg> {
    bytes: Vec<u8>,
    algorithm: PhantomData<fn() -> Alg>,
}

impl<Alg> Mac<Alg> {
    /// Wrap message-authentication bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            algorithm: PhantomData,
        }
    }

    /// Borrow the message-authentication bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
