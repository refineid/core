// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The PACE password key of a PIN or the PUK.
//!
//! The FINEID organizational cards authenticate the PACE channel with
//! PIN 1 or PIN 2 in place of the Card Access Number (FINEID S1 v4.0,
//! organizational cards, section 2.1), and with the PUK, whose identifier
//! the card lists beside the PINs' (FINEID S4-2 v4.0 sections 4.2 and 6),
//! to unblock a PIN (BSI TR-03110-3 sections B.7.1 and B.14.1). PACE
//! never sends the password: both sides derive `K_pi = KDF_pi(pi)` from
//! it and the card encrypts its nonce under that key (BSI TR-03110-3
//! sections 4.2 and A.2.3). This module derives `K_pi` here, inside the
//! crate that owns the digits, so the PACE handshake receives the derived
//! key and never the credential.
//!
//! The password encoding of a PIN and of the PUK is its character string,
//! each character one ISO/IEC 8859-1 octet (BSI TR-03110-3 table 5 and
//! appendix D.2.1.4). The ASCII digits a validated credential holds are
//! their own ISO/IEC 8859-1 octets, so the encoding is the validated
//! digits as they stand -- the same encoding the Card Access Number
//! uses.

use core::fmt;

use sha2::{Digest as _, Sha256};
use zeroize::ZeroizeOnDrop;

use crate::credentials::{Pin1, Pin2, Puk};

/// Length of the PACE password key for an AES-256 mechanism: the whole
/// SHA-256 output (BSI TR-03110-3 section A.2.3.2).
pub const PACE_PASSWORD_KEY_LEN: usize = 32;

/// The 32-bit big-endian counter that selects the password key in the
/// PACE key-derivation function, `KDF_pi(pi) = KDF(f(pi), 3)` (BSI
/// TR-03110-3 section A.2.3).
const KDF_COUNTER_PASSWORD: u32 = 3;

/// `K_pi`, the AES-256 key a PACE handshake decrypts the card's nonce
/// with, derived from a PIN or the PUK.
///
/// Secret custody: it determines the credential by exhaustive search over
/// the digit space, so it is treated as the credential itself. Not
/// `Clone` or `Copy`, zeroized on drop, redacted from every formatter, and
/// produced only by [`Pin1::pace_password_key`],
/// [`Pin2::pace_password_key`] and [`Puk::pace_password_key`]. Its one
/// consumer is the PACE handshake.
#[derive(ZeroizeOnDrop)]
pub struct PacePasswordKey([u8; PACE_PASSWORD_KEY_LEN]);

impl PacePasswordKey {
    /// `SHA-256(digits || 00000003)`, the key-derivation function of BSI
    /// TR-03110-3 section A.2.3 with the password counter, for an AES-256
    /// mechanism.
    fn derive(digits: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(digits);
        hasher.update(KDF_COUNTER_PASSWORD.to_be_bytes());
        Self(hasher.finalize().into())
    }

    /// Borrow the key bytes for the PACE nonce decryption.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PACE_PASSWORD_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for PacePasswordKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PacePasswordKey([redacted])")
    }
}

impl Pin1 {
    /// The PACE password key for this PIN 1, for a PACE handshake that
    /// authenticates the channel with PIN 1.
    #[must_use]
    pub fn pace_password_key(&self) -> PacePasswordKey {
        PacePasswordKey::derive(self.digits())
    }
}

impl Pin2 {
    /// The PACE password key for this PIN 2, for a PACE handshake that
    /// authenticates the channel with PIN 2.
    #[must_use]
    pub fn pace_password_key(&self) -> PacePasswordKey {
        PacePasswordKey::derive(self.digits())
    }
}

impl Puk {
    /// The PACE password key for this PUK, for a PACE handshake that
    /// authenticates the channel with the PUK.
    #[must_use]
    pub fn pace_password_key(&self) -> PacePasswordKey {
        PacePasswordKey::derive(self.digits())
    }
}

#[cfg(test)]
mod tests;
