// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CPace: Balanced Password-Authenticated Key Exchange over Ristretto255.
//!
//! Implements a balanced PAKE over Curve25519 using the prime-order Ristretto255
//! group abstraction. Provides mathematical immunity against offline dictionary
//! attacks across untrusted relays: an observer sees only uniform curve points
//! and cannot verify candidate 6-digit codes offline.

use core::fmt;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use hmac::Hmac;
use hmac::digest::{KeyInit as HmacKeyInit, Mac};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    BinaryFrame, OFFER_ID_SIZE, OfferId, PairingSecret, WIRE_VERSION, WireValue,
    encode_deterministic_cbor,
};

/// Suite identifier for RAPP CPaceRistretto255 KC2 profile with Noise_XXpsk3.
pub const CPACE_KC2_SUITE: &str =
    "CPACE-RISTR255-SHA512-RAPP-KC2 + Noise_XXpsk3_25519_ChaChaPoly_SHA512";

/// Byte length of an encoded CPace public point.
pub const CPACE_POINT_SIZE: usize = 32;

/// Byte length of a CPace KC2 mutual confirmation tag (FIRST32 of HMAC-SHA-512).
pub const CPACE_TAG_SIZE: usize = 32;

/// Byte length of the caller-supplied CPace scalar randomness (wide reduction).
pub const CPACE_RANDOM_SIZE: usize = 64;

/// Byte length of the CPace intermediate session key (ISK, SHA-512 output).
pub const CPACE_ISK_SIZE: usize = 64;

/// Byte length of the pseudorandom key (PRK) from HKDF-Extract-SHA512.
pub const CPACE_PRK_SIZE: usize = 64;

/// Byte length of the pre-shared key (PSK) output from HKDF-Expand-SHA512.
pub const CPACE_PSK_SIZE: usize = 32;

/// Byte length of a CPace confirmation key (K_A, K_B) from HKDF-Expand-SHA512.
pub const CPACE_CONFIRMATION_KEY_SIZE: usize = 32;

/// Byte length of the CPace KC2 transcript hash ($TH$).
pub const CPACE_TRANSCRIPT_HASH_SIZE: usize = 64;

/// Byte length of a CPace Step 1 frame payload ($Y_A$).
pub const CPACE_STEP1_MSG_SIZE: usize = CPACE_POINT_SIZE;

/// Byte length of a CPace Step 2 frame payload ($Y_B \parallel T_B$).
pub const CPACE_STEP2_MSG_SIZE: usize = CPACE_POINT_SIZE + CPACE_TAG_SIZE;

/// Byte length of a CPace Step 3 frame payload ($T_A$).
pub const CPACE_STEP3_MSG_SIZE: usize = CPACE_TAG_SIZE;

/// Domain separator for CPace Ristretto255 group environment (draft-irtf-cfrg-cpace-21).
const CPACE_RISTRETTO255_DSI: &[u8] = b"CPaceRistretto255";
/// Domain separator for intermediate session key derivation (draft-irtf-cfrg-cpace-21).
const CPACE_RISTRETTO255_ISK_DSI: &[u8] = b"CPaceRistretto255_ISK";
/// SHA-512 input block size in bytes (draft-irtf-cfrg-cpace-21).
const SHA512_INPUT_BLOCK_SIZE: usize = 128;
/// Pairing context array domain identifier (RAPP v26.11.8 §6.1.1).
const CPACE_CONTEXT_DOMAIN: &str = "rapp-pairing-context";
/// Domain separation prefix for KC2 transcript hash ($TH$).
const CPACE_TRANSCRIPT_PREFIX: &[u8] = b"rapp-cpace-transcript";
/// HKDF info string for PSK derivation.
const CPACE_HKDF_PSK_INFO: &[u8] = b"rapp-noise-psk";
/// HKDF info string for Initiator confirmation key ($K_A$) derivation.
const CPACE_HKDF_CONFIRM_A_KEY_INFO: &[u8] = b"rapp-cpace-confirm-a-key";
/// HKDF info string for Responder confirmation key ($K_B$) derivation.
const CPACE_HKDF_CONFIRM_B_KEY_INFO: &[u8] = b"rapp-cpace-confirm-b-key";
/// Domain prefix for Initiator confirmation tag ($T_A$) HMAC input.
const CPACE_CONFIRM_A_TAG_PREFIX: &[u8] = b"rapp-cpace-confirm-a";
/// Domain prefix for Responder confirmation tag ($T_B$) HMAC input.
const CPACE_CONFIRM_B_TAG_PREFIX: &[u8] = b"rapp-cpace-confirm-b";

type HmacSha512 = Hmac<Sha512>;

/// CPace PAKE protocol failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpaceError {
    /// The entered pairing code is not six symbols of the pairing-code
    /// alphabet (RAPP v26.11.8 section 3.1).
    InvalidCode,
    /// Random scalar generation produced an invalid/zero scalar.
    InvalidScalar,
    /// The peer's public group element is malformed or not on the curve.
    InvalidPoint,
    /// The derived shared point is the group identity element.
    IdentitySharedPoint,
    /// The derived generator point is the group identity element (abort on identity).
    IdentityGenerator,
    /// Mutual confirmation tag ($T_A$ or $T_B$) verification failed.
    ConfirmationTagMismatch,
    /// A CPace frame or byte slice has the wrong size, or a frame could not be encoded.
    MalformedFrame,
}

impl fmt::Display for CpaceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCode => formatter.write_str("invalid pairing code"),
            Self::InvalidScalar => formatter.write_str("failed to sample valid scalar"),
            Self::InvalidPoint => {
                formatter.write_str("peer group element is invalid or not canonical")
            }
            Self::IdentitySharedPoint => {
                formatter.write_str("derived shared point is group identity")
            }
            Self::IdentityGenerator => {
                formatter.write_str("derived generator point is group identity")
            }
            Self::ConfirmationTagMismatch => formatter.write_str("CPace confirmation tag mismatch"),
            Self::MalformedFrame => formatter.write_str("malformed CPace binary frame"),
        }
    }
}

impl core::error::Error for CpaceError {}

/// Symbols of the pairing code, in order: Crockford's Base32 alphabet
/// without `I`, `L`, `O` and `U` (RAPP v26.11.8 section 3.1).
pub const PAIRING_CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Symbols in a complete pairing code (RAPP v26.11.8 section 3.1).
pub const PAIRING_CODE_LENGTH: usize = 6;
/// Separator the display inserts between groups (RAPP v26.11.8 section 3.2).
const PAIRING_CODE_GROUP_SEPARATOR: char = ' ';
/// Separator a user may type between groups (RAPP v26.11.8 section 3.1).
const PAIRING_CODE_TYPED_SEPARATOR: char = '-';

/// A complete pairing code: exactly six uppercase symbols of
/// [`PAIRING_CODE_ALPHABET`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PairingCode([u8; PAIRING_CODE_LENGTH]);

impl PairingCode {
    /// Parse an entered code: folds lowercase to uppercase, drops spaces
    /// and hyphens, and refuses anything else (RAPP v26.11.8 section 3.1).
    ///
    /// # Errors
    /// [`CpaceError::InvalidCode`] for a symbol outside the alphabet or a
    /// symbol count other than six.
    pub fn parse(entered: &str) -> Result<Self, CpaceError> {
        // Built in place, so every early return drops and zeroizes the
        // symbols collected so far.
        let mut code = Self([0_u8; PAIRING_CODE_LENGTH]);
        let mut count = 0_usize;
        for symbol in entered
            .chars()
            .filter(|c| *c != PAIRING_CODE_GROUP_SEPARATOR && *c != PAIRING_CODE_TYPED_SEPARATOR)
        {
            let byte =
                u8::try_from(symbol.to_ascii_uppercase()).map_err(|_| CpaceError::InvalidCode)?;
            if !PAIRING_CODE_ALPHABET.contains(&byte) {
                return Err(CpaceError::InvalidCode);
            }
            let slot = code.0.get_mut(count).ok_or(CpaceError::InvalidCode)?;
            *slot = byte;
            count += 1;
        }
        if count != PAIRING_CODE_LENGTH {
            return Err(CpaceError::InvalidCode);
        }
        Ok(code)
    }

    /// The password octets: the UTF-8 encoding of the six uppercase
    /// symbols (RAPP v26.11.8 section 3.1).
    const fn as_prs(&self) -> &[u8; PAIRING_CODE_LENGTH] {
        &self.0
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PairingCode([redacted])")
    }
}

mod primitives;
mod protocol;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vector_tests;

pub(crate) use primitives::hmac_sha512;
pub use primitives::{
    CpaceKc2Keys, calculate_confirmation_tag, calculate_generator_kc2, calculate_isk,
    calculate_transcript_hash_v2, derive_kc2_keys, encode_leb128_len, encode_pairing_context_v2,
    generator_string, hkdf_expand_sha512_32, hkdf_extract_sha512, lv_cat, prepend_len,
    sample_scalar_canonical, sample_scalar_wide, standard_pairing_context_v2, transcript_ir,
    verify_tag_constant_time,
};
pub use protocol::{
    CpaceKc2Initiator, CpaceKc2Responder, CpaceKc2ResponderWaiting, decode_kc2_step1_frame,
    decode_kc2_step2_frame, decode_kc2_step3_frame, encode_kc2_step1_frame, encode_kc2_step2_frame,
    encode_kc2_step3_frame,
};
