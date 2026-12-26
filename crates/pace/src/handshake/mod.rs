// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The PACE handshake driver.
//!
//! PACE authenticates a card session from a password before any
//! application command is exchanged; the FINEID cards require it on the
//! contactless interface. The citizen cards take the Card Access Number
//! as the password; the organizational cards take PIN 1 or PIN 2
//! instead (FINEID S1 v4.0, organizational cards, section 2.1, and
//! FINEID S4-2 v4.0 section 6), or the PUK to unblock a PIN (BSI
//! TR-03110-3 sections B.7.1 and B.14.1). This driver runs
//! `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (BSI TR-03110-3 section A.5, ICAO
//! Doc 9303 Part 11 section 4.4) over the standardized domain parameter
//! the card's EF.CardAccess lists, preferring NIST P-384, then
//! brainpoolP384r1, then NIST P-256. On success it returns the two
//! session keys and the initial send sequence counter for the
//! secure-messaging layer.
//!
//! The wire flow is `MSE:Set AT` followed by four `GENERAL AUTHENTICATE`
//! rounds: fetch and decrypt the card nonce; map the nonce to a session
//! generator; agree an ephemeral shared point; and exchange and verify
//! mutual authentication tokens. With a PIN or the PUK as the password
//! the card spends a try on a failed handshake, so `MSE:Set AT`'s answer
//! is read as the credential's tries left and the retry floor decides
//! before the first `GENERAL AUTHENTICATE` is sent.

mod password;
mod probe;
mod protocol;
mod session;

#[cfg(test)]
mod tests;

pub use password::{
    OpenedByCan, OpenedByMrz, OpenedByPin1, OpenedByPin2, OpenedByPuk, PacePassword,
    Pin2PresentationSpent,
};
pub use probe::{
    OrganizationalPasswordSlot, classify_contactless_card, probe_organizational_password_status,
};
pub(crate) use protocol::random_scalar_mod_n;
pub use protocol::{check_org_recovery, run_pace};
pub use session::{PaceError, PaceSession, Ssc};

#[cfg(any(test, feature = "testkit"))]
pub(crate) use protocol::{encode_auth_token, scalar_from_nonce};
pub(crate) use session::SessionKeys;

#[cfg(test)]
use crate::crypto::curve::Point;
#[cfg(test)]
use crate::crypto::symmetric::{KdfParam, aes256_cmac_truncated, kdf_aes256};
#[cfg(test)]
use crate::rng;
#[cfg(test)]
use elliptic_curve::{NonZeroScalar, Scalar};
#[cfg(test)]
use password::sealed::Password;
#[cfg(test)]
use protocol::{
    MAX_SCALAR_DRAW_ATTEMPTS, reject_reflection, run_mutual_authentication, run_pace_drawing,
};
#[cfg(test)]
use session::{Completed, PaceMidwayState};

use refineid_ber::BerTag;

use crate::crypto::symmetric::{AES_BLOCK, CMAC_TAG_TRUNCATED};

/// Dynamic-authentication-data template tag, wrapping every round's
/// payload (BSI TR-03110-3 section A.5).
pub(crate) struct DynamicAuthData;
impl BerTag for DynamicAuthData {
    const TAG: u16 = 0x7C;
}

/// The card's encrypted-nonce response payload.
pub(crate) struct EncryptedNonce;
impl BerTag for EncryptedNonce {
    const TAG: u16 = 0x80;
}

/// The card's mapping-data response.
pub(crate) struct MappingDataOut;
impl BerTag for MappingDataOut {
    const TAG: u16 = 0x82;
}

/// The card's key-agreement response.
pub(crate) struct KeyAgreeOut;
impl BerTag for KeyAgreeOut {
    const TAG: u16 = 0x84;
}

/// The card's authentication-token response.
pub(crate) struct AuthTokenOut;
impl BerTag for AuthTokenOut {
    const TAG: u16 = 0x86;
}

/// Password reference for the Machine Readable Zone (MRZ) key (BSI
/// TR-03110-3 section B.14.1; ICAO Doc 9303 Part 11 section 4.4.4).
pub const PASSWORD_REF_MRZ: u8 = 0x01;

/// Password reference for the printed Card Access Number (BSI
/// TR-03110-3 section B.14.1).
pub const PASSWORD_REF_CAN: u8 = 0x02;

/// The tries a PIN of the organizational card starts with (FINEID S4-2
/// v4.0 sections 4.3.1 and 4.3.3). `MSE:Set AT` answers success, rather
/// than a counter, while a PIN still has them (BSI TR-03110-3 section
/// B.14.1).
const ORGANIZATIONAL_PIN_INITIAL_TRIES: u8 = 5;

/// The tries the PUK of the organizational card starts with (FINEID S4-2
/// v4.0 section 4.3.2), which `MSE:Set AT` answers as success in the same
/// way.
const ORGANIZATIONAL_PUK_INITIAL_TRIES: u8 = 5;

/// `MSE:Set AT` warning: the password is deactivated (BSI TR-03110-3
/// section B.14.1).
const SW_PASSWORD_DEACTIVATED: u16 = 0x6283;

/// All-zero initialisation vector for the encrypted-nonce decryption
/// (BSI TR-03110-3 section A.5.1.2).
const BSI_TR03110_ZERO_IV_VALUE: u128 = 0;
pub(crate) const BSI_TR03110_ZERO_IV: [u8; AES_BLOCK] = BSI_TR03110_ZERO_IV_VALUE.to_be_bytes();

/// The longest encrypted nonce accepted. The chip chooses the nonce
/// length as a multiple of the block size (ICAO Doc 9303 Part 11 section
/// 4.4.3.3); the citizen cards send one AES block and the
/// organizational card two. Four blocks bound what is buffered.
const NONCE_MAX_LEN: usize = 4 * AES_BLOCK;

/// The radix of one nonce octet in the big-endian integer the nonce
/// encodes.
const OCTET_RADIX: u64 = 1 << u8::BITS;

/// The card's mutual-authentication token length.
const AUTH_TOKEN_LEN: usize = CMAC_TAG_TRUNCATED;

/// Mechanism-reference object tag inside `MSE:Set AT`.
pub(crate) const TAG_MSE_MECHANISM: u8 = 0x80;
/// Password-reference object tag inside `MSE:Set AT`.
pub(crate) const TAG_MSE_PASSWORD: u8 = 0x83;
/// Domain-reference object tag inside `MSE:Set AT`.
pub(crate) const TAG_MSE_DOMAIN: u8 = 0x84;
/// The dynamic-authentication-data envelope tag as a one-byte value.
pub(crate) const TAG_DYNAMIC_AUTH: u8 = 0x7C;
/// Map-nonce request object tag: the terminal's ephemeral public key.
pub(crate) const TAG_MAP_PCD_PUBLIC: u8 = 0x81;
/// Key-agreement request object tag: the terminal's ephemeral public
/// key.
pub(crate) const TAG_KEY_AGREE_PCD_PUBLIC: u8 = 0x83;
/// Mutual-authentication request object tag: the terminal's token.
pub(crate) const TAG_AUTH_TOKEN_PCD: u8 = 0x85;
/// Public-key data template tag (BSI TR-03110-3 section B.7).
const TAG_PUBLIC_KEY_TEMPLATE: u16 = 0x7F49;
/// ASN.1 universal object-identifier tag.
const TAG_ASN1_OID: u8 = 0x06;
/// EC-point object tag inside the public-key template.
const TAG_PUBLIC_KEY_POINT: u8 = 0x86;
