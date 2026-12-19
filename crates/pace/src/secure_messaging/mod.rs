// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO 7816-4 secure messaging over the AES-256 session keys PACE
//! produces (BSI TR-03110-3 section F).
//!
//! A wrapped command sets the secure-messaging class, steps the send
//! sequence counter, encrypts any command data into a cryptogram
//! object, protects the expected-length byte, and appends a
//! message-authentication object over the counter, padded header, and
//! objects. A wrapped response is authenticated the same way before its
//! cryptogram is decrypted and its status object is read. A failed
//! authentication breaks the channel.
//!
//! [`SmTransport`] is itself a card transport, so the layers above it
//! see an ordinary transport and the secure-messaging mechanics stay
//! invisible. Credential commands are protected the same way and remain
//! consumed exactly once end to end.

mod channels;
mod error;
mod framing;
mod transport;

#[cfg(test)]
mod tests;

pub use error::{PoisonedTransport, SmError};
pub use transport::SmTransport;

#[cfg(any(test, feature = "testkit"))]
pub(crate) use framing::{
    HEADER_LEN, PADDING_INDICATOR, TAG_CRYPTOGRAM, TAG_CRYPTOGRAM_ODD, TAG_MAC, TAG_PROTECTED_LE,
    TAG_PROTECTED_STATUS, iso7816_4_pad, iso7816_4_unpad,
};

#[cfg(test)]
use crate::crypto::symmetric::{
    AES_BLOCK, Aes256Key, aes256_cbc_encrypt_no_padding, aes256_cmac_truncated,
    aes256_ecb_encrypt_block,
};
#[cfg(test)]
use crate::handshake::{PaceSession, SessionKeys, Ssc};
#[cfg(test)]
use framing::{
    LE_ALL_BYTES, MAC_LEN, PAD_MARKER, SM_READ_BINARY_MAX_LE, decode_short_apdu,
    split_protected_read,
};
