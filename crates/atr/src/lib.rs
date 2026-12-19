// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO 7816-3 §8 ATR (Answer to Reset) parsing as a typed
//! structure.
//!
//! The card emits an ATR as soon as the host issues a reset
//! (cold or warm). It's the *first* protocol layer a host sees
//! and carries the information the host needs before sending
//! its first APDU: which transmission convention (direct /
//! inverse bit order), which T-protocol(s), what timing
//! parameters, and which historical bytes (vendor / application
//! identification).
//!
//! Wire shape per ISO 7816-3 §8:
//!
//! ```text
//!   TS   T0   [TA1 [TB1 [TC1 [TD1]]]]                     <- interface group 1
//!             [TA2 [TB2 [TC2 [TD2]]]]                     <- interface group 2 (if TD1.Yi set)
//!             ...                                          <- chain via TDi.next_yi
//!        <historical-bytes: K bytes>                       <- K from T0 low nibble
//!        [TCK]                                             <- iff any TDi protocol != T=0
//! ```
//!
//! Where:
//!
//! - **TS** picks the bit-order convention: `3Bh` direct or
//!   `3Fh` inverse.
//! - **T0** packs two values: the Y1 nibble (which of `TA1` /
//!   `TB1` / `TC1` / `TD1` follow) and the K nibble (how many
//!   historical bytes after the interface chain).
//! - Each **`TDi`** byte's *high nibble* is the next group's `Yi`
//!   (chaining); its *low nibble* names the T-protocol that the
//!   *previous* group's parameters belong to.
//! - **TCK** is an XOR checksum byte present only when any
//!   protocol indicator was non-zero (i.e., not pure T=0).
//!
//! Refineid's typed parse decomposes the wire bytes into the
//! [`Atr`] structure at construction. Consumers read typed
//! fields ([`Atr::convention`], [`Atr::historical_bytes`], ...)
//! instead of reaching into the byte sequence.

mod atr;
mod data_objects;
mod error;
pub mod fineid;
mod format;
mod historical;
mod interface;

pub use atr::Atr;
pub use data_objects::{
    CardCapabilities, CardServiceData, CountryIndicator, HistoricalDataObject, StatusIndicator,
};
pub use error::{AtrError, CompactTlvError};
pub use format::{Convention, T0, TckByte, Yi};
#[cfg(test)]
use format::{YI_TA_BIT, YI_TB_BIT, YI_TC_BIT, YI_TD_BIT};
#[cfg(test)]
use historical::{
    CATEGORY_COMPACT_TLV, CTLV_TAG_CARD_SERVICE, CTLV_TAG_COUNTRY, CTLV_TAG_PRE_ISSUING,
    CTLV_TAG_STATUS,
};
pub use historical::{CompactTlv, HistoricalBytes};
pub use interface::{InterfaceByteGroup, TaByte, TbByte, TcByte, TdByte};

/// Low-nibble mask: ISO 7816-3/-4 pack a 4-bit value in the low
/// nibble of a byte.
pub(crate) const NIBBLE_MASK: u8 = 0x0F;
/// Nibble width in bits, for splitting a byte into its high and low
/// nibbles.
pub(crate) const NIBBLE_BITS: u32 = 4;

/// Minimum ATR length per ISO 7816-3 §8.1: TS + T0 = 2 bytes.
pub const ATR_MIN_LEN: usize = 2;

/// Maximum ATR length per ISO/IEC 7816-3 section 8.1: TS, T0, the
/// interface bytes, up to 15 historical bytes, and TCK together must not
/// exceed 33 bytes.
pub const ATR_MAX_LEN: usize = 33;

/// The shortest well-formed ATR (ISO 7816-3 §8.1 minimum: TS + T0).
///
/// Direct-convention TS and a format byte of `0` -- Y1 nibble `0`
/// (no interface bytes) and K nibble `0` (no historical bytes), so
/// no TCK. The canonical valid-ATR placeholder for transports and
/// fakes that need *some* well-formed ATR without asserting on its
/// content -- so call sites never spell raw ATR bytes inline.
pub const MINIMAL_DIRECT_ATR: [u8; ATR_MIN_LEN] = [
    Convention::Direct.as_ts(),
    T0 {
        y1: Yi::from_nibble(0),
        historical_byte_count: 0,
    }
    .as_byte(),
];

#[cfg(test)]
mod tests;
