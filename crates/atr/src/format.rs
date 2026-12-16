// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ATR framing bytes per ISO 7816-3 §8: the TS transmission
//! convention, the `Yi` presence bitmap, the T0 format byte, and
//! the TCK check character.

use core::fmt;

use crate::{NIBBLE_BITS, NIBBLE_MASK};

/// TS byte values per ISO 7816-3 §8.1.
///
/// `3Bh` selects direct convention (LSB first, positive logic);
/// every FINEID card uses this.
const TS_DIRECT: u8 = 0x3B;
/// TS byte for inverse convention (MSB first, inverse logic) per
/// ISO 7816-3 §8.1. Encountered only on legacy GSM/SIM cards.
const TS_INVERSE: u8 = 0x3F;

/// Transmission convention per ISO 7816-3 §8.1: the first byte
/// of the ATR fixes which bit order the rest of the
/// communication uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Convention {
    /// `TS = 3Bh` -- direct convention. LSB first on the wire;
    /// state Z = logic 1; positive logic for bit values. Used by
    /// every FINEID card and the overwhelming majority of cards
    /// in production.
    Direct,
    /// `TS = 3Fh` -- inverse convention. MSB first; state A =
    /// logic 1; inverse logic. Legacy GSM / SIM cards used this;
    /// modern smartcards rarely do.
    Inverse,
}

impl Convention {
    /// Decode the TS byte. `None` for any value that isn't a
    /// valid convention indicator.
    #[must_use]
    pub const fn from_ts(ts: u8) -> Option<Self> {
        match ts {
            TS_DIRECT => Some(Self::Direct),
            TS_INVERSE => Some(Self::Inverse),
            _ => None,
        }
    }

    /// Re-emit the TS wire byte.
    #[must_use]
    pub const fn as_ts(self) -> u8 {
        match self {
            Self::Direct => TS_DIRECT,
            Self::Inverse => TS_INVERSE,
        }
    }
}

impl fmt::Display for Convention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => write!(f, "direct"),
            Self::Inverse => write!(f, "inverse"),
        }
    }
}

/// Yi nibble bit selecting `TA_{i+1}` presence (bit b5 of the
/// source T0 / `TDi` byte).
pub(crate) const YI_TA_BIT: u8 = 0b0001;
/// Yi nibble bit selecting `TB_{i+1}` presence.
pub(crate) const YI_TB_BIT: u8 = 0b0010;
/// Yi nibble bit selecting `TC_{i+1}` presence.
pub(crate) const YI_TC_BIT: u8 = 0b0100;
/// Yi nibble bit selecting `TD_{i+1}` presence (which chains the
/// next interface group).
pub(crate) const YI_TD_BIT: u8 = 0b1000;

/// `Y_i` nibble (high nibble of T0 / `TDi`): 4-bit bitmap of which
/// of TA, TB, TC, TD follow in the *next* interface group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Yi(u8);

impl Yi {
    /// Wrap the low 4 bits of a byte as a Yi nibble. Bits above
    /// b4 are masked off so callers can pass either the raw
    /// high nibble of T0/TDi (which already lives in bits b8..b5
    /// of the source byte) or a pre-shifted value.
    #[must_use]
    pub const fn from_nibble(nibble: u8) -> Self {
        Self(nibble & NIBBLE_MASK)
    }

    /// `true` if `TA_{i+1}` follows the parent T0 / `TD_i` byte.
    /// Encoded as bit b5 of the source byte (b1 of the nibble).
    #[must_use]
    pub const fn ta_present(self) -> bool {
        self.0 & YI_TA_BIT != 0
    }

    /// `true` if TB_{i+1} follows.
    #[must_use]
    pub const fn tb_present(self) -> bool {
        self.0 & YI_TB_BIT != 0
    }

    /// `true` if TC_{i+1} follows.
    #[must_use]
    pub const fn tc_present(self) -> bool {
        self.0 & YI_TC_BIT != 0
    }

    /// `true` if TD_{i+1} follows -- which chains another
    /// interface group after the current one.
    #[must_use]
    pub const fn td_present(self) -> bool {
        self.0 & YI_TD_BIT != 0
    }

    /// `true` if any of TA / TB / TC / TD is present (i.e. the
    /// current group has at least one byte).
    #[must_use]
    pub const fn any_present(self) -> bool {
        self.0 != 0
    }

    /// Raw nibble value (4 bits).
    #[must_use]
    pub const fn as_nibble(self) -> u8 {
        self.0
    }
}

/// T0 byte: the format character per ISO 7816-3 §8.2.
///
/// `T0` packs the first Y nibble (which interface bytes of
/// group 1 follow) and the count of historical bytes that
/// appear after the interface byte chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct T0 {
    /// High nibble: Y1, the presence bitmap for group 1's
    /// (TA1, TB1, TC1, TD1) interface bytes.
    pub(crate) y1: Yi,
    /// Low nibble: K, the count of historical bytes following
    /// the interface byte chain. Range 0..=15 by construction.
    pub(crate) historical_byte_count: u8,
}

impl T0 {
    /// Decode the T0 byte into its two nibbles.
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        Self {
            y1: Yi::from_nibble(b >> NIBBLE_BITS),
            historical_byte_count: b & NIBBLE_MASK,
        }
    }

    /// Y1: which of group 1's (TA1, TB1, TC1, TD1) interface bytes follow.
    #[must_use]
    pub const fn y1(self) -> Yi {
        self.y1
    }

    /// K: the count of historical bytes after the interface chain (0..=15).
    #[must_use]
    pub const fn historical_byte_count(self) -> u8 {
        self.historical_byte_count
    }

    /// Re-emit the wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        (self.y1.as_nibble() << NIBBLE_BITS) | (self.historical_byte_count & NIBBLE_MASK)
    }
}

/// TCK (check character) per ISO 7816-3 §8.2.5: XOR of T0
/// through the last historical byte equals TCK. Present only
/// when any `TDi` indicated a protocol other than T=0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TckByte(u8);

impl TckByte {
    /// Wrap a raw TCK byte.
    #[must_use]
    pub const fn new(b: u8) -> Self {
        Self(b)
    }

    /// Raw wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self.0
    }
}
