// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Interface byte chain (`TAi`, `TBi`, `TCi`, `TDi`) and ISO 7816-3
//! Tables 7 & 8 physical parameter lookups for TA1.

use crate::format::Yi;
use crate::{NIBBLE_BITS, NIBBLE_MASK};

/// One row of ISO 7816-3 Table 7: an FI nibble value and the clock
/// parameters `Fi` (clock-rate conversion integer) and `f(max)`
/// (maximum clock frequency, in kHz) it selects.
const TA1_FI_TABLE: [(u8, u16, u32); TA1_FI_TABLE_LEN] = [
    (0, 372, 4_000),
    (1, 372, 5_000),
    (2, 558, 6_000),
    (3, 744, 8_000),
    (4, 1116, 12_000),
    (5, 1488, 16_000),
    (6, 1860, 20_000),
    (9, 512, 5_000),
    (10, 768, 7_500),
    (11, 1024, 10_000),
    (12, 1536, 15_000),
    (13, 2048, 20_000),
];
/// Number of defined (non-RFU) rows in ISO 7816-3 Table 7.
const TA1_FI_TABLE_LEN: usize = 12;

/// One row of ISO 7816-3 Table 8: a DI nibble value and the bit-rate
/// adjustment integer `Di` it selects.
const TA1_DI_TABLE: [(u8, u16); TA1_DI_TABLE_LEN] = [
    (1, 1),
    (2, 2),
    (3, 4),
    (4, 8),
    (5, 16),
    (6, 32),
    (7, 64),
    (8, 12),
    (9, 20),
];
/// Number of defined (non-RFU) rows in ISO 7816-3 Table 8.
const TA1_DI_TABLE_LEN: usize = 9;

/// Look up the `Fi` clock-rate conversion integer for an FI nibble
/// (ISO 7816-3 Table 7). `None` for the RFU indices.
const fn ta1_clock_rate_conversion_for(fi_index: u8) -> Option<u16> {
    let mut i = 0;
    while i < TA1_FI_TABLE_LEN {
        let (index, clock_rate_conversion, _) = TA1_FI_TABLE[i];
        if index == fi_index {
            return Some(clock_rate_conversion);
        }
        i += 1;
    }
    None
}

/// Look up the `f(max)` maximum clock frequency (kHz) for an FI
/// nibble (ISO 7816-3 Table 7). `None` for the RFU indices.
const fn ta1_max_frequency_khz_for(fi_index: u8) -> Option<u32> {
    let mut i = 0;
    while i < TA1_FI_TABLE_LEN {
        let (index, _, f_max_khz) = TA1_FI_TABLE[i];
        if index == fi_index {
            return Some(f_max_khz);
        }
        i += 1;
    }
    None
}

/// Look up the `Di` bit-rate adjustment integer for a DI nibble
/// (ISO 7816-3 Table 8). `None` for the RFU indices.
const fn ta1_bit_rate_adjustment_for(di_index: u8) -> Option<u16> {
    let mut i = 0;
    while i < TA1_DI_TABLE_LEN {
        let (index, bit_rate_adjustment) = TA1_DI_TABLE[i];
        if index == di_index {
            return Some(bit_rate_adjustment);
        }
        i += 1;
    }
    None
}

/// `TA_i` byte: bit-rate / clock parameters when in interface
/// group 1; subsequent groups define different per-protocol
/// parameters.
///
/// Refineid keeps the raw byte plus accessors for the standard
/// TA1 interpretation (FI / DI nibbles per ISO 7816-3
/// Table 7 / Table 8). For non-T0 protocols the `TAi` semantics
/// vary; consumers in those flows would use [`TaByte::as_byte`]
/// and decode per the relevant protocol's spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaByte(u8);

impl TaByte {
    /// Wrap a raw TA byte.
    #[must_use]
    pub const fn new(b: u8) -> Self {
        Self(b)
    }

    /// Raw wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self.0
    }

    /// FI nibble (high) -- clock-rate conversion integer for
    /// TA1 (ISO 7816-3 Table 7). Meaningful only for the first
    /// interface group; later groups reuse `TAi` for different
    /// protocol parameters.
    #[must_use]
    pub const fn fi_index(self) -> u8 {
        (self.0 >> NIBBLE_BITS) & NIBBLE_MASK
    }

    /// DI nibble (low) -- bit-rate adjustment integer for TA1
    /// (ISO 7816-3 Table 8).
    #[must_use]
    pub const fn di_index(self) -> u8 {
        self.0 & NIBBLE_MASK
    }

    /// TA1 clock-rate conversion integer `Fi`, looked up from the
    /// FI nibble (ISO 7816-3 Table 7). `None` for the RFU indices
    /// (7, 8, E, F). Meaningful only for the first interface group.
    #[must_use]
    pub const fn ta1_clock_rate_conversion(self) -> Option<u16> {
        ta1_clock_rate_conversion_for(self.fi_index())
    }

    /// TA1 maximum clock frequency `f(max)` in kHz, looked up from
    /// the FI nibble (ISO 7816-3 Table 7; kHz keeps the 7.5 MHz row
    /// integral). `None` for the RFU indices.
    #[must_use]
    pub const fn ta1_max_frequency_khz(self) -> Option<u32> {
        ta1_max_frequency_khz_for(self.fi_index())
    }

    /// TA1 bit-rate adjustment integer `Di`, looked up from the DI
    /// nibble (ISO 7816-3 Table 8). `None` for the RFU indices
    /// (0, A..=F). Meaningful only for the first interface group.
    #[must_use]
    pub const fn ta1_bit_rate_adjustment(self) -> Option<u16> {
        ta1_bit_rate_adjustment_for(self.di_index())
    }
}

/// `TB_i` byte: programming voltage / current parameters
/// (deprecated for modern cards; refineid carries the raw
/// byte without further decoding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TbByte(u8);

impl TbByte {
    /// Wrap a raw TB byte.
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

/// `TC_i` byte: per-protocol parameters. For TC1 the byte is the
/// "extra guard time" between successive characters; for
/// subsequent groups the meaning is protocol-specific.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcByte(u8);

impl TcByte {
    /// Wrap a raw TC byte.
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

/// `TD_i` byte: protocol indicator (low nibble) for the *current*
/// interface group, plus the next Y nibble (high) that picks
/// which interface bytes follow in the *next* group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdByte(u8);

impl TdByte {
    /// Wrap a raw TD byte.
    #[must_use]
    pub const fn new(b: u8) -> Self {
        Self(b)
    }

    /// Raw wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self.0
    }

    /// T-protocol indicator (low nibble): `0` = T=0, `1` =
    /// T=1, ..., `14` = T=14, `15` = reserved.
    #[must_use]
    pub const fn protocol_indicator(self) -> u8 {
        self.0 & NIBBLE_MASK
    }

    /// Y nibble (high): presence bitmap for the next interface
    /// group's (TA, TB, TC, TD) bytes.
    #[must_use]
    pub const fn next_yi(self) -> Yi {
        Yi::from_nibble(self.0 >> NIBBLE_BITS)
    }
}

/// One interface byte group (`TAi`, `TBi`, `TCi`, `TDi`).
///
/// Per ISO 7816-3 §8.2, an interface byte appears only if the
/// previous T0 (for group 1) or `TDi` (for groups 2+) signalled
/// it in the `Yi` nibble. Absent bytes are `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceByteGroup {
    /// TA: present iff the previous Yi had `ta_present()`.
    pub(crate) ta: Option<TaByte>,
    /// TB.
    pub(crate) tb: Option<TbByte>,
    /// TC.
    pub(crate) tc: Option<TcByte>,
    /// TD; when present, its `next_yi` continues the chain.
    pub(crate) td: Option<TdByte>,
}

impl InterfaceByteGroup {
    /// An interface group with no bytes present yet; the parser fills
    /// the fields the current `Yi` nibble marks as present.
    pub(crate) const fn empty() -> Self {
        Self {
            ta: None,
            tb: None,
            tc: None,
            td: None,
        }
    }

    /// TA for this group, when present.
    #[must_use]
    pub const fn ta(self) -> Option<TaByte> {
        self.ta
    }

    /// TB for this group, when present.
    #[must_use]
    pub const fn tb(self) -> Option<TbByte> {
        self.tb
    }

    /// TC for this group, when present.
    #[must_use]
    pub const fn tc(self) -> Option<TcByte> {
        self.tc
    }

    /// TD for this group; its `next_yi` continues the interface chain.
    #[must_use]
    pub const fn td(self) -> Option<TdByte> {
        self.td
    }
}
