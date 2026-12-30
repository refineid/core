// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed [`Atr`] parser, accessors, wire-byte serialization, and
//! uppercase-hex `Display`.

use core::fmt;

use crate::error::AtrError;
use crate::format::{Convention, T0, TckByte};
use crate::historical::HistoricalBytes;
use crate::interface::{InterfaceByteGroup, TaByte, TbByte, TcByte, TdByte};
use crate::{ATR_MAX_LEN, ATR_MIN_LEN};

/// Protocol indicator value for character-oriented T=0 (ISO/IEC 7816-3
/// section 8.2.3).
const PROTOCOL_T0: u8 = 0;
/// Width of the leading TS convention byte (ISO/IEC 7816-3 section 8.1).
const TS_LEN: usize = 1;

/// Parsed ATR (Answer to Reset) per ISO 7816-3 §8.
///
/// Construction via [`Atr::new`] parses the wire bytes into the
/// structured form below; the constructor is the trust boundary.
/// Consumers read typed fields rather than reaching into the
/// byte sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Atr {
    /// TS: transmission convention (direct / inverse).
    convention: Convention,
    /// T0: Y1 nibble (which interface bytes follow) + K nibble
    /// (count of historical bytes).
    t0: T0,
    /// Interface byte chain (TA1/TB1/TC1/TD1, then groups 2+
    /// per each `TDi.next_yi` until a `TDi` without TD-present
    /// terminates the chain).
    interface_groups: Vec<InterfaceByteGroup>,
    /// Historical bytes (K of them, K from T0's low nibble).
    historical: HistoricalBytes,
    /// TCK: present iff any interface group's `TDi` indicated a
    /// protocol != T=0.
    tck: Option<TckByte>,
}

impl Atr {
    /// Parse a wire ATR into the typed structure.
    ///
    /// # Errors
    /// [`AtrError`] when the bytes don't satisfy the ISO 7816-3
    /// §8 structure: out-of-range length, unknown TS, truncated
    /// chain, missing TCK, etc.
    pub fn new<B: AsRef<[u8]>>(input: B) -> Result<Self, AtrError> {
        let bytes = input.as_ref();
        // TS and T0.
        let (&[ts, t0_byte], _) = bytes
            .split_first_chunk::<ATR_MIN_LEN>()
            .ok_or(AtrError::TooShort { got: bytes.len() })?;
        if bytes.len() > ATR_MAX_LEN {
            return Err(AtrError::TooLong { got: bytes.len() });
        }
        let convention = Convention::from_ts(ts).ok_or(AtrError::InvalidConvention { got: ts })?;
        let t0 = T0::from_byte(t0_byte);
        let mut idx = ATR_MIN_LEN;

        // Interface byte chain. Y_i starts from T0.y1; each
        // TDi.next_yi chains the next group; absent TDi
        // terminates the chain.
        let mut interface_groups: Vec<InterfaceByteGroup> = Vec::new();
        let mut yi = t0.y1;
        let mut any_non_t0_protocol = false;

        while yi.any_present() {
            let mut group = InterfaceByteGroup::empty();

            if yi.ta_present() {
                let b = *bytes.get(idx).ok_or(AtrError::TruncatedAtInterfaceBytes)?;
                group.ta = Some(TaByte::new(b));
                idx = idx.saturating_add(1);
            }
            if yi.tb_present() {
                let b = *bytes.get(idx).ok_or(AtrError::TruncatedAtInterfaceBytes)?;
                group.tb = Some(TbByte::new(b));
                idx = idx.saturating_add(1);
            }
            if yi.tc_present() {
                let b = *bytes.get(idx).ok_or(AtrError::TruncatedAtInterfaceBytes)?;
                group.tc = Some(TcByte::new(b));
                idx = idx.saturating_add(1);
            }
            if yi.td_present() {
                let b = *bytes.get(idx).ok_or(AtrError::TruncatedAtInterfaceBytes)?;
                let td = TdByte::new(b);
                idx = idx.saturating_add(1);
                if td.protocol_indicator() != PROTOCOL_T0 {
                    any_non_t0_protocol = true;
                }
                let next = td.next_yi();
                group.td = Some(td);
                interface_groups.push(group);
                yi = next;
            } else {
                interface_groups.push(group);
                break;
            }
        }

        // Historical bytes
        let k = usize::from(t0.historical_byte_count);
        let hist_end = idx
            .checked_add(k)
            .ok_or(AtrError::TruncatedAtHistoricalBytes)?;
        let hist_slice = bytes
            .get(idx..hist_end)
            .ok_or(AtrError::TruncatedAtHistoricalBytes)?;
        let historical = HistoricalBytes::from_bytes(hist_slice.to_vec());
        idx = hist_end;

        // TCK present iff any non-T=0 protocol was seen.
        let tck = if any_non_t0_protocol {
            let tck_byte = *bytes.get(idx).ok_or(AtrError::MissingTck)?;
            // ISO 7816-3 §8.2.5: TCK is chosen so the XOR of T0 through
            // TCK inclusive (TS excluded) is zero. A non-zero residue is a
            // corrupt ATR, not a card we can trust to identify.
            let checksummed = bytes.get(TS_LEN..=idx).ok_or(AtrError::MissingTck)?;
            let residue = checksummed.iter().fold(0_u8, |acc, &byte| acc ^ byte);
            if residue != 0 {
                return Err(AtrError::TckMismatch {
                    expected: residue ^ tck_byte,
                    got: tck_byte,
                });
            }
            idx = idx.saturating_add(1);
            Some(TckByte::new(tck_byte))
        } else {
            None
        };

        if idx != bytes.len() {
            return Err(AtrError::TrailingBytes {
                expected_end: idx,
                got: bytes.len(),
            });
        }

        Ok(Self {
            convention,
            t0,
            interface_groups,
            historical,
            tck,
        })
    }

    /// Windows PC/SC ISO 14443-4 envelope. The same framing can also
    /// contain storage-card data. It does not identify a document.
    /// <https://learn.microsoft.com/windows-hardware/drivers/nfc/pc-sc-interface>
    #[must_use]
    pub fn has_contactless_envelope(&self) -> bool {
        let [first, second] = self.interface_groups() else {
            return false;
        };
        self.convention == Convention::Direct
            && self
                .interface_groups
                .iter()
                .all(|g| g.ta.is_none() && g.tb.is_none() && g.tc.is_none())
            && first.td.map(TdByte::protocol_indicator) == Some(PROTOCOL_T0)
            && second.td.map(TdByte::protocol_indicator) == Some(1)
    }

    /// Transmission convention from the TS byte.
    #[must_use]
    pub const fn convention(&self) -> Convention {
        self.convention
    }

    /// T0 byte unpacked (Y1 + K nibbles).
    #[must_use]
    pub const fn t0(&self) -> T0 {
        self.t0
    }

    /// Interface byte chain (groups 1..N).
    #[must_use]
    pub fn interface_groups(&self) -> &[InterfaceByteGroup] {
        &self.interface_groups
    }

    /// Historical bytes (K bytes from T0's K nibble).
    #[must_use]
    pub const fn historical_bytes(&self) -> &HistoricalBytes {
        &self.historical
    }

    /// TCK byte; `None` when only T=0 was indicated (TCK is
    /// absent from the wire form per ISO 7816-3 §8.2.5).
    #[must_use]
    pub const fn tck(&self) -> Option<TckByte> {
        self.tck
    }

    /// Re-emit the wire bytes from the typed structure.
    ///
    /// Useful for byte-equality comparison against reference ATR
    /// tables without losing the typed shape downstream.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ATR_MAX_LEN);
        out.push(self.convention.as_ts());
        out.push(self.t0.as_byte());
        for group in &self.interface_groups {
            if let Some(ta) = group.ta {
                out.push(ta.as_byte());
            }
            if let Some(tb) = group.tb {
                out.push(tb.as_byte());
            }
            if let Some(tc) = group.tc {
                out.push(tc.as_byte());
            }
            if let Some(td) = group.td {
                out.push(td.as_byte());
            }
        }
        out.extend_from_slice(self.historical.as_bytes());
        if let Some(tck) = self.tck {
            out.push(tck.as_byte());
        }
        out
    }

    /// `true` if any interface group indicated a protocol
    /// other than T=0. When `false`, only T=0 was advertised
    /// and the ATR has no TCK byte.
    #[must_use]
    pub fn supports_non_t0_protocol(&self) -> bool {
        self.interface_groups.iter().any(|g| {
            g.td.is_some_and(|td| td.protocol_indicator() != PROTOCOL_T0)
        })
    }
}

impl fmt::Display for Atr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.to_wire_bytes().iter().enumerate() {
            if i > 0 {
                write!(f, " ")?;
            }
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}
