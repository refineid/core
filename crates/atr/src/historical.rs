// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ATR historical bytes and ISO 7816-4 §8.1.1 compact-TLV decoding.

use crate::data_objects::{
    CardCapabilities, CardServiceData, CountryIndicator, HistoricalDataObject, StatusIndicator,
};
use crate::error::CompactTlvError;
use crate::{NIBBLE_BITS, NIBBLE_MASK};

/// Historical-bytes category indicator selecting compact-TLV
/// format (ISO 7816-4 §8.1); every FINEID card uses this.
pub(crate) const CATEGORY_COMPACT_TLV: u8 = 0x80;

/// Length of the historical-bytes category indicator (ISO/IEC 7816-4 section 8.1).
const CATEGORY_INDICATOR_LEN: usize = 1;

/// Historical bytes per ISO 7816-4 §8 (the trailing K bytes of
/// the ATR).
///
/// The first byte is the *category indicator*; values:
///
/// - `00h`: status indicator follows directly (no category-
///   length structure).
/// - `10h`: a single DIR data reference follows.
/// - `80h`: compact-TLV format (every FINEID card uses this).
/// - `81h..8Fh`: reserved.
/// - other: proprietary.
///
/// Refineid keeps the raw historical bytes plus accessors for
/// the category indicator and the compact-TLV walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalBytes {
    /// Raw historical-byte payload extracted from the ATR, length 0..=15.
    bytes: Vec<u8>,
}

impl HistoricalBytes {
    /// Wrap historical-byte bytes parsed out of an ATR.
    pub(crate) const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Borrow the raw historical bytes (TS / T0 / interface
    /// bytes / TCK excluded).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Number of historical bytes (matches T0's `K` low
    /// nibble).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `true` when the card emitted zero historical bytes
    /// (`K = 0`); rare but spec-allowed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Category indicator (the first byte) per ISO 7816-4 §8.1.
    /// `None` when the historical bytes are empty.
    #[must_use]
    pub fn category_indicator(&self) -> Option<u8> {
        self.bytes.first().copied()
    }

    /// `true` when the category indicator is `80h` (compact-TLV
    /// format follows). FINEID cards always use this.
    #[must_use]
    pub fn is_compact_tlv(&self) -> bool {
        self.category_indicator() == Some(CATEGORY_COMPACT_TLV)
    }

    /// Walk the compact-TLV body (after the `80h` category indicator) and
    /// yield each `(tag, value)` pair per ISO 7816-4 §8.1.1.2, failing
    /// closed when an entry's declared length extends past the historical
    /// bytes. Returns an empty `Ok(Vec::new())` when the historical bytes
    /// are not in compact-TLV format.
    ///
    /// # Errors
    /// Returns [`CompactTlvError::Truncated`] when a compact-TLV entry
    /// declares more value bytes than remain in the historical bytes.
    pub fn try_compact_tlv_entries(&self) -> Result<Vec<CompactTlv>, CompactTlvError> {
        if !self.is_compact_tlv() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut idx = CATEGORY_INDICATOR_LEN;
        while idx < self.bytes.len() {
            let entry_offset = idx;
            let Some(&header) = self.bytes.get(idx) else {
                break;
            };
            idx = idx.saturating_add(1);
            let tag = header >> NIBBLE_BITS;
            let len = usize::from(header & NIBBLE_MASK);
            let remaining = self.bytes.len().saturating_sub(idx);
            let Some(value_end) = idx.checked_add(len) else {
                return Err(CompactTlvError::Truncated {
                    offset: entry_offset,
                    declared_len: len,
                    remaining,
                });
            };
            let Some(value) = self.bytes.get(idx..value_end) else {
                return Err(CompactTlvError::Truncated {
                    offset: entry_offset,
                    declared_len: len,
                    remaining,
                });
            };
            out.push(CompactTlv {
                tag,
                value: value.to_vec(),
            });
            idx = value_end;
        }
        Ok(out)
    }

    /// Walk the compact-TLV body (after the `80h` category
    /// indicator) and yield each `(tag, value)` pair per ISO
    /// 7816-4 §8.1.1.2. Empty when the historical bytes aren't
    /// in compact-TLV format or when a compact-TLV entry is truncated.
    ///
    /// Prefer [`Self::try_compact_tlv_entries`] when distinguishing a
    /// truncated entry from absent historical objects matters.
    #[must_use]
    pub fn compact_tlv_entries(&self) -> Vec<CompactTlv> {
        self.try_compact_tlv_entries().unwrap_or_default()
    }

    /// Walk the compact-TLV body and lift each entry into a typed
    /// [`HistoricalDataObject`] (the generic ISO 7816-4 §8.1.1
    /// interpretation). Empty when the historical bytes aren't in
    /// compact-TLV format.
    #[must_use]
    pub fn data_objects(&self) -> Vec<HistoricalDataObject> {
        self.compact_tlv_entries()
            .iter()
            .map(CompactTlv::interpret)
            .collect()
    }
}

/// One compact-TLV entry from [`HistoricalBytes::compact_tlv_entries`].
///
/// Compact-TLV encodes `(tag, length)` into a single byte (high
/// nibble = tag 0..=15, low nibble = length 0..=15); the value
/// bytes follow. Known compact-TLV tags per ISO 7816-4 §8.1.1:
///
/// - Tag `1` -- country code / national-use marker.
/// - Tag `2` -- issuer identification number.
/// - Tag `3` -- card service data byte.
/// - Tag `4` -- initial access data.
/// - Tag `5` -- card issuer's data.
/// - Tag `6` -- pre-issuing data.
/// - Tag `7` -- card capabilities.
/// - Tag `8` -- status indicator (LCS byte + SW1-SW2 form).
///
/// [`CompactTlv::interpret`] lifts the raw `(tag, value)` into the
/// typed [`HistoricalDataObject`] using the **generic ISO** meaning
/// (card-agnostic); a card-specific layer reads issuer-proprietary
/// interiors on top of that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactTlv {
    /// Tag (0..=15) from the header's high nibble.
    pub(crate) tag: u8,
    /// Value bytes (length from the header's low nibble).
    pub(crate) value: Vec<u8>,
}

/// Compact-TLV tag for the country/issuer indicator (ISO 7816-4 §8.1.1).
pub(crate) const CTLV_TAG_COUNTRY: u8 = 0x1;
/// Compact-TLV tag for the issuer identification number.
const CTLV_TAG_ISSUER_ID: u8 = 0x2;
/// Compact-TLV tag for the card service data byte.
pub(crate) const CTLV_TAG_CARD_SERVICE: u8 = 0x3;
/// Compact-TLV tag for the initial access data.
const CTLV_TAG_INITIAL_ACCESS: u8 = 0x4;
/// Compact-TLV tag for the card issuer's data.
const CTLV_TAG_CARD_ISSUER: u8 = 0x5;
/// Compact-TLV tag for the pre-issuing data (issuer-proprietary
/// interior).
pub(crate) const CTLV_TAG_PRE_ISSUING: u8 = 0x6;
/// Compact-TLV tag for the card capabilities bitfields.
const CTLV_TAG_CARD_CAPABILITIES: u8 = 0x7;
/// Compact-TLV tag for the status indicator (LCS / SW1-SW2).
pub(crate) const CTLV_TAG_STATUS: u8 = 0x8;

impl CompactTlv {
    /// The compact-TLV tag (0..=15), from the header byte's high nibble.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        self.tag
    }

    /// The value bytes; their length is the header byte's low nibble.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Lift this raw entry into a typed [`HistoricalDataObject`] by
    /// its ISO 7816-4 §8.1.1 tag. Structured tags (card service
    /// data, card capabilities, status indicator, country) decode
    /// their interior; issuer-proprietary tags keep their bytes
    /// verbatim (ISO does not define the interior -- a card layer
    /// interprets them).
    #[must_use]
    pub fn interpret(&self) -> HistoricalDataObject {
        match self.tag {
            CTLV_TAG_COUNTRY => HistoricalDataObject::CountryCode(CountryIndicator {
                bytes: self.value.clone(),
            }),
            CTLV_TAG_ISSUER_ID => HistoricalDataObject::IssuerIdNumber(self.value.clone()),
            CTLV_TAG_CARD_SERVICE => self.single_byte().map_or_else(
                || self.proprietary(),
                |b| HistoricalDataObject::CardServiceData(CardServiceData::from_byte(b)),
            ),
            CTLV_TAG_INITIAL_ACCESS => HistoricalDataObject::InitialAccessData(self.value.clone()),
            CTLV_TAG_CARD_ISSUER => HistoricalDataObject::CardIssuerData(self.value.clone()),
            CTLV_TAG_PRE_ISSUING => HistoricalDataObject::PreIssuingData(self.value.clone()),
            CTLV_TAG_CARD_CAPABILITIES => CardCapabilities::new(self.value.clone()).map_or_else(
                || self.proprietary(),
                HistoricalDataObject::CardCapabilities,
            ),
            CTLV_TAG_STATUS => self
                .status_indicator()
                .map_or_else(|| self.proprietary(), HistoricalDataObject::StatusIndicator),
            _ => self.proprietary(),
        }
    }

    /// The value as a single byte, when it is exactly one byte long.
    fn single_byte(&self) -> Option<u8> {
        match self.value.as_slice() {
            [b] => Some(*b),
            _ => None,
        }
    }

    /// Decode a tag-8 status indicator from this entry's value
    /// (1 byte = LCS, 2 = SW1-SW2, 3 = LCS + SW1-SW2); `None` for
    /// any other length.
    fn status_indicator(&self) -> Option<StatusIndicator> {
        match self.value.as_slice() {
            [lcs] => Some(StatusIndicator::LifeCycle { lcs: *lcs }),
            [sw1, sw2] => Some(StatusIndicator::StatusWord {
                sw1: *sw1,
                sw2: *sw2,
            }),
            [lcs, sw1, sw2] => Some(StatusIndicator::Full {
                lcs: *lcs,
                sw1: *sw1,
                sw2: *sw2,
            }),
            _ => None,
        }
    }

    /// Fall back to the proprietary/unknown variant, preserving the
    /// raw tag and value.
    fn proprietary(&self) -> HistoricalDataObject {
        HistoricalDataObject::Other {
            tag: self.tag,
            value: self.value.clone(),
        }
    }
}
