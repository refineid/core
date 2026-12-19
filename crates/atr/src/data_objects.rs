// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed ISO 7816-4 §8.1.1 historical-byte data objects lifted from
//! compact-TLV entries.

#[cfg(doc)]
use crate::historical::CompactTlv;
use crate::{NIBBLE_BITS, NIBBLE_MASK};

/// Card service data b8: application selection by full DF name.
const CSD_APP_SELECTION_FULL_DF: u8 = 0b1000_0000;
/// Card service data b7: application selection by partial DF name.
const CSD_APP_SELECTION_PARTIAL_DF: u8 = 0b0100_0000;
/// Card service data b6: BER-TLV data objects present in `EF.DIR`.
const CSD_BER_TLV_IN_EF_DIR: u8 = 0b0010_0000;
/// Card service data b5: BER-TLV data objects present in `EF.ATR`.
const CSD_BER_TLV_IN_EF_ATR: u8 = 0b0001_0000;
/// Card service data b4..b2 mask: the `EF.DIR` / `EF.ATR`
/// access-services method (3-bit field).
const CSD_EF_ACCESS_SERVICES_MASK: u8 = 0b0000_0111;
/// Card service data b1 mask: master-file presence (0 = with MF,
/// 1 = without).
const CSD_MASTER_FILE_MASK: u8 = 0b0000_0001;

/// Bit position of the 3-bit `EF.DIR`/`EF.ATR` access-services field (b4..b2)
/// in ISO/IEC 7816-4 section 8.1.1.2.3.
const CSD_EF_ACCESS_SERVICES_SHIFT: u8 = 1;
/// Second byte index in the country/issuer indicator (ISO/IEC 7816-4
/// section 8.1.1.2.1).
const COUNTRY_SECOND_BYTE_INDEX: usize = 1;
/// Minimum byte length of ISO/IEC 7816-4 section 8.1.1.2.7 card capabilities.
const CARD_CAP_MIN_LEN: usize = 1;
/// Maximum byte length of ISO/IEC 7816-4 section 8.1.1.2.7 card capabilities.
const CARD_CAP_MAX_LEN: usize = 3;
/// Position of the data-coding byte (the second byte) in card capabilities.
const CARD_CAP_DATA_CODING_INDEX: usize = 1;

/// ISO 7816-4 §8.1.1 card service data byte (compact-TLV tag 3):
/// one bitfield byte describing how applications and data objects
/// are selected and accessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardServiceData(u8);

impl CardServiceData {
    /// Wrap the raw card-service-data byte.
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        Self(b)
    }

    /// Raw wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self.0
    }

    /// b8: application selection by full DF name is available.
    #[must_use]
    pub const fn app_selection_by_full_df_name(self) -> bool {
        self.0 & CSD_APP_SELECTION_FULL_DF != 0
    }

    /// b7: application selection by partial DF name is available.
    #[must_use]
    pub const fn app_selection_by_partial_df_name(self) -> bool {
        self.0 & CSD_APP_SELECTION_PARTIAL_DF != 0
    }

    /// b6: BER-TLV data objects are available in `EF.DIR`.
    #[must_use]
    pub const fn ber_tlv_in_ef_dir(self) -> bool {
        self.0 & CSD_BER_TLV_IN_EF_DIR != 0
    }

    /// b5: BER-TLV data objects are available in `EF.ATR`/`INFO`.
    #[must_use]
    pub const fn ber_tlv_in_ef_atr(self) -> bool {
        self.0 & CSD_BER_TLV_IN_EF_ATR != 0
    }

    /// b4..b2: the `EF.DIR` / `EF.ATR` access-services method
    /// (3-bit field). ISO 7816-4 enumerates the values; FINEID
    /// cards select access by the READ BINARY command.
    #[must_use]
    pub const fn ef_access_services(self) -> u8 {
        (self.0 >> CSD_EF_ACCESS_SERVICES_SHIFT) & CSD_EF_ACCESS_SERVICES_MASK
    }

    /// b1: a master file (MF) is present (`0` = with MF, `1` =
    /// without).
    #[must_use]
    pub const fn has_master_file(self) -> bool {
        self.0 & CSD_MASTER_FILE_MASK == 0
    }
}

/// ISO 7816-4 §8.1.1 status indicator (compact-TLV tag 8): a life
/// cycle status byte and/or a status word, by value length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusIndicator {
    /// 1-byte form: life cycle status (LCS) only.
    LifeCycle {
        /// Card life-cycle status byte.
        lcs: u8,
    },
    /// 2-byte form: status word `SW1 SW2` only.
    StatusWord {
        /// SW1.
        sw1: u8,
        /// SW2.
        sw2: u8,
    },
    /// 3-byte form: LCS followed by `SW1 SW2`.
    Full {
        /// Card life-cycle status byte.
        lcs: u8,
        /// SW1.
        sw1: u8,
        /// SW2.
        sw2: u8,
    },
}

/// Largest value a single decimal digit (BCD quartet) can hold.
const MAX_DECIMAL_DIGIT: u8 = 9;
/// Hundreds-place multiplier for a three-digit decimal country code.
const COUNTRY_HUNDREDS_MULTIPLIER: u16 = 100;
/// Tens-place multiplier for a three-digit decimal country code.
const COUNTRY_TENS_MULTIPLIER: u16 = 10;

/// ISO 7816-4 §8.1.1 country/issuer indicator (compact-TLV tag 1):
/// an ISO 3166-1 numeric country code packed as quartets (three
/// digits) followed by issuer/national subsequent data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryIndicator {
    /// Raw quartet-packed bytes (country digits + subsequent data).
    pub(crate) bytes: Vec<u8>,
}

impl CountryIndicator {
    /// Raw value bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The three-digit ISO 3166-1 numeric country code, read from
    /// the first three quartets (e.g. `246` = Finland). `None` if
    /// fewer than two bytes are present or any of the three quartets
    /// is not a decimal digit.
    #[must_use]
    pub fn country_code(&self) -> Option<u16> {
        let first = *self.bytes.first()?;
        let second = *self.bytes.get(COUNTRY_SECOND_BYTE_INDEX)?;
        let d0 = first >> NIBBLE_BITS;
        let d1 = first & NIBBLE_MASK;
        let d2 = second >> NIBBLE_BITS;
        if d0 > MAX_DECIMAL_DIGIT || d1 > MAX_DECIMAL_DIGIT || d2 > MAX_DECIMAL_DIGIT {
            return None;
        }
        // Each quartet is 0..=9, so the running total stays within
        // 0..=999 and these saturating operations never actually
        // saturate.
        let hundreds = u16::from(d0).saturating_mul(COUNTRY_HUNDREDS_MULTIPLIER);
        let tens = u16::from(d1).saturating_mul(COUNTRY_TENS_MULTIPLIER);
        Some(hundreds.saturating_add(tens).saturating_add(u16::from(d2)))
    }
}

/// Card capabilities command-chaining byte b8: command chaining is
/// supported.
const CARD_CAP_COMMAND_CHAINING: u8 = 0b1000_0000;
/// Card capabilities command-chaining byte b7: extended `Lc`/`Le`
/// fields are supported.
const CARD_CAP_EXTENDED_LENGTH: u8 = 0b0100_0000;
/// Position of the command-chaining byte in the card-capabilities
/// value (the third byte, after selection methods and data coding).
const CARD_CAP_CHAINING_BYTE_INDEX: usize = 2;

/// ISO 7816-4 §8.1.1 card capabilities (compact-TLV tag 7, or the
/// `47h` object in `EF.ATR`).
///
/// One to three bitfield bytes -- selection methods, data coding,
/// then command chaining / logical channels. Refineid keeps the raw
/// bytes plus typed accessors for each present byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardCapabilities {
    /// Raw capability bytes (1..=3 per ISO 7816-4).
    bytes: Vec<u8>,
}

impl CardCapabilities {
    /// Wrap 1..=3 capability bytes per ISO/IEC 7816-4 section 8.1.1.2.7.
    pub(crate) fn new(bytes: Vec<u8>) -> Option<Self> {
        (CARD_CAP_MIN_LEN..=CARD_CAP_MAX_LEN)
            .contains(&bytes.len())
            .then_some(Self { bytes })
    }

    /// Raw capability bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// First byte -- selection methods (DF selection by full name /
    /// path / FID, implicit selection, short EF identifiers, record
    /// numbering). `None` when absent.
    #[must_use]
    pub fn selection_methods(&self) -> Option<u8> {
        self.bytes.first().copied()
    }

    /// Second byte -- data coding (BER-TLV EF support, write
    /// behaviour, tag/padding handling, data unit size). `None` when
    /// absent.
    #[must_use]
    pub fn data_coding(&self) -> Option<u8> {
        self.bytes.get(CARD_CAP_DATA_CODING_INDEX).copied()
    }

    /// Third byte -- command chaining, length fields, and logical
    /// channels (extended Lc/Le, extended length info in `EF.ATR`,
    /// channel assignment). `None` when absent.
    #[must_use]
    pub fn command_chaining(&self) -> Option<u8> {
        self.bytes.get(CARD_CAP_CHAINING_BYTE_INDEX).copied()
    }

    /// b8 of the command-chaining byte: command chaining is
    /// supported. `None` when the byte is absent.
    #[must_use]
    pub fn supports_command_chaining(&self) -> Option<bool> {
        self.command_chaining()
            .map(|b| b & CARD_CAP_COMMAND_CHAINING != 0)
    }

    /// b7 of the command-chaining byte: extended `Lc`/`Le` fields are
    /// supported. `None` when the byte is absent.
    #[must_use]
    pub fn supports_extended_length(&self) -> Option<bool> {
        self.command_chaining()
            .map(|b| b & CARD_CAP_EXTENDED_LENGTH != 0)
    }
}

/// A typed ISO 7816-4 §8.1.1 historical-byte data object, lifted
/// from a [`CompactTlv`] by [`CompactTlv::interpret`].
///
/// Variants carry the **generic ISO** interpretation. The
/// issuer-proprietary objects (issuer id, initial access, card
/// issuer data, pre-issuing data) keep their bytes verbatim because
/// ISO does not define their interior -- a card-specific layer reads
/// those (e.g. FINEID's pre-issuing product / OS / chip fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoricalDataObject {
    /// Tag 1: country / issuer indicator.
    CountryCode(CountryIndicator),
    /// Tag 2: issuer identification number (proprietary bytes).
    IssuerIdNumber(Vec<u8>),
    /// Tag 3: card service data bitfield.
    CardServiceData(CardServiceData),
    /// Tag 4: initial access data (proprietary bytes).
    InitialAccessData(Vec<u8>),
    /// Tag 5: card issuer's data (proprietary bytes).
    CardIssuerData(Vec<u8>),
    /// Tag 6: pre-issuing data (issuer-proprietary interior).
    PreIssuingData(Vec<u8>),
    /// Tag 7: card capabilities bitfields.
    CardCapabilities(CardCapabilities),
    /// Tag 8: status indicator (LCS and/or SW1-SW2).
    StatusIndicator(StatusIndicator),
    /// Any other / reserved tag: raw tag and value.
    Other {
        /// Compact-TLV tag (0..=15).
        tag: u8,
        /// Raw value bytes.
        value: Vec<u8>,
    },
}
