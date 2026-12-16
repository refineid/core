// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ATR_MAX_LEN, Atr, AtrError, CATEGORY_COMPACT_TLV, CTLV_TAG_CARD_SERVICE, CTLV_TAG_COUNTRY,
    CTLV_TAG_PRE_ISSUING, CTLV_TAG_STATUS, Convention, HistoricalDataObject, StatusIndicator, T0,
    TaByte, TdByte, YI_TA_BIT, YI_TB_BIT, YI_TC_BIT, YI_TD_BIT, Yi,
};

/// Order of the compact-TLV entries in the FINEID historical bytes.
const CTLV_ENTRY_CARD_SERVICE: usize = 0;
/// Second compact-TLV entry: pre-issuing data.
const CTLV_ENTRY_PRE_ISSUING: usize = 1;
/// Third compact-TLV entry: country / national use.
const CTLV_ENTRY_COUNTRY: usize = 2;
/// Fourth compact-TLV entry: status indicator.
const CTLV_ENTRY_STATUS: usize = 3;

/// Gemalto `MultiApp` v4.2 / FINEID S4-1 v3.1 contact ATR, used as
/// a parser known-answer vector.
const ATR_GEMALTO_MULTIAPP_V4_2: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x04, 0x02, 0x1B, 0x12, 0x00,
    0xF6, 0x82, 0x90, 0x00,
];

/// Thales `MultiApp` v5.0 / FINEID S4-1 v4.0 contact ATR (chip
/// revision 1.0.0), used as a parser known-answer vector.
const ATR_THALES_MULTIAPP_V5_0_REV_1_0: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x05, 0x00, 0x11, 0x12, 0x24,
    0x60, 0x82, 0x90, 0x00,
];

/// Historical byte count (K nibble) carried by both FINEID ATRs.
const FINEID_HISTORICAL_BYTE_COUNT: u8 = 15;
/// FINEID TA1 interface byte (FI=9, DI=6 per FINEID S4-1 §3.3.1).
const FINEID_TA1: u8 = 0x96;
/// TA1 FI nibble for the FINEID cards.
const FINEID_TA1_FI_INDEX: u8 = 9;
/// TA1 DI nibble for the FINEID cards.
const FINEID_TA1_DI_INDEX: u8 = 6;
/// TA1 clock-rate conversion `Fi` for FI=9 (ISO 7816-3 Table 7).
const FINEID_TA1_CLOCK_RATE_CONVERSION: u16 = 512;
/// TA1 maximum frequency `f(max)` in kHz for FI=9 (ISO 7816-3 Table 7).
const FINEID_TA1_MAX_FREQUENCY_KHZ: u32 = 5_000;
/// TA1 bit-rate adjustment `Di` for DI=6 (ISO 7816-3 Table 8).
const FINEID_TA1_BIT_RATE_ADJUSTMENT: u16 = 32;
/// A TA1 byte whose FI nibble (7) is RFU in ISO 7816-3 Table 7.
const RFU_FI_TA1: u8 = 0x70;
/// A TA1 byte whose DI nibble (0) is RFU in ISO 7816-3 Table 8.
const RFU_DI_TA1: u8 = 0x90;
/// Card service data byte in the Thales ATR (compact-TLV tag 3).
const THALES_CARD_SERVICE_BYTE: u8 = 0xB8;
/// Pre-issuing data length in the Thales ATR (compact-TLV tag 6).
const THALES_PRE_ISSUING_LEN: usize = 5;
/// Pre-issuing data bytes in the Thales ATR (ISO-opaque interior).
const THALES_PRE_ISSUING_DATA: [u8; THALES_PRE_ISSUING_LEN] = [0xB0, 0x85, 0x05, 0x00, 0x11];
/// Country / national-use value length in the Thales ATR (tag 1).
const THALES_COUNTRY_VALUE_LEN: usize = 2;
/// ISO 7816-4 normal-completion status word high byte (SW1 of 9000h).
const SW1_NORMAL_COMPLETION: u8 = 0x90;
/// Finland's ISO 3166-1 numeric country code.
const FINLAND_COUNTRY_CODE: u16 = 246;
/// Count of compact-TLV data objects in the Thales historical bytes.
const THALES_DATA_OBJECT_COUNT: usize = 4;

#[test]
fn parses_gemalto_multiapp_v4_2() -> Result<(), AtrError> {
    let atr = Atr::new(ATR_GEMALTO_MULTIAPP_V4_2)?;
    // TS: direct convention.
    assert_eq!(atr.convention(), Convention::Direct);
    // T0 low nibble K = 15; Y1 high nibble marks TA1/TB1/TC1
    // present, no TD1.
    assert_eq!(atr.t0().y1.as_nibble(), YI_TA_BIT | YI_TB_BIT | YI_TC_BIT);
    assert!(atr.t0().y1.ta_present());
    assert!(atr.t0().y1.tb_present());
    assert!(atr.t0().y1.tc_present());
    assert!(!atr.t0().y1.td_present());
    assert_eq!(atr.t0().historical_byte_count, FINEID_HISTORICAL_BYTE_COUNT);
    // Interface group 1: TA1=96h, TB1=00h, TC1=00h, no TD1.
    let g = &atr.interface_groups()[0];
    assert_eq!(g.ta.expect("TA1 present").as_byte(), FINEID_TA1);
    assert_eq!(g.tb.expect("TB1 present").as_byte(), 0);
    assert_eq!(g.tc.expect("TC1 present").as_byte(), 0);
    assert!(g.td.is_none());
    // TA1: FI=9, DI=6 (high-speed).
    assert_eq!(g.ta.expect("TA1 present").fi_index(), FINEID_TA1_FI_INDEX);
    assert_eq!(g.ta.expect("TA1 present").di_index(), FINEID_TA1_DI_INDEX);
    // No TD => only T=0 => no TCK.
    assert!(!atr.supports_non_t0_protocol());
    assert!(atr.tck().is_none());
    // Historical bytes: 15 bytes starting with the compact-TLV
    // category indicator.
    assert_eq!(
        atr.historical_bytes().len(),
        usize::from(FINEID_HISTORICAL_BYTE_COUNT)
    );
    assert_eq!(
        atr.historical_bytes().category_indicator(),
        Some(CATEGORY_COMPACT_TLV)
    );
    assert!(atr.historical_bytes().is_compact_tlv());
    // Round-trip wire bytes.
    assert_eq!(atr.to_wire_bytes(), ATR_GEMALTO_MULTIAPP_V4_2);
    Ok(())
}

#[test]
fn parses_thales_multiapp_v5_0_compact_tlv_entries() -> Result<(), AtrError> {
    let atr = Atr::new(ATR_THALES_MULTIAPP_V5_0_REV_1_0)?;
    let entries = atr.historical_bytes().compact_tlv_entries();
    // First entry: card service data (tag 3), length 1.
    assert_eq!(entries[CTLV_ENTRY_CARD_SERVICE].tag, CTLV_TAG_CARD_SERVICE);
    assert_eq!(
        entries[CTLV_ENTRY_CARD_SERVICE].value,
        vec![THALES_CARD_SERVICE_BYTE]
    );
    // Second entry: pre-issuing data (tag 6), length 5.
    assert_eq!(entries[CTLV_ENTRY_PRE_ISSUING].tag, CTLV_TAG_PRE_ISSUING);
    assert_eq!(
        entries[CTLV_ENTRY_PRE_ISSUING].value.len(),
        THALES_PRE_ISSUING_LEN
    );
    // Third entry: country / national use (tag 1), length 2.
    assert_eq!(entries[CTLV_ENTRY_COUNTRY].tag, CTLV_TAG_COUNTRY);
    assert_eq!(
        entries[CTLV_ENTRY_COUNTRY].value.len(),
        THALES_COUNTRY_VALUE_LEN
    );
    // Fourth entry: status indicator (tag 8), length 2, normal SW.
    assert_eq!(entries[CTLV_ENTRY_STATUS].tag, CTLV_TAG_STATUS);
    assert_eq!(
        entries[CTLV_ENTRY_STATUS].value,
        vec![SW1_NORMAL_COMPLETION, 0]
    );
    Ok(())
}

#[test]
fn ta1_decodes_iso_physical_values() -> Result<(), AtrError> {
    // FINEID TA1 = 96h: FI=9, DI=6 -> Fi=512, f(max)=5 MHz, Di=32
    // (FINEID S4-1 §3.3.1 / ISO 7816-3 Tables 7-8).
    let atr = Atr::new(ATR_GEMALTO_MULTIAPP_V4_2)?;
    let ta1 = atr.interface_groups()[0].ta.expect("TA1 present");
    assert_eq!(
        ta1.ta1_clock_rate_conversion(),
        Some(FINEID_TA1_CLOCK_RATE_CONVERSION)
    );
    assert_eq!(
        ta1.ta1_max_frequency_khz(),
        Some(FINEID_TA1_MAX_FREQUENCY_KHZ)
    );
    assert_eq!(
        ta1.ta1_bit_rate_adjustment(),
        Some(FINEID_TA1_BIT_RATE_ADJUSTMENT)
    );
    // RFU FI index -> None.
    assert_eq!(TaByte::new(RFU_FI_TA1).ta1_clock_rate_conversion(), None);
    assert_eq!(TaByte::new(RFU_FI_TA1).ta1_max_frequency_khz(), None);
    // RFU DI index -> None.
    assert_eq!(TaByte::new(RFU_DI_TA1).ta1_bit_rate_adjustment(), None);
    Ok(())
}

#[test]
fn typed_data_objects_decode_fineid_historical_bytes() -> Result<(), AtrError> {
    let atr = Atr::new(ATR_THALES_MULTIAPP_V5_0_REV_1_0)?;
    let objects = atr.historical_bytes().data_objects();
    // FINEID S4-1 §3.3.1 order: card service data (3), pre-issuing
    // data (6), country code (1), status indicator (8).
    assert_eq!(objects.len(), THALES_DATA_OBJECT_COUNT);

    // Tag 3: card service data.
    assert!(matches!(
        &objects[CTLV_ENTRY_CARD_SERVICE],
        HistoricalDataObject::CardServiceData(_)
    ));
    if let HistoricalDataObject::CardServiceData(csd) = &objects[CTLV_ENTRY_CARD_SERVICE] {
        assert_eq!(csd.as_byte(), THALES_CARD_SERVICE_BYTE);
        assert!(csd.app_selection_by_full_df_name()); // b8
        assert!(!csd.app_selection_by_partial_df_name()); // b7
        assert!(csd.ber_tlv_in_ef_dir()); // b6
        assert!(csd.ber_tlv_in_ef_atr()); // b5
        assert!(csd.has_master_file()); // b1 == 0
    }

    // Tag 6: pre-issuing data stays ISO-opaque (a card layer names
    // the interior).
    assert_eq!(
        objects[CTLV_ENTRY_PRE_ISSUING],
        HistoricalDataObject::PreIssuingData(THALES_PRE_ISSUING_DATA.to_vec())
    );

    // Tag 1: Finland's numeric country code from the packed quartets.
    assert!(matches!(
        &objects[CTLV_ENTRY_COUNTRY],
        HistoricalDataObject::CountryCode(_)
    ));
    if let HistoricalDataObject::CountryCode(country) = &objects[CTLV_ENTRY_COUNTRY] {
        assert_eq!(country.country_code(), Some(FINLAND_COUNTRY_CODE));
    }

    // Tag 8: normal-completion status word.
    assert_eq!(
        objects[CTLV_ENTRY_STATUS],
        HistoricalDataObject::StatusIndicator(StatusIndicator::StatusWord {
            sw1: SW1_NORMAL_COMPLETION,
            sw2: 0,
        })
    );
    Ok(())
}

#[test]
fn rejects_too_short() {
    let one_byte_err =
        Atr::new([Convention::Direct.as_ts()]).expect_err("one-byte ATR is rejected");
    assert_eq!(one_byte_err, AtrError::TooShort { got: 1 });
    let empty: [u8; 0] = [];
    let empty_err = Atr::new(empty).expect_err("empty ATR is rejected");
    assert_eq!(empty_err, AtrError::TooShort { got: 0 });
}

#[test]
fn rejects_too_long() {
    let v = vec![Convention::Direct.as_ts(); ATR_MAX_LEN + 1];
    let err = Atr::new(v).expect_err("overlong ATR is rejected");
    assert_eq!(
        err,
        AtrError::TooLong {
            got: ATR_MAX_LEN + 1
        }
    );
}

#[test]
fn rejects_invalid_convention() {
    const NOT_DIRECT_OR_INVERSE: u8 = 0x00;
    // Second byte is the T0 format byte (0 = no interface / historical
    // bytes); the parse fails on the TS byte before reading it.
    let err = Atr::new([NOT_DIRECT_OR_INVERSE, 0]).expect_err("invalid TS byte is rejected");
    assert_eq!(
        err,
        AtrError::InvalidConvention {
            got: NOT_DIRECT_OR_INVERSE
        }
    );
}

#[test]
fn minimal_atr_ts_t0_only() -> Result<(), AtrError> {
    // TS = direct, T0 = 0 (Y1 = 0 no interface bytes, K = 0 no
    // historical bytes); no TCK because no protocol indicator.
    let atr = Atr::new([Convention::Direct.as_ts(), 0])?;
    assert_eq!(atr.convention(), Convention::Direct);
    assert_eq!(atr.t0().y1.as_nibble(), 0);
    assert_eq!(atr.t0().historical_byte_count, 0);
    assert!(atr.interface_groups().is_empty());
    assert!(atr.historical_bytes().is_empty());
    assert!(atr.tck().is_none());
    Ok(())
}

#[test]
fn td1_t1_protocol_requires_tck() -> Result<(), AtrError> {
    // TS = 3Bh direct; T0 high nibble marks only TD1 present, K = 0;
    // TD1 = protocol T=1 with next Yi = 0 (chain ends); TCK is the
    // XOR of T0 through the last historical byte, here T0 ^ TD1.
    let t0 = T0 {
        y1: Yi::from_nibble(YI_TD_BIT),
        historical_byte_count: 0,
    }
    .as_byte();
    let td1 = TdByte::new(1).as_byte();
    let tck = t0 ^ td1;
    let atr = Atr::new([Convention::Direct.as_ts(), t0, td1, tck])?;
    assert!(atr.t0().y1.td_present());
    let group = &atr.interface_groups()[0];
    assert_eq!(group.td.expect("TD1 present").protocol_indicator(), 1);
    assert!(atr.supports_non_t0_protocol());
    assert_eq!(atr.tck().expect("TCK present").as_byte(), tck);
    Ok(())
}

#[test]
fn a_corrupt_tck_is_rejected() {
    let t0 = T0 {
        y1: Yi::from_nibble(YI_TD_BIT),
        historical_byte_count: 0,
    }
    .as_byte();
    let td1 = TdByte::new(1).as_byte();
    let correct_tck = t0 ^ td1;
    // Flip every bit: the result cannot equal the correct check byte.
    let wrong_tck = correct_tck ^ u8::MAX;
    let err = Atr::new([Convention::Direct.as_ts(), t0, td1, wrong_tck])
        .expect_err("a corrupt TCK is rejected");
    assert!(matches!(
        err,
        AtrError::TckMismatch { expected, got }
            if expected == correct_tck && got == wrong_tck
    ));
}

#[test]
fn truncated_compact_tlv_reports_error() -> Result<(), AtrError> {
    const HISTORICAL_LEN: u8 = 3;
    const TRUNCATED_HEADER_TAG_6_LEN_5: u8 = 0x65;
    const DECLARED_VALUE_LEN: usize = 5;
    const REMAINING_OCTETS: usize = 1;
    const TRUNCATED_OFFSET: usize = 1;
    const SAMPLE_VALUE_BYTE: u8 = 0xB0;

    let t0 = T0 {
        y1: Yi::from_nibble(0),
        historical_byte_count: HISTORICAL_LEN,
    }
    .as_byte();
    let atr = Atr::new([
        Convention::Direct.as_ts(),
        t0,
        CATEGORY_COMPACT_TLV,
        TRUNCATED_HEADER_TAG_6_LEN_5,
        SAMPLE_VALUE_BYTE,
    ])?;
    assert_eq!(
        atr.historical_bytes().try_compact_tlv_entries(),
        Err(super::CompactTlvError::Truncated {
            offset: TRUNCATED_OFFSET,
            declared_len: DECLARED_VALUE_LEN,
            remaining: REMAINING_OCTETS,
        })
    );
    assert!(atr.historical_bytes().compact_tlv_entries().is_empty());
    Ok(())
}
