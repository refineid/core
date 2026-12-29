// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AbsolutePath, AbsolutePathError, DirectOffset15, DirectOffset15Error, GetResponse, ReadBinary,
    ReadBinaryOffset, SelectByAidNoFci, SelectEfNoFci, SelectFile, SelectFileResponseMode,
    SelectFileTarget,
};
use crate::command::{APDU_HEADER_LEN, ApduClass, LC_LEN, LE_LEN};
use crate::primitives::{Aid, FileId, Sfi};

/// Synthetic seven-byte AID for wire tests; the ASCII value has no
/// protocol meaning, only a valid length.
const TEST_AID: &[u8] = b"testaid";
/// Expected wire for SELECT by AID without response data over
/// [`TEST_AID`], assembled from the builder's named header bytes:
/// header, Lc, then the AID (FINEID S1 v4.2 section 3.1).
fn expected_select_aid_wire() -> Vec<u8> {
    let mut wire = vec![
        SelectByAidNoFci::CLA,
        SelectByAidNoFci::INS,
        SelectByAidNoFci::P1,
        SelectByAidNoFci::P2,
    ];
    wire.push(u8::try_from(TEST_AID.len()).expect("fixture AID fits the short form"));
    wire.extend_from_slice(TEST_AID);
    wire
}

/// Synthetic file identifier for wire tests.
const TEST_FID: FileId = FileId::from_u16(0x5031);
/// Expected wire for SELECT EF without response data over
/// [`TEST_FID`]: header, Lc, then the identifier.
fn expected_select_ef_wire() -> Vec<u8> {
    let mut wire = vec![
        SelectEfNoFci::CLA,
        SelectEfNoFci::INS,
        SelectEfNoFci::P1,
        SelectEfNoFci::P2,
        SelectEfNoFci::LC,
    ];
    wire.extend_from_slice(TEST_FID.as_bytes());
    wire
}

/// Le fixture for GET RESPONSE and READ BINARY wire tests.
const TEST_LE: u8 = 0x80;
/// Expected wire for a plain GET RESPONSE with [`TEST_LE`] (FINEID S1
/// v4.2 section 3.3.2).
fn expected_get_response_wire() -> Vec<u8> {
    vec![
        ApduClass::Plain.as_byte(),
        GetResponse::INS,
        GetResponse::P1,
        GetResponse::P2,
        TEST_LE,
    ]
}

/// Direct offset fixture for READ BINARY wire tests.
const TEST_OFFSET: u16 = 0x1234;
/// Expected wire for a plain direct-offset READ BINARY at
/// [`TEST_OFFSET`] with [`TEST_LE`] (FINEID S1 v4.2 section 3.4.2):
/// the offset rides big-endian in P1-P2.
fn expected_read_binary_wire() -> Vec<u8> {
    let [offset_high, offset_low] = TEST_OFFSET.to_be_bytes();
    vec![
        ApduClass::Plain.as_byte(),
        ReadBinary::INS,
        offset_high,
        offset_low,
        TEST_LE,
    ]
}

/// SFI fixture for the SFI-form READ BINARY test.
const TEST_SFI: u8 = 5;
/// EF-internal offset fixture for the SFI-form READ BINARY test.
const TEST_SFI_OFFSET: u8 = 16;
/// Expected wire for a plain SFI-form READ BINARY of [`TEST_SFI`] at
/// [`TEST_SFI_OFFSET`] with [`TEST_LE`]: P1 carries the SFI-selection
/// flag over the identifier.
fn expected_read_binary_sfi_wire() -> Vec<u8> {
    vec![
        ApduClass::Plain.as_byte(),
        ReadBinary::INS,
        SFI_MODE_BIT | TEST_SFI,
        TEST_SFI_OFFSET,
        TEST_LE,
    ]
}

/// P1 mode bit distinguishing SFI form from direct form.
const SFI_MODE_BIT: u8 = 0x80;

/// Corrected Le for wrong-Le correction tests.
const CORRECTED_LE: u8 = 0x2C;

#[test]
fn extended_read_enforces_the_complete_span_and_never_replays() {
    use super::ExtendedReadBinary;

    // ISO 7816-4 case 4E. Check both ends of a 257-byte direct read.
    const SHORT_MAX: u16 = 256;
    const FIRST_EXTENDED: u16 = 257;
    const LAST_START: u16 = 0x7EFF;
    const MAC_OCTETS: usize = 8;
    const MAC: [u8; MAC_OCTETS] = *b"test mac";
    let direct = |start| ReadBinaryOffset::Direct(DirectOffset15::try_new(start).expect("offset"));
    assert!(ExtendedReadBinary::new(direct(0), 0).is_none());
    assert!(ExtendedReadBinary::new(direct(0), SHORT_MAX).is_none());
    assert!(ExtendedReadBinary::new(direct(LAST_START + 1), FIRST_EXTENDED).is_none());
    let command = ExtendedReadBinary::new(direct(LAST_START), FIRST_EXTENDED)
        .expect("exact boundary")
        .into_apdu(MAC);
    assert_eq!(command.as_t0_bytes(), command.as_bytes());
    assert!(command.corrected_wrong_le(CORRECTED_LE).is_none());
    let sfi = ReadBinaryOffset::BySfi {
        sfi: Sfi::const_new(TEST_SFI),
        offset: TEST_SFI_OFFSET,
    };
    let header = ExtendedReadBinary::new(sfi, FIRST_EXTENDED)
        .expect("SFI reselect")
        .header();
    assert_eq!(header.p1, SFI_MODE_BIT | TEST_SFI);
    assert_eq!(header.p2, TEST_SFI_OFFSET);
}

/// One identifier above the absolute-path cap.
const OVER_PATH_CAP: usize = AbsolutePath::MAX_FIDS + 1;

fn test_aid() -> Aid {
    Aid::from_slice(TEST_AID).expect("fixture AID length is valid")
}

#[test]
fn select_by_aid_matches_the_specified_wire() {
    let apdu = SelectByAidNoFci { aid: test_aid() }.into_apdu();
    assert_eq!(apdu.as_bytes(), expected_select_aid_wire().as_slice());
    assert!(
        apdu.corrected_wrong_le(CORRECTED_LE).is_none(),
        "a case-3 SELECT never opts into wrong-Le correction"
    );
}

#[test]
fn select_ef_matches_the_specified_wire() {
    let apdu = SelectEfNoFci { fid: TEST_FID }.into_apdu();
    assert_eq!(apdu.as_bytes(), expected_select_ef_wire().as_slice());
}

#[test]
fn get_response_matches_the_specified_wire_and_permits_one_correction() {
    let apdu = GetResponse {
        class: ApduClass::Plain,
        le: TEST_LE,
    }
    .into_apdu();
    assert_eq!(apdu.as_bytes(), expected_get_response_wire().as_slice());

    let corrected = apdu
        .corrected_wrong_le(CORRECTED_LE)
        .expect("the read builder opts into one correction");
    assert_eq!(
        corrected.as_bytes().last().copied(),
        Some(CORRECTED_LE),
        "the corrected command carries the card-reported Le"
    );
    assert!(corrected.corrected_wrong_le(TEST_LE).is_none());
}

#[test]
fn read_binary_direct_matches_the_specified_wire() {
    let offset = DirectOffset15::try_new(TEST_OFFSET).expect("fixture offset is in range");
    let apdu = ReadBinary {
        class: ApduClass::Plain,
        offset: ReadBinaryOffset::Direct(offset),
        le: TEST_LE,
    }
    .into_apdu();
    assert_eq!(apdu.as_bytes(), expected_read_binary_wire().as_slice());
    assert_eq!(ReadBinaryOffset::Direct(offset).as_p1() & SFI_MODE_BIT, 0);
    assert!(apdu.corrected_wrong_le(CORRECTED_LE).is_some());
}

#[test]
fn read_binary_by_sfi_matches_the_specified_wire() {
    let sfi = Sfi::new(TEST_SFI).expect("fixture SFI is in range");
    let offset = ReadBinaryOffset::BySfi {
        sfi,
        offset: TEST_SFI_OFFSET,
    };
    let apdu = ReadBinary {
        class: ApduClass::Plain,
        offset,
        le: TEST_LE,
    }
    .into_apdu();
    assert_eq!(apdu.as_bytes(), expected_read_binary_sfi_wire().as_slice());
    assert_eq!(offset.as_p1() & SFI_MODE_BIT, SFI_MODE_BIT);
}

/// Expected SELECT FILE wire derived from the typed symbols, so the
/// matrix test and the serialiser share one source of truth for each
/// spec value; the fixed-wire constants above lock the byte
/// encodings independently.
fn expected_select_file_wire(
    class: ApduClass,
    target: &SelectFileTarget,
    response_mode: SelectFileResponseMode,
) -> Vec<u8> {
    let data_len = target.data_len();
    let mut out = Vec::with_capacity(APDU_HEADER_LEN + LC_LEN + data_len + LE_LEN);
    out.push(class.as_byte());
    out.push(SelectFile::INS);
    out.push(target.as_p1());
    out.push(response_mode.as_p2());
    if data_len > 0 {
        out.push(u8::try_from(data_len).expect("target data fits the short form"));
        target.append_data(&mut out);
    }
    if matches!(
        response_mode,
        SelectFileResponseMode::Fci | SelectFileResponseMode::Fcp
    ) {
        out.push(SelectFile::LE_ANY);
    }
    out
}

#[test]
fn select_file_covers_every_target_and_response_mode() {
    let targets = [
        SelectFileTarget::AnyByFileId(None),
        SelectFileTarget::AnyByFileId(Some(FileId::MF)),
        SelectFileTarget::EfUnderCurrentDf(TEST_FID),
        SelectFileTarget::ByName(test_aid()),
        SelectFileTarget::AbsolutePath(
            AbsolutePath::new(vec![TEST_FID]).expect("fixture path is valid"),
        ),
    ];
    let modes = [
        SelectFileResponseMode::Fci,
        SelectFileResponseMode::Fcp,
        SelectFileResponseMode::None,
    ];
    for target in &targets {
        for mode in modes {
            let apdu = SelectFile {
                class: ApduClass::Plain,
                target: target.clone(),
                response_mode: mode,
            }
            .into_apdu();
            let expected = expected_select_file_wire(ApduClass::Plain, target, mode);
            assert_eq!(apdu.as_bytes(), expected);
            let case_four = target.data_len() > 0 && mode != SelectFileResponseMode::None;
            let transmitted = expected.len() - usize::from(case_four);
            assert_eq!(apdu.as_t0_bytes(), &expected[..transmitted]);
        }
    }
}

#[test]
fn select_file_empty_data_form_is_header_only() {
    let apdu = SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AnyByFileId(None),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu();
    assert_eq!(apdu.as_bytes().len(), APDU_HEADER_LEN);
}

#[test]
fn absolute_path_boundaries_are_enforced() {
    assert_eq!(AbsolutePath::new(vec![]), Err(AbsolutePathError::Empty));
    assert_eq!(
        AbsolutePath::new(vec![FileId::MF, TEST_FID]),
        Err(AbsolutePathError::StartsWithMf)
    );
    assert!(AbsolutePath::new(vec![TEST_FID; AbsolutePath::MAX_FIDS]).is_ok());
    assert_eq!(
        AbsolutePath::new(vec![TEST_FID; OVER_PATH_CAP]),
        Err(AbsolutePathError::TooLong { got: OVER_PATH_CAP })
    );
}

#[test]
fn direct_offset_boundaries_are_enforced() {
    assert!(DirectOffset15::try_new(0).is_ok());
    let max = DirectOffset15::try_new(DirectOffset15::MAX).expect("cap value is accepted");
    assert_eq!(max.as_u16(), DirectOffset15::MAX);
    const ABOVE_CAP: u16 = DirectOffset15::MAX + 1;
    assert_eq!(
        DirectOffset15::try_new(ABOVE_CAP),
        Err(DirectOffset15Error::OutOfRange { got: ABOVE_CAP })
    );
}
