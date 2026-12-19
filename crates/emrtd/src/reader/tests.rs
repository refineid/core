// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    HIGH_BIT_SET_FLAG, LONG_FORM_LENGTH_FLAG, MAX_EMRTD_FILE_BYTES, MULTI_BYTE_TAG_FLAG,
    decode_outer_total_length, read_emrtd_file,
};
use crate::error::EmrtdError;
use crate::sfi::SFI_EF_DG2;
use refineid_apdu::iso7816::DirectOffset15;
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord,
    TransportOutcome,
};

/// `READ BINARY` instruction byte (ISO/IEC 7816-4 section 11.2.3).
const EXPECTED_READ_BINARY_INS: u8 = 0xB0;

/// EF.DG2 outer tag (ICAO Doc 9303 Part 10, data group tags).
const TAG_DG2: u8 = 0x75;
/// Content length of the short-form fixture.
const SHORT_CONTENT: u8 = 16;
/// Content length of the two-octet long-form fixture.
const LONG_CONTENT: u16 = 256;
/// Bytes of a single-byte tag.
const TAG_LEN: usize = 1;
/// Bytes of a short-form length.
const SHORT_LENGTH_LEN: usize = 1;
/// Length octets in a two-octet long form.
const TWO_LENGTH_OCTETS: u8 = 2;
/// Length octets in a three-octet long form, one above the cap.
const THREE_LENGTH_OCTETS: u8 = 3;
/// Bytes of a single-byte tag followed by a two-octet long form.
const LONG_HEADER_LEN: usize = 4;
/// Bytes a misbehaving card answers to the four-byte header probe.
const OVER_LONG_PROBE: usize = 10;
/// Extra bytes a misbehaving card appends to a chunk.
const CHUNK_OVERRUN: usize = 1;
/// Bytes stored in the elementary file after its outer TLV.
const TRAILING_PADDING: usize = 2;
/// Bit of P1 that selects the SFI form of READ BINARY (FINEID S1 v4.2
/// section 3.4.2).
const P1_SFI_FORM_BIT: u8 = 0x80;
/// Bytes of a case 2 short command: header and Le.
const CASE_2_LEN: usize = 5;
/// A synthetic file byte.
const FILLER: u8 = b'x';

fn long_form(count: u8) -> u8 {
    LONG_FORM_LENGTH_FLAG | count
}

#[test]
fn decodes_short_and_extended_lengths() {
    let short = [TAG_DG2, SHORT_CONTENT];
    assert_eq!(
        decode_outer_total_length(&short),
        Some(TAG_LEN + SHORT_LENGTH_LEN + usize::from(SHORT_CONTENT))
    );
    let mut long = vec![TAG_DG2, long_form(TWO_LENGTH_OCTETS)];
    long.extend_from_slice(&LONG_CONTENT.to_be_bytes());
    assert_eq!(
        decode_outer_total_length(&long),
        Some(long.len() + usize::from(LONG_CONTENT))
    );
}

#[test]
fn decodes_a_multi_byte_tag() {
    let header = [
        MULTI_BYTE_TAG_FLAG,
        HIGH_BIT_SET_FLAG,
        TAG_DG2,
        SHORT_CONTENT,
    ];
    assert_eq!(
        decode_outer_total_length(&header),
        Some(header.len() + usize::from(SHORT_CONTENT))
    );
}

#[test]
fn rejects_length_of_length_above_two_octets() {
    /// Zero filler octet used for oversized length-of-length bytes.
    const ZERO_LEN_OCTET: u8 = 0;
    let mut header = vec![TAG_DG2, long_form(THREE_LENGTH_OCTETS)];
    header.extend(core::iter::repeat_n(
        ZERO_LEN_OCTET,
        usize::from(THREE_LENGTH_OCTETS),
    ));
    assert_eq!(decode_outer_total_length(&header), None);
}

#[test]
fn rejects_an_indefinite_length() {
    assert_eq!(
        decode_outer_total_length(&[TAG_DG2, LONG_FORM_LENGTH_FLAG]),
        None
    );
}

#[test]
fn ceiling_is_the_direct_offset_reach() {
    assert_eq!(MAX_EMRTD_FILE_BYTES, usize::from(DirectOffset15::MAX) + 1);
    let at_ceiling = header_announcing(MAX_EMRTD_FILE_BYTES - LONG_HEADER_LEN);
    assert_eq!(
        decode_outer_total_length(&at_ceiling),
        Some(MAX_EMRTD_FILE_BYTES)
    );
    let above = header_announcing(MAX_EMRTD_FILE_BYTES - LONG_HEADER_LEN + 1);
    assert_eq!(decode_outer_total_length(&above), None);
}

#[test]
fn rejects_truncated_long_form() {
    let mut header = vec![TAG_DG2, long_form(TWO_LENGTH_OCTETS)];
    header.push(LONG_CONTENT.to_be_bytes()[0]);
    assert_eq!(decode_outer_total_length(&header), None);
    assert_eq!(decode_outer_total_length(&[TAG_DG2]), None);
    assert_eq!(decode_outer_total_length(&[]), None);
}

/// A card serving one transparent file by SFI: a strict READ BINARY
/// peer that refuses any command other than the SFI probe of EF.DG2
/// followed by direct-offset chunks, and answers each with exactly the
/// requested bytes unless an overrun is configured.
struct ScriptedFile {
    file: Vec<u8>,
    probe_overrun: Option<usize>,
    chunk_overrun: usize,
    p1_bytes: Vec<u8>,
}

impl ScriptedFile {
    fn new(file: Vec<u8>) -> Self {
        Self {
            file,
            probe_overrun: None,
            chunk_overrun: 0,
            p1_bytes: Vec::new(),
        }
    }

    fn success(body: Vec<u8>) -> TransportOutcome {
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
    }

    fn serve(&self, offset: usize, length: usize) -> Vec<u8> {
        self.file
            .iter()
            .copied()
            .skip(offset)
            .take(length)
            .collect()
    }
}

impl CardTransport for ScriptedFile {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let &[cla, ins, p1, p2, le] = command.as_bytes() else {
            return Err(format!(
                "not a {CASE_2_LEN}-byte case 2 command: {} bytes",
                command.as_bytes().len()
            ));
        };
        if cla != ApduClass::Plain.as_byte() || ins != EXPECTED_READ_BINARY_INS {
            return Err("not a plain READ BINARY".to_owned());
        }
        let le = usize::from(le);
        let first = self.p1_bytes.is_empty();
        self.p1_bytes.push(p1);
        if first {
            /// ISO/IEC 7816-4 section 11.2.3: short-form EF.DG2 SFI in P1.
            const EXPECTED_DG2_P1: u8 = 0x82;
            /// Start offset for the outer-length header probe.
            const EXPECTED_PROBE_OFFSET: u8 = 0x00;
            /// Four-byte probe covering 1-byte tag + up to 3-byte BER length.
            const EXPECTED_PROBE_LEN: usize = 4;
            if p1 != EXPECTED_DG2_P1 || p2 != EXPECTED_PROBE_OFFSET || le != EXPECTED_PROBE_LEN {
                return Err("the first command is not the EF.DG2 SFI probe".to_owned());
            }
            let served = self.probe_overrun.unwrap_or(le);
            return Ok(Self::success(self.serve(0, served)));
        }
        if p1 & P1_SFI_FORM_BIT != 0 || le == 0 {
            return Err("a chunk is not a direct-offset read with Le".to_owned());
        }
        let offset = usize::from(u16::from_be_bytes([p1, p2]));
        Ok(Self::success(self.serve(offset, le + self.chunk_overrun)))
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("the reader issues no credential command".to_owned())
    }
}

/// A DG2 tag and two-octet long form announcing `content` bytes.
fn header_announcing(content: usize) -> Vec<u8> {
    let content = u16::try_from(content).expect("fits two length octets");
    let mut header = vec![TAG_DG2, long_form(TWO_LENGTH_OCTETS)];
    header.extend_from_slice(&content.to_be_bytes());
    header
}

/// A DG2-tagged file whose two-octet long form announces `content`
/// bytes, filled with [`FILLER`].
fn file_with_content(content: usize) -> Vec<u8> {
    let mut file = header_announcing(content);
    file.extend(core::iter::repeat_n(FILLER, content));
    file
}

#[test]
fn reads_a_whole_file_in_chunks() {
    let file = file_with_content(usize::from(LONG_CONTENT));
    let mut card = ScriptedFile::new(file.clone());
    let read = read_emrtd_file(&mut card, SFI_EF_DG2).expect("the file reads");
    assert_eq!(read, file);
}

#[test]
fn over_long_probe_response_is_malformed_data() {
    let mut card = ScriptedFile::new(file_with_content(usize::from(LONG_CONTENT)));
    card.probe_overrun = Some(OVER_LONG_PROBE);
    assert_eq!(
        read_emrtd_file(&mut card, SFI_EF_DG2),
        Err(EmrtdError::MalformedData)
    );
}

#[test]
fn chunk_longer_than_requested_is_malformed_data() {
    let mut card = ScriptedFile::new(file_with_content(usize::from(LONG_CONTENT)));
    card.chunk_overrun = CHUNK_OVERRUN;
    assert_eq!(
        read_emrtd_file(&mut card, SFI_EF_DG2),
        Err(EmrtdError::MalformedData)
    );
}

#[test]
fn probe_beyond_a_short_object_is_cut_to_the_object() {
    /// Zero content length byte for an empty DG2 TLV fixture.
    const EMPTY_TLV_LEN: u8 = 0;
    let object = [TAG_DG2, EMPTY_TLV_LEN];
    let mut file = object.to_vec();
    file.extend(core::iter::repeat_n(FILLER, TRAILING_PADDING));
    let mut card = ScriptedFile::new(file);
    let read = read_emrtd_file(&mut card, SFI_EF_DG2).expect("the object reads");
    assert_eq!(read, object);
    assert_eq!(card.p1_bytes.len(), 1);
}

#[test]
fn file_at_the_ceiling_reads_by_direct_offset() {
    let file = file_with_content(MAX_EMRTD_FILE_BYTES - LONG_HEADER_LEN);
    let mut card = ScriptedFile::new(file.clone());
    let read = read_emrtd_file(&mut card, SFI_EF_DG2).expect("the file reads");
    assert_eq!(read, file);
    let chunks = card.p1_bytes.get(1..).expect("the probe was sent");
    assert!(!chunks.is_empty());
    assert!(chunks.iter().all(|p1| p1 & P1_SFI_FORM_BIT == 0));
}

#[test]
fn file_above_the_ceiling_is_refused_before_any_chunk() {
    let mut card = ScriptedFile::new(header_announcing(
        MAX_EMRTD_FILE_BYTES - LONG_HEADER_LEN + 1,
    ));
    assert_eq!(
        read_emrtd_file(&mut card, SFI_EF_DG2),
        Err(EmrtdError::MalformedData)
    );
    assert_eq!(card.p1_bytes.len(), 1);
}

#[test]
fn truncated_header_probe_is_malformed_data() {
    let mut card = ScriptedFile::new(vec![TAG_DG2]);
    assert_eq!(
        read_emrtd_file(&mut card, SFI_EF_DG2),
        Err(EmrtdError::MalformedData)
    );
}

#[test]
fn truncated_file_body_is_malformed_data() {
    let mut truncated = header_announcing(usize::from(LONG_CONTENT));
    truncated.extend(core::iter::repeat_n(FILLER, usize::from(SHORT_CONTENT)));
    let mut card = ScriptedFile::new(truncated);
    assert_eq!(
        read_emrtd_file(&mut card, SFI_EF_DG2),
        Err(EmrtdError::MalformedData)
    );
}
