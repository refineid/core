// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Confirmed READ BINARY loop and EOF binary-search recovery tests.

use refineid_apdu::{CardTransport, CommandApdu, CredentialCommand, StatusWord, TransportOutcome};
use refineid_pkcs15::{FileEnd, Pkcs15Error, Pkcs15Ops};

use super::support::{
    READ_CHUNK_LEN, READ_LE_256_LEN, ScriptedTransport, ok_response, read_wire, response,
};

#[test]
fn read_binary_confirmed_continues_past_short_9000_chunks_until_card_eof() {
    const FIRST_HALF: &[u8] = b"first-half-";
    const SECOND_HALF: &[u8] = b"second-half";

    let mut transport = ScriptedTransport::new(vec![
        (read_wire(0, READ_CHUNK_LEN), ok_response(FIRST_HALF)),
        (
            read_wire(FIRST_HALF.len(), READ_CHUNK_LEN),
            ok_response(SECOND_HALF),
        ),
        (
            read_wire(FIRST_HALF.len() + SECOND_HALF.len(), READ_CHUNK_LEN),
            response(&[], StatusWord::WrongParametersP1P2),
        ),
    ]);

    let content = transport
        .read_binary_confirmed()
        .expect("confirmed read collects both short 9000 chunks");
    assert_eq!(content.end(), FileEnd::Confirmed);
    let mut expected = FIRST_HALF.to_vec();
    expected.extend_from_slice(SECOND_HALF);
    assert_eq!(content.as_bytes(), expected.as_slice());
    transport.assert_drained();
}

#[test]
fn read_binary_confirmed_retries_le_256_after_empty_6282_at_nonzero_offset() {
    const FIRST_CHUNK: &[u8] = b"first-chunk-bytes-";
    const FINAL_TAIL: &[u8] = b"final-tail-bytes";

    let mut transport = ScriptedTransport::new(vec![
        (read_wire(0, READ_CHUNK_LEN), ok_response(FIRST_CHUNK)),
        (
            read_wire(FIRST_CHUNK.len(), READ_CHUNK_LEN),
            response(&[], StatusWord::EndOfFile),
        ),
        (
            read_wire(FIRST_CHUNK.len(), READ_LE_256_LEN),
            ok_response(FINAL_TAIL),
        ),
        (
            read_wire(FIRST_CHUNK.len() + FINAL_TAIL.len(), READ_CHUNK_LEN),
            response(&[], StatusWord::WrongParametersP1P2),
        ),
    ]);

    let content = transport
        .read_binary_confirmed()
        .expect("non-zero offset empty 6282 retries with Le=00 and recovers final tail");
    assert_eq!(content.end(), FileEnd::Confirmed);
    let mut expected = FIRST_CHUNK.to_vec();
    expected.extend_from_slice(FINAL_TAIL);
    assert_eq!(content.as_bytes(), expected.as_slice());
    transport.assert_drained();
}

#[test]
fn read_binary_confirmed_accepts_empty_file_6b00_at_offset_zero() {
    let mut transport = ScriptedTransport::new(vec![(
        read_wire(0, READ_CHUNK_LEN),
        response(&[], StatusWord::WrongParametersP1P2),
    )]);

    let content = transport
        .read_binary_confirmed()
        .expect("empty file returning 6B00 with empty body at offset 0 is confirmed empty");
    assert_eq!(content.end(), FileEnd::Confirmed);
    assert!(content.is_empty());
    transport.assert_drained();
}

/// Models Thales MultiApp v5.1 (EstEID 2025) over PACE secure messaging:
/// any `READ BINARY` whose `Le` (`00` meaning 256) exceeds the remaining
/// file bytes answers `6282` (`EndOfFile`) with an empty body.
struct StrictSmReadCard {
    file: Vec<u8>,
    reads: usize,
}

impl CardTransport for StrictSmReadCard {
    type Error = &'static str;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
        const INS_INDEX: usize = 1;
        /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
        const P1_INDEX: usize = 2;
        /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
        const P2_INDEX: usize = 3;
        const LE_INDEX: usize = 4;
        /// ISO/IEC 7816-4 READ BINARY.
        const INS_READ_BINARY: u8 = 0xB0;
        const FULL_SHORT_WINDOW: usize = 256;

        let bytes = command.as_bytes();
        assert_eq!(bytes[INS_INDEX], INS_READ_BINARY);
        self.reads += 1;
        let offset = (usize::from(bytes[P1_INDEX]) << u8::BITS) | usize::from(bytes[P2_INDEX]);
        let le_wire = bytes[LE_INDEX];
        let want = if le_wire == 0 {
            FULL_SHORT_WINDOW
        } else {
            usize::from(le_wire)
        };
        let remaining = self.file.len().saturating_sub(offset);
        if want > remaining {
            return Ok(TransportOutcome::Response(response(
                &[],
                StatusWord::EndOfFile,
            )));
        }
        Ok(TransportOutcome::Response(ok_response(
            &self.file[offset..offset + want],
        )))
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("no credential command expected")
    }
}

#[test]
fn read_binary_confirmed_recovers_short_files_when_both_chunk_and_le_256_return_empty_6282() {
    const BOUNDARY_SHORT_LEN: usize = (READ_CHUNK_LEN as usize) - 1;
    const SHORT_ODF_LEN: usize = 36;
    const DOC_NUMBER_LEN: usize = 9;
    const SINGLE_BYTE_LEN: usize = 1;
    const EMPTY_LEN: usize = 0;
    const MAX_BINARY_SEARCH_READS: usize = 12;
    const ALPHABET_LEN: usize = 26;

    for len in [
        EMPTY_LEN,
        SINGLE_BYTE_LEN,
        DOC_NUMBER_LEN,
        SHORT_ODF_LEN,
        BOUNDARY_SHORT_LEN,
    ] {
        let payload: Vec<u8> = (0..len)
            .map(|i| b'A' + u8::try_from(i % ALPHABET_LEN).expect("modulo 26 fits in u8"))
            .collect();
        let mut card = StrictSmReadCard {
            file: payload.clone(),
            reads: 0,
        };
        let content = card
            .read_binary_confirmed()
            .expect("binary search recovers exact file content");
        assert_eq!(content.end(), FileEnd::Confirmed);
        assert_eq!(content.as_bytes(), payload.as_slice());
        assert!(
            card.reads <= MAX_BINARY_SEARCH_READS,
            "expected bounded binary search reads for len={len}, got {}",
            card.reads
        );
    }
}

#[test]
fn read_binary_confirmed_propagates_security_error_during_eof_binary_search() {
    const FIRST_MID: u8 = 1 + ((READ_CHUNK_LEN - 1) - 1) / 2;

    let mut transport = ScriptedTransport::new(vec![
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&[], StatusWord::EndOfFile),
        ),
        (
            read_wire(0, READ_LE_256_LEN),
            response(&[], StatusWord::EndOfFile),
        ),
        (
            read_wire(0, FIRST_MID),
            response(&[], StatusWord::SecurityNotSatisfied),
        ),
    ]);

    let err = transport
        .read_binary_confirmed()
        .expect_err("security error during binary search must propagate");
    assert!(matches!(
        err,
        Pkcs15Error::Status(StatusWord::SecurityNotSatisfied)
    ));
    transport.assert_drained();
}

#[test]
fn read_binary_confirmed_marks_incomplete_when_next_offset_probe_returns_data() {
    /// Synthetic card-imposed maximum successful `READ BINARY` length smaller
    /// than `READ_CHUNK_LEN`.
    const MAX_CARD_READ_LEN: usize = 32;
    /// File longer than `MAX_CARD_READ_LEN` so the offset-32 probe sees extra data.
    const FILE_LEN: usize = 40;
    let file: Vec<u8> = vec![b'X'; FILE_LEN];

    struct CappedReadCard {
        file: Vec<u8>,
    }

    impl CardTransport for CappedReadCard {
        type Error = &'static str;

        fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
            const P1_INDEX: usize = 2;
            /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
            const P2_INDEX: usize = 3;
            const LE_INDEX: usize = 4;
            const FULL_SHORT_WINDOW: usize = 256;

            let bytes = command.as_bytes();
            let offset = (usize::from(bytes[P1_INDEX]) << u8::BITS) | usize::from(bytes[P2_INDEX]);
            let want = if bytes[LE_INDEX] == 0 {
                FULL_SHORT_WINDOW
            } else {
                usize::from(bytes[LE_INDEX])
            };
            if want > MAX_CARD_READ_LEN {
                return Ok(TransportOutcome::Response(response(
                    &[],
                    StatusWord::EndOfFile,
                )));
            }
            let end = offset.saturating_add(want).min(self.file.len());
            Ok(TransportOutcome::Response(ok_response(
                &self.file[offset..end],
            )))
        }

        fn transmit_credential(
            &mut self,
            _command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            Err("no credential command expected")
        }
    }

    let mut card = CappedReadCard { file };
    let content = card
        .read_binary_confirmed()
        .expect("probe catches extra bytes without failing");
    assert_eq!(content.end(), FileEnd::Incomplete);
    assert_eq!(content.as_bytes().len(), MAX_CARD_READ_LEN);
}
