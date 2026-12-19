// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Estonian document-number read tests (2025 personal-data and legacy TLV files).

use refineid_apdu::{FileId, StatusWord, TransportOutcome};
use refineid_ber::{BerTag, OctetString, tlv};
use refineid_pkcs15::{
    DF_ESTONIAN_PERSONAL_DATA_FID, DOCUMENT_NUMBER_CHARS, EF_ESTONIAN_DOCUMENT_NUMBER_FID,
    EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID, Pkcs15Error, Pkcs15Ops,
};

use super::support::{
    READ_CHUNK_LEN, READ_LE_256_LEN, ScriptReply, ScriptedTransport, ok_response, read_wire,
    response, select_any_by_fid_wire, select_ef_wire, select_path_wire,
};

/// One extra byte past a valid document number so an overlong EF.5007
/// is detected instead of truncated.
const DOCUMENT_NUMBER_PROBE_SLACK: usize = 1;

fn document_number_probe_len() -> u8 {
    u8::try_from(DOCUMENT_NUMBER_CHARS + DOCUMENT_NUMBER_PROBE_SLACK)
        .expect("document number probe length fits one read")
}

#[test]
fn document_number_reads_from_the_2025_personal_data_file() {
    /// Synthetic printed document number: two letters and seven digits.
    const PRINTED_NUMBER: &str = "AB1234567";

    let mut transport = ScriptedTransport::new(vec![
        (
            select_path_wire(&[
                DF_ESTONIAN_PERSONAL_DATA_FID,
                EF_ESTONIAN_DOCUMENT_NUMBER_FID,
            ]),
            ok_response(&[]),
        ),
        (
            read_wire(0, document_number_probe_len()),
            response(PRINTED_NUMBER.as_bytes(), StatusWord::EndOfFile),
        ),
    ]);

    let number = transport
        .read_document_number()
        .expect("the document number reads");
    assert_eq!(number.as_str(), PRINTED_NUMBER);
    transport.assert_drained();
}

#[test]
fn document_number_retries_with_le_256_after_empty_end_of_file() {
    /// Synthetic printed document number: two letters and seven digits.
    const PRINTED_NUMBER: &str = "AB1234567";

    let mut transport = ScriptedTransport::new(vec![
        (
            select_path_wire(&[
                DF_ESTONIAN_PERSONAL_DATA_FID,
                EF_ESTONIAN_DOCUMENT_NUMBER_FID,
            ]),
            ok_response(&[]),
        ),
        (
            read_wire(0, document_number_probe_len()),
            response(&[], StatusWord::EndOfFile),
        ),
        (
            read_wire(0, READ_LE_256_LEN),
            ok_response(PRINTED_NUMBER.as_bytes()),
        ),
        (
            read_wire(
                PRINTED_NUMBER.len(),
                u8::try_from(DOCUMENT_NUMBER_PROBE_SLACK).expect("fits u8"),
            ),
            response(&[], StatusWord::EndOfFile),
        ),
        (
            read_wire(PRINTED_NUMBER.len(), READ_LE_256_LEN),
            response(&[], StatusWord::EndOfFile),
        ),
    ]);

    let number = transport
        .read_document_number()
        .expect("the full-window retry reads the document number");
    assert_eq!(number.as_str(), PRINTED_NUMBER);
    transport.assert_drained();
}

#[test]
fn document_number_rejects_short_chunk_followed_by_extra_byte() {
    /// Synthetic nine-byte prefix returned before the tenth byte reveals an overlong file.
    const PREFIX: &[u8] = b"AB1234567";
    const EXTRA_BYTE: &[u8] = b"0";

    let mut transport = ScriptedTransport::new(vec![
        (
            select_path_wire(&[
                DF_ESTONIAN_PERSONAL_DATA_FID,
                EF_ESTONIAN_DOCUMENT_NUMBER_FID,
            ]),
            ok_response(&[]),
        ),
        (
            read_wire(0, document_number_probe_len()),
            ok_response(PREFIX),
        ),
        (
            read_wire(
                PREFIX.len(),
                u8::try_from(DOCUMENT_NUMBER_PROBE_SLACK).expect("fits u8"),
            ),
            ok_response(EXTRA_BYTE),
        ),
    ]);

    let error = transport
        .read_document_number()
        .expect_err("a short 9000 chunk hiding a tenth byte must be rejected");
    assert!(matches!(error, Pkcs15Error::InvalidData("EF.5007")));
    transport.assert_drained();
}

#[test]
fn document_number_rejects_overlong_ef_5007() {
    /// Synthetic overlong file content: ten ASCII characters instead of nine.
    const OVERLONG_NUMBER: &str = "AB12345670";

    let mut transport = ScriptedTransport::new(vec![
        (
            select_path_wire(&[
                DF_ESTONIAN_PERSONAL_DATA_FID,
                EF_ESTONIAN_DOCUMENT_NUMBER_FID,
            ]),
            ok_response(&[]),
        ),
        (
            read_wire(0, document_number_probe_len()),
            ok_response(OVERLONG_NUMBER.as_bytes()),
        ),
    ]);

    let error = transport
        .read_document_number()
        .expect_err("an overlong EF.5007 must be rejected, not truncated");
    assert!(matches!(error, Pkcs15Error::InvalidData("EF.5007")));
    transport.assert_drained();
}

#[test]
fn document_number_propagates_transport_and_outcome_errors() {
    let mut transport_err = ScriptedTransport::with_replies(vec![(
        select_path_wire(&[
            DF_ESTONIAN_PERSONAL_DATA_FID,
            EF_ESTONIAN_DOCUMENT_NUMBER_FID,
        ]),
        ScriptReply::Error("reader disconnected"),
    )]);
    let error = transport_err
        .read_document_number()
        .expect_err("transport error must propagate immediately");
    assert!(matches!(error, Pkcs15Error::Transport(_)));
    transport_err.assert_drained();

    let mut outcome_err = ScriptedTransport::with_replies(vec![(
        select_path_wire(&[
            DF_ESTONIAN_PERSONAL_DATA_FID,
            EF_ESTONIAN_DOCUMENT_NUMBER_FID,
        ]),
        ScriptReply::Outcome(TransportOutcome::CardReset),
    )]);
    let error = outcome_err
        .read_document_number()
        .expect_err("transport outcome must propagate immediately");
    assert!(matches!(
        error,
        Pkcs15Error::Outcome(TransportOutcome::CardReset)
    ));
    outcome_err.assert_drained();
}

#[test]
fn document_number_reads_from_the_legacy_tlv_file() {
    /// Synthetic printed document number: two letters and seven digits.
    const PRINTED_NUMBER: &str = "AB1234567";
    let tag = u8::try_from(<OctetString as BerTag>::TAG).expect("tag fits one octet");
    let der = tlv(tag, PRINTED_NUMBER.as_bytes()).expect("fixture encodes");

    let mut transport = ScriptedTransport::new(vec![
        (
            select_path_wire(&[
                DF_ESTONIAN_PERSONAL_DATA_FID,
                EF_ESTONIAN_DOCUMENT_NUMBER_FID,
            ]),
            response(&[], StatusWord::FileNotFound),
        ),
        (select_any_by_fid_wire(FileId::MF), ok_response(&[])),
        (
            select_ef_wire(EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID),
            ok_response(&[]),
        ),
        (read_wire(0, READ_CHUNK_LEN), ok_response(&der)),
    ]);

    let number = transport
        .read_document_number()
        .expect("the document number reads");
    assert_eq!(number.as_str(), PRINTED_NUMBER);
    transport.assert_drained();
}

#[test]
fn a_card_without_a_document_number_file_reports_the_missing_file() {
    let mut transport = ScriptedTransport::new(vec![
        (
            select_path_wire(&[
                DF_ESTONIAN_PERSONAL_DATA_FID,
                EF_ESTONIAN_DOCUMENT_NUMBER_FID,
            ]),
            response(&[], StatusWord::FileNotFound),
        ),
        (select_any_by_fid_wire(FileId::MF), ok_response(&[])),
        (
            select_ef_wire(EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID),
            response(&[], StatusWord::FileNotFound),
        ),
        (
            select_any_by_fid_wire(EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID),
            response(&[], StatusWord::FileNotFound),
        ),
    ]);

    let error = transport
        .read_document_number()
        .expect_err("a card without either document-number file must report the missing file");
    assert!(matches!(
        error,
        Pkcs15Error::Status(StatusWord::FileNotFound)
    ));
    transport.assert_drained();
}
