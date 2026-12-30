// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Certificate read, DF/MF selection fallback, and DER boundary tests.

use refineid_apdu::iso7816::{SelectFile, SelectFileResponseMode};
use refineid_apdu::{ApduClass, CommandApdu, CommandHeader, FileId, StatusWord};
use refineid_ber::tlv;
use refineid_pkcs15::{CertSlot, DF_ESIGN_FID, Pkcs15Error, Pkcs15Ops};

use super::support::{
    FILLER, ONE_CHUNK_CONTENT_LEN, OVERSIZED_CONTENT_LEN, READ_CHUNK_LEN, ScriptedTransport,
    certificate_fixture, ok_response, read_wire, response, select_any_by_fid_wire, select_app_wire,
    select_child_df_wire, select_ef_wire, select_esign_wire, sequence_tag,
};

/// Certificate content length that forces a two-chunk read.
const TWO_CHUNK_CONTENT_LEN: usize = 300;
/// Surplus bytes past the requested chunk a T=0 61xx chain may
/// deliver when the pending count exceeds the requested length.
const OVERLONG_EXTRA_BYTES: usize = 18;
/// P1 selecting by name, mirroring the implementation's MF fallback. ISO/IEC 7816-4 SELECT FILE.
const P1_SELECT_BY_NAME: u8 = 0x04;
/// BER long-form marker declaring two length octets.
const TWO_OCTET_LONG_FORM: u8 = 0x82;

#[test]
fn authentication_certificate_reads_across_chunks() {
    let der = certificate_fixture(TWO_CHUNK_CONTENT_LEN);
    let total = der.len();
    let first_chunk = &der[..usize::from(READ_CHUNK_LEN)];
    let second_chunk = &der[usize::from(READ_CHUNK_LEN)..];
    let second_len = u8::try_from(second_chunk.len()).expect("remainder fits one read");
    assert!(
        total > usize::from(READ_CHUNK_LEN),
        "fixture must span two chunks"
    );

    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (
            select_ef_wire(CertSlot::Authentication.fid()),
            ok_response(&[]),
        ),
        (read_wire(0, READ_CHUNK_LEN), ok_response(first_chunk)),
        (
            read_wire(usize::from(READ_CHUNK_LEN), second_len),
            ok_response(second_chunk),
        ),
    ]);

    let mut counts = Vec::new();
    let cert = refineid_pkcs15::read_certificate_with_progress(
        &mut transport,
        CertSlot::Authentication,
        |p| {
            counts.push((p.accepted(), p.total()));
        },
    )
    .expect("scripted read succeeds");
    assert_eq!(counts, [(first_chunk.len(), total), (total, total)]);
    assert_eq!(cert.as_bytes(), der.as_slice());
    transport.assert_drained();
}

#[test]
fn split_header_and_padding_count_only_the_declared_certificate() {
    let der = certificate_fixture(ONE_CHUNK_CONTENT_LEN);
    let mut padded = der[1..].to_vec();
    padded.extend_from_slice(&[FILLER; OVERLONG_EXTRA_BYTES]);
    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (
            select_ef_wire(CertSlot::Authentication.fid()),
            ok_response(&[]),
        ),
        (read_wire(0, READ_CHUNK_LEN), ok_response(&der[..1])),
        (read_wire(1, READ_CHUNK_LEN), ok_response(&padded)),
    ]);
    let mut counts = Vec::new();
    let cert = refineid_pkcs15::read_certificate_with_progress(
        &mut transport,
        CertSlot::Authentication,
        |p| {
            counts.push((p.accepted(), p.total()));
        },
    )
    .expect("one object");
    assert_eq!(counts, [(der.len(), der.len())]);
    assert_eq!(cert.as_bytes(), der.as_slice());
    transport.assert_drained();
}

#[test]
fn signature_certificate_prefers_the_named_esign_directory() {
    let der = certificate_fixture(ONE_CHUNK_CONTENT_LEN);

    let mut transport = ScriptedTransport::new(vec![
        (select_any_by_fid_wire(FileId::MF), ok_response(&[])),
        (select_esign_wire(), ok_response(&[])),
        (select_ef_wire(CertSlot::Signature.fid()), ok_response(&[])),
        (read_wire(0, READ_CHUNK_LEN), ok_response(&der)),
    ]);

    let cert = transport
        .read_certificate(CertSlot::Signature)
        .expect("scripted read succeeds");
    assert_eq!(cert.as_bytes(), der.as_slice());
    assert!(CertSlot::Signature.requires_mf_traversal());
    assert!(!CertSlot::Authentication.requires_mf_traversal());
    transport.assert_drained();
}

#[test]
fn signature_certificate_falls_back_to_the_esign_file_identifier() {
    let der = certificate_fixture(ONE_CHUNK_CONTENT_LEN);

    let mut transport = ScriptedTransport::new(vec![
        (select_any_by_fid_wire(FileId::MF), ok_response(&[])),
        (select_esign_wire(), response(&[], StatusWord::FileNotFound)),
        (select_child_df_wire(DF_ESIGN_FID), ok_response(&[])),
        (select_ef_wire(CertSlot::Signature.fid()), ok_response(&[])),
        (read_wire(0, READ_CHUNK_LEN), ok_response(&der)),
    ]);

    let cert = transport
        .read_certificate(CertSlot::Signature)
        .expect("scripted read succeeds");
    assert_eq!(cert.as_bytes(), der.as_slice());
    assert!(CertSlot::Signature.requires_mf_traversal());
    assert!(!CertSlot::Authentication.requires_mf_traversal());
    transport.assert_drained();
}

#[test]
fn esign_file_identifier_falls_back_from_child_to_any_file() {
    let mut transport = ScriptedTransport::new(vec![
        (select_any_by_fid_wire(FileId::MF), ok_response(&[])),
        (select_esign_wire(), response(&[], StatusWord::FileNotFound)),
        (
            select_child_df_wire(DF_ESIGN_FID),
            response(&[], StatusWord::FileNotFound),
        ),
        (select_any_by_fid_wire(DF_ESIGN_FID), ok_response(&[])),
    ]);

    transport
        .select_esign_directory()
        .expect("the any-file fallback succeeds");
    transport.assert_drained();
}

#[test]
fn absent_slot_surfaces_file_not_found() {
    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (
            select_ef_wire(CertSlot::Authentication.fid()),
            response(&[], StatusWord::FileNotFound),
        ),
        (
            select_any_by_fid_wire(CertSlot::Authentication.fid()),
            response(&[], StatusWord::FileNotFound),
        ),
    ]);

    let error = transport
        .read_certificate(CertSlot::Authentication)
        .expect_err("absent slot must not read");
    assert!(matches!(
        error,
        Pkcs15Error::Status(StatusWord::FileNotFound)
    ));
    transport.assert_drained();
}

#[test]
fn select_mf_falls_back_to_the_by_name_variant() {
    let by_name_wire = CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: SelectFile::INS,
            p1: P1_SELECT_BY_NAME,
            p2: SelectFileResponseMode::None.as_p2(),
        },
        FileId::MF.as_bytes(),
    )
    .expect("file identifiers fit a data field")
    .as_bytes()
    .to_vec();

    let mut transport = ScriptedTransport::new(vec![
        (
            select_any_by_fid_wire(FileId::MF),
            response(&[], StatusWord::FileNotFound),
        ),
        (by_name_wire, ok_response(&[])),
    ]);

    transport.select_mf().expect("fallback variant succeeds");
    transport.assert_drained();
}

#[test]
fn oversized_declared_object_is_rejected() {
    let mut oversized_header = tlv(sequence_tag(), &[]).expect("fixture encodes");
    // Rewrite the empty object's length field into a two-octet long
    // form declaring a content length above the cap.
    oversized_header.truncate(1);
    oversized_header.push(TWO_OCTET_LONG_FORM);
    let declared = u16::try_from(OVERSIZED_CONTENT_LEN).expect("declared length fits two octets");
    oversized_header.extend_from_slice(&declared.to_be_bytes());
    oversized_header.resize(usize::from(READ_CHUNK_LEN), FILLER);

    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (
            select_ef_wire(CertSlot::Authentication.fid()),
            ok_response(&[]),
        ),
        (read_wire(0, READ_CHUNK_LEN), ok_response(&oversized_header)),
    ]);

    let mut reported = false;
    let error = refineid_pkcs15::read_certificate_with_progress(
        &mut transport,
        CertSlot::Authentication,
        |_| reported = true,
    )
    .expect_err("oversized object must not read");
    assert!(!reported);
    assert!(matches!(error, Pkcs15Error::TooLarge));
    transport.assert_drained();
}

#[test]
fn empty_first_read_is_reported_as_empty() {
    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (
            select_ef_wire(CertSlot::Authentication.fid()),
            ok_response(&[]),
        ),
        (read_wire(0, READ_CHUNK_LEN), ok_response(&[])),
    ]);

    let error = transport
        .read_certificate(CertSlot::Authentication)
        .expect_err("an empty file must not read");
    assert!(matches!(error, Pkcs15Error::Empty));
    transport.assert_drained();
}

#[test]
fn overlong_first_chunk_is_accepted_and_advanced_past() {
    let der = certificate_fixture(TWO_CHUNK_CONTENT_LEN);
    let first_len = usize::from(READ_CHUNK_LEN) + OVERLONG_EXTRA_BYTES;
    let first_chunk = &der[..first_len];
    let second_chunk = &der[first_len..];
    let second_len = u8::try_from(second_chunk.len()).expect("remainder fits one read");
    assert!(
        first_len < der.len(),
        "fixture must still span two reads past the surplus"
    );

    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (
            select_ef_wire(CertSlot::Authentication.fid()),
            ok_response(&[]),
        ),
        (read_wire(0, READ_CHUNK_LEN), ok_response(first_chunk)),
        (read_wire(first_len, second_len), ok_response(second_chunk)),
    ]);

    let cert = transport
        .read_certificate(CertSlot::Authentication)
        .expect("a 61xx surplus must read");
    assert_eq!(cert.as_bytes(), der.as_slice());
    transport.assert_drained();
}
