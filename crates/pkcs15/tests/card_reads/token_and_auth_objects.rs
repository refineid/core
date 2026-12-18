// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! EF.TokenInfo and EF.AOD / EF.ODF authentication-object read tests.

use refineid_apdu::iso7816::{AbsolutePath, SelectFile, SelectFileResponseMode, SelectFileTarget};
use refineid_apdu::{ApduClass, FileId, StatusWord, TransportOutcome};
use refineid_ber::{BerEncoder, BerTag, BitString, Integer, OctetString, tlv};
use refineid_pkcs15::{
    EF_AOD_FID, EF_ODF_FID, EF_TOKEN_INFO_FID, Pkcs15Error, Pkcs15Ops, render_chip_serial,
};

use super::support::{
    DER_ZERO_PREFIX, ENUMERATED_TAG, PASSWORD_TYPE_ASCII_NUMERIC, PWD_REFERENCE_TAG,
    READ_CHUNK_LEN, READ_LE_256_LEN, ScriptReply, ScriptedTransport, TYPE_ATTRIBUTES_TAG,
    ok_response, read_wire, response, select_any_by_fid_wire, select_app_wire, select_ef_wire,
    sequence_tag,
};

/// Estonian PIN1 reference in EF.AOD fixtures.
const ESTONIAN_PIN1_REFERENCE: u8 = 0x81;
/// Estonian PIN1 minimum length in EF.AOD fixtures.
const ESTONIAN_PIN1_MIN_LEN: u8 = 4;
/// Estonian PIN1 stored length in EF.AOD fixtures.
const ESTONIAN_PIN1_STORED_LEN: u8 = 12;
/// `pwdFlags` unused-bits octet in EF.AOD fixtures.
const FLAGS_UNUSED_BITS: u8 = 0;
/// `pwdFlags` value octet in EF.AOD fixtures.
const FLAGS_OCTET: u8 = 0;

fn token_info_fixture() -> Vec<u8> {
    let mut inner = BerEncoder::default();
    inner
        .push_tlv(
            u8::try_from(<Integer as BerTag>::TAG).expect("fits"),
            &[1_u8],
        )
        .expect("fixture encodes");
    inner
        .push_tlv(
            u8::try_from(<OctetString as BerTag>::TAG).expect("fits"),
            b"DEMO0001AB1234567".as_slice(),
        )
        .expect("fixture encodes");
    tlv(sequence_tag(), &inner.finish()).expect("fixture encodes")
}

fn aod_fixture(reference: u8, min_len: u8, stored_len: u8) -> Vec<u8> {
    let bit_string_tag = u8::try_from(<BitString as BerTag>::TAG).expect("fits");
    let integer_tag = u8::try_from(<Integer as BerTag>::TAG).expect("fits");
    let mut attrs = BerEncoder::default();
    attrs
        .push_tlv(bit_string_tag, &[FLAGS_UNUSED_BITS, FLAGS_OCTET])
        .expect("fixture encodes");
    attrs
        .push_tlv(ENUMERATED_TAG, &[PASSWORD_TYPE_ASCII_NUMERIC])
        .expect("fixture encodes");
    attrs
        .push_tlv(integer_tag, &[min_len])
        .expect("fixture encodes");
    attrs
        .push_tlv(integer_tag, &[stored_len])
        .expect("fixture encodes");
    let ref_bytes = if reference.leading_zeros() == 0 {
        vec![DER_ZERO_PREFIX, reference]
    } else {
        vec![reference]
    };
    attrs
        .push_tlv(PWD_REFERENCE_TAG, &ref_bytes)
        .expect("fixture encodes");
    let attrs_seq = tlv(sequence_tag(), &attrs.finish()).expect("fixture encodes");
    let type_attrs = tlv(TYPE_ATTRIBUTES_TAG, &attrs_seq).expect("fixture encodes");
    tlv(sequence_tag(), &type_attrs).expect("fixture encodes")
}

#[test]
fn token_info_reads_and_parses() {
    let der = token_info_fixture();

    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (select_ef_wire(EF_TOKEN_INFO_FID), ok_response(&[])),
        (read_wire(0, READ_CHUNK_LEN), ok_response(&der)),
    ]);

    let info = transport.read_token_info().expect("scripted read succeeds");
    assert_eq!(info.version(), 1);
    let serial = render_chip_serial(
        info.serial_number_hex()
            .cloned()
            .expect("fixture carries a serial"),
    );
    assert_eq!(serial, "DEMO0001AB1234567");
    transport.assert_drained();
}

#[test]
fn token_info_reads_after_end_of_file_on_a_long_read() {
    let der = token_info_fixture();

    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (select_ef_wire(EF_TOKEN_INFO_FID), ok_response(&[])),
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&[], StatusWord::EndOfFile),
        ),
        (read_wire(0, READ_LE_256_LEN), ok_response(&der)),
    ]);

    let info = transport
        .read_token_info()
        .expect("the full-window retry succeeds");
    assert_eq!(info.version(), 1);
    assert!(info.serial_number_hex().is_some());
    transport.assert_drained();
}

#[test]
fn authentication_objects_discovers_ef_aod_via_ef_odf_when_ef_4401_is_absent() {
    const TAG_ODF_AUTH_OBJECTS: u8 = 0xA8;
    const EF_ODF_AOD_FID: FileId = FileId::from_u16(0x5006);

    let oct_tag = u8::try_from(<OctetString as BerTag>::TAG).expect("fits");
    let mut path_octets = Vec::new();
    path_octets.extend_from_slice(FileId::MF.as_bytes());
    path_octets.extend_from_slice(EF_ODF_AOD_FID.as_bytes());
    let odf = tlv(
        TAG_ODF_AUTH_OBJECTS,
        &tlv(
            sequence_tag(),
            &tlv(oct_tag, &path_octets).expect("encodes"),
        )
        .expect("encodes"),
    )
    .expect("encodes");
    let aod = aod_fixture(
        ESTONIAN_PIN1_REFERENCE,
        ESTONIAN_PIN1_MIN_LEN,
        ESTONIAN_PIN1_STORED_LEN,
    );
    let select_aod_abs = SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AbsolutePath(
            AbsolutePath::new(vec![EF_ODF_AOD_FID]).expect("valid path"),
        ),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu()
    .as_bytes()
    .to_vec();

    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (
            select_ef_wire(EF_AOD_FID),
            response(&[], StatusWord::FileNotFound),
        ),
        (
            select_any_by_fid_wire(EF_AOD_FID),
            response(&[], StatusWord::FileNotFound),
        ),
        (select_app_wire(), ok_response(&[])),
        (select_ef_wire(EF_ODF_FID), ok_response(&[])),
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&[], StatusWord::EndOfFile),
        ),
        (read_wire(0, READ_LE_256_LEN), ok_response(&odf)),
        (
            read_wire(odf.len(), READ_CHUNK_LEN),
            response(&[], StatusWord::WrongParametersP1P2),
        ),
        (select_aod_abs, ok_response(&[])),
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&[], StatusWord::EndOfFile),
        ),
        (read_wire(0, READ_LE_256_LEN), ok_response(&aod)),
        (
            read_wire(aod.len(), READ_CHUNK_LEN),
            response(&[], StatusWord::WrongParametersP1P2),
        ),
        (select_app_wire(), ok_response(&[])),
    ]);

    let objects = transport
        .read_authentication_objects()
        .expect("EF.ODF-discovered EF.AOD must read cleanly");
    assert!(objects.lists_reference(ESTONIAN_PIN1_REFERENCE));
    transport.assert_drained();
}

#[test]
fn authentication_objects_propagates_transport_and_outcome_errors() {
    let mut on_app = ScriptedTransport::with_replies(vec![(
        select_app_wire(),
        ScriptReply::Error("reader disconnected"),
    )]);
    let error = on_app
        .read_authentication_objects()
        .expect_err("transport error must propagate");
    assert!(matches!(error, Pkcs15Error::Transport(_)));
    on_app.assert_drained();

    let mut on_ef = ScriptedTransport::with_replies(vec![
        (select_app_wire(), ScriptReply::Response(ok_response(&[]))),
        (
            select_ef_wire(EF_AOD_FID),
            ScriptReply::Outcome(TransportOutcome::NoCard),
        ),
    ]);
    let error = on_ef
        .read_authentication_objects()
        .expect_err("card removal must propagate");
    assert!(matches!(
        error,
        Pkcs15Error::Outcome(TransportOutcome::NoCard)
    ));
    on_ef.assert_drained();

    let mut on_read = ScriptedTransport::with_replies(vec![
        (select_app_wire(), ScriptReply::Response(ok_response(&[]))),
        (
            select_ef_wire(EF_AOD_FID),
            ScriptReply::Response(ok_response(&[])),
        ),
        (
            read_wire(0, READ_CHUNK_LEN),
            ScriptReply::Outcome(TransportOutcome::CardReset),
        ),
    ]);
    let error = on_read
        .read_authentication_objects()
        .expect_err("card reset during read must propagate");
    assert!(matches!(
        error,
        Pkcs15Error::Outcome(TransportOutcome::CardReset)
    ));
    on_read.assert_drained();
}

#[test]
fn authentication_objects_reports_file_not_found_when_neither_ef_4401_nor_ef_odf_exists() {
    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (
            select_ef_wire(EF_AOD_FID),
            response(&[], StatusWord::FileNotFound),
        ),
        (
            select_any_by_fid_wire(EF_AOD_FID),
            response(&[], StatusWord::FileNotFound),
        ),
        (select_app_wire(), ok_response(&[])),
        (
            select_ef_wire(EF_ODF_FID),
            response(&[], StatusWord::FileNotFound),
        ),
        (
            select_any_by_fid_wire(EF_ODF_FID),
            response(&[], StatusWord::FileNotFound),
        ),
    ]);

    let error = transport
        .read_authentication_objects()
        .expect_err("missing EF.AOD and EF.ODF must report FileNotFound");
    assert!(matches!(
        error,
        Pkcs15Error::Status(StatusWord::FileNotFound)
    ));
    transport.assert_drained();
}
