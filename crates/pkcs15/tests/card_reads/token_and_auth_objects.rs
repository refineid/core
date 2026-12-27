// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! EF.TokenInfo and EF.AOD / EF.ODF authentication-object read tests.

use refineid_apdu::iso7816::{AbsolutePath, SelectFile, SelectFileResponseMode, SelectFileTarget};
use refineid_apdu::{ApduClass, FileId, ResponseApdu, StatusWord, TransportOutcome};
use refineid_ber::{BerEncoder, BerTag, BitString, Integer, OctetString, Utf8String, tlv};
use refineid_pkcs15::{
    ChipSerial, EF_AOD_FID, EF_ODF_FID, EF_TOKEN_INFO_FID, Pkcs15Error, Pkcs15Ops, TokenInfo,
    TokenSerial, render_chip_serial,
};

use super::support::{
    DER_ZERO_PREFIX, ENUMERATED_TAG, OVERSIZED_CONTENT_LEN, PASSWORD_TYPE_ASCII_NUMERIC,
    PWD_REFERENCE_TAG, READ_CHUNK_LEN, READ_LE_256_LEN, ScriptReply, ScriptedTransport,
    TYPE_ATTRIBUTES_TAG, ok_response, read_wire, response, select_any_by_fid_wire, select_app_wire,
    select_ef_wire, sequence_tag,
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

/// Independent READ BINARY length recorded in the citizen-card trace,
/// https://github.com/refineid/apple/issues/138 (serial-only comparison).
const OBSERVED_READ_LENGTH: u8 = 32;
/// Sample version for the optional-field layouts under test
/// (ISO/IEC 7816-15 section 8.2, TokenInfo.version).
const TOKEN_INFO_VERSION: u8 = 1;

fn citizen_serial() -> ChipSerial {
    ChipSerial::new("DEMO0001AB1234567".to_owned())
}

/// Generate each shape through the same BER vocabulary as the card reader.
/// The fake file is cut to the requested window only after encoding.
enum TokenLayout {
    Minimal,
    WithManufacturer,
    Oversized,
    MissingSerial,
    EmptySerial,
    NegativeVersion,
    LabelInSerialPosition,
    Packed,
    Printable,
}

impl TokenLayout {
    fn encoded(self) -> Vec<u8> {
        let serial = citizen_serial();
        let version = if matches!(self, Self::NegativeVersion) {
            // X.690 INTEGER is signed. All bits set encodes minus one.
            u8::MAX
        } else {
            TOKEN_INFO_VERSION
        };
        let mut fields = BerEncoder::default();
        fields
            .push_tlv(u8::try_from(Integer::TAG).expect("integer tag"), &[version])
            .expect("version");
        let octets = u8::try_from(OctetString::TAG).expect("serial tag");
        let label = u8::try_from(Utf8String::TAG).expect("manufacturer tag");
        match self {
            Self::MissingSerial => {}
            Self::EmptySerial => fields.push_tlv(octets, &[]).expect("empty"),
            Self::LabelInSerialPosition => fields.push_tlv(label, b"label").expect("label"),
            Self::Packed => fields.push_tlv(octets, &[u8::MAX]).expect("packed"),
            Self::Printable => {
                let display = format!("{:x}", u8::MAX);
                fields
                    .push_tlv(octets, display.as_bytes())
                    .expect("printable");
            }
            Self::Minimal | Self::WithManufacturer | Self::Oversized | Self::NegativeVersion => {
                fields
                    .push_tlv(octets, serial.as_str().as_bytes())
                    .expect("serial");
            }
        }
        let label_size = match self {
            // The manufacturer alone fills the requested window. The serial fits
            // ahead of it, so the transfer must end inside the label.
            Self::WithManufacturer => Some(usize::from(OBSERVED_READ_LENGTH)),
            Self::Oversized => Some(OVERSIZED_CONTENT_LEN),
            _ => None,
        };
        if let Some(size) = label_size {
            fields
                .push_tlv(label, &vec![b'M'; size])
                .expect("manufacturer");
        }
        let fields = fields.finish();
        let mut file = tlv(sequence_tag(), &fields).expect("sequence");
        if matches!(self, Self::MissingSerial) {
            // File padding outside the sequence must never supply a missing field.
            file.extend(tlv(octets, serial.as_str().as_bytes()).expect("outside field"));
        }
        file
    }
}

fn serial_read(reply: ResponseApdu) -> Result<TokenSerial, Pkcs15Error<String>> {
    let mut transport = ScriptedTransport::new(vec![
        (select_ef_wire(EF_TOKEN_INFO_FID), ok_response(&[])),
        (read_wire(0, OBSERVED_READ_LENGTH), reply),
    ]);
    let observed = transport.read_selected_token_serial();
    transport.assert_drained();
    observed
}

#[test]
fn selected_serial_needs_only_one_selection_and_one_read() {
    let der = TokenLayout::Minimal.encoded();
    let short = serial_read(response(&der, StatusWord::EndOfFile)).expect("short object");
    for layout in [TokenLayout::Minimal, TokenLayout::WithManufacturer] {
        let mut file = layout.encoded();
        let full = TokenInfo::parse(&file).expect("full object");
        assert_eq!(
            short.rendered(),
            render_chip_serial(full.serial_number_hex().expect("full serial").clone())
        );
        if file.len() > usize::from(OBSERVED_READ_LENGTH) {
            file.truncate(usize::from(OBSERVED_READ_LENGTH));
            assert!(serial_read(response(&file, StatusWord::EndOfFile)).is_err());
        }
        assert!(serial_read(ok_response(&file)).is_ok_and(|serial| serial == short));
    }
    assert_eq!(short.rendered(), citizen_serial());
}

#[test]
fn selected_serial_stops_if_the_expected_file_cannot_be_selected() {
    let mut transport = ScriptedTransport::new(vec![(
        select_ef_wire(EF_TOKEN_INFO_FID),
        response(&[], StatusWord::FileNotFound),
    )]);
    assert!(matches!(
        transport.read_selected_token_serial(),
        Err(Pkcs15Error::Status(StatusWord::FileNotFound))
    ));
    transport.assert_drained();
}

#[test]
fn selected_serial_rejects_bad_boundaries_and_never_retries() {
    let valid = TokenLayout::Minimal.encoded();
    for end in 0..valid.len() {
        assert!(serial_read(ok_response(&valid[..end])).is_err());
    }
    for layout in [
        TokenLayout::MissingSerial,
        TokenLayout::EmptySerial,
        TokenLayout::NegativeVersion,
        TokenLayout::LabelInSerialPosition,
        TokenLayout::Oversized,
    ] {
        let mut file = layout.encoded();
        file.truncate(usize::from(OBSERVED_READ_LENGTH));
        assert!(serial_read(ok_response(&file)).is_err());
    }
    assert!(matches!(
        serial_read(response(&valid, StatusWord::FileNotFound)),
        Err(Pkcs15Error::Status(StatusWord::FileNotFound))
    ));
    let oversized = TokenLayout::WithManufacturer.encoded();
    assert!(matches!(
        serial_read(ok_response(&oversized)),
        Err(Pkcs15Error::TooLarge)
    ));
}

#[test]
fn identical_display_strings_do_not_match_different_serials() {
    let ascii = serial_read(ok_response(&TokenLayout::Printable.encoded())).expect("printable");
    let packed = serial_read(ok_response(&TokenLayout::Packed.encoded())).expect("packed");
    assert_eq!(ascii.rendered(), packed.rendered());
    assert!(ascii != packed);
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
    let der = TokenLayout::Minimal.encoded();

    let mut transport = ScriptedTransport::new(vec![
        (select_app_wire(), ok_response(&[])),
        (select_ef_wire(EF_TOKEN_INFO_FID), ok_response(&[])),
        (read_wire(0, READ_CHUNK_LEN), ok_response(&der)),
    ]);

    let info = transport.read_token_info().expect("scripted read succeeds");
    assert_eq!(info.version(), u32::from(TOKEN_INFO_VERSION));
    let serial = render_chip_serial(
        info.serial_number_hex()
            .cloned()
            .expect("fixture carries a serial"),
    );
    assert_eq!(serial, citizen_serial());
    transport.assert_drained();
}

#[test]
fn token_info_reads_after_end_of_file_on_a_long_read() {
    let der = TokenLayout::Minimal.encoded();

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
    assert_eq!(info.version(), u32::from(TOKEN_INFO_VERSION));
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
