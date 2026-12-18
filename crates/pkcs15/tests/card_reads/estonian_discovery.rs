// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Estonian EF.DIR / EF.ODF / EF.CDF / EF.PrKDF / EF.AOD profile discovery tests.

use refineid_apdu::iso7816::{
    AbsolutePath, SelectByAidNoFci, SelectFile, SelectFileResponseMode, SelectFileTarget,
};
use refineid_apdu::{Aid, ApduClass, FileId, StatusWord};
use refineid_ber::{BerEncoder, BerTag, BitString, Integer, OctetString, Utf8String, tlv};
use refineid_pkcs15::{
    EF_DIR_FID, EF_ODF_FID, ESTONIAN_EID_APPLICATION_LABEL, PasswordObject, Pkcs15Ops,
};

use super::support::{
    DER_ZERO_PREFIX, ENUMERATED_TAG, ONE_CHUNK_CONTENT_LEN, PASSWORD_TYPE_ASCII_NUMERIC,
    PWD_REFERENCE_TAG, READ_CHUNK_LEN, ScriptedTransport, TYPE_ATTRIBUTES_TAG, certificate_fixture,
    ok_response, read_wire, response, select_any_by_fid_wire, select_ef_wire, sequence_tag,
};

const CUSTOM_ESTONIAN_AID: &[u8] = b"EESTI-EID-2030";
const TAG_APP_TEMPLATE: u8 = 0x61;
const TAG_APP_AID: u8 = 0x4F;
const TAG_APP_LABEL: u8 = 0x50;
const TAG_ODF_PRKDF: u8 = 0xA0;
const TAG_ODF_CDF: u8 = 0xA4;
const TAG_ODF_AOD: u8 = 0xA8;
const TAG_PRIVATE_EC_KEY: u8 = 0xA0;
const CUSTOM_CDF_FID: FileId = FileId::from_u16(0x5103);
const CUSTOM_PRKDF_FID: FileId = FileId::from_u16(0x5101);
const CUSTOM_AOD_FID: FileId = FileId::from_u16(0x5106);
const PUK_AUTH_ID: u8 = 0x03;
const PUK_MIN: u8 = 8;
const PUK_FLAGS: &[u8] = &[0x01, 0xFE];

struct EstonianProfileFixtureParams<'a> {
    cert_label: &'a [u8],
    key_label: &'a [u8],
    pin_label: &'a [u8],
    puk_label: &'a [u8],
    cert_df_fid: FileId,
    cert_fid: FileId,
    object_id: u8,
    pin_auth_id: u8,
    key_ref: u8,
    pin_ref: u8,
    puk_ref: u8,
    pin_min: u8,
    pin_stored: u8,
    pad_byte: u8,
    usage_bits: &'a [u8],
    pin_flags: &'a [u8],
}

fn path_tlv(oct_tag: u8, steps: &[FileId]) -> Vec<u8> {
    let mut raw = Vec::new();
    for fid in steps {
        raw.extend_from_slice(fid.as_bytes());
    }
    tlv(sequence_tag(), &tlv(oct_tag, &raw).expect("encodes")).expect("encodes")
}

fn select_abs(steps: &[FileId]) -> Vec<u8> {
    SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AbsolutePath(
            AbsolutePath::new(steps.to_vec()).expect("valid path"),
        ),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

struct AodRecordParams<'a> {
    label: &'a [u8],
    auth_id: u8,
    protecting: Option<u8>,
    flags: &'a [u8],
    min: u8,
    stored: u8,
    reference: u8,
    pad_byte: u8,
}

fn aod_record(params: &AodRecordParams<'_>) -> Vec<u8> {
    let oct_tag = u8::try_from(<OctetString as BerTag>::TAG).expect("fits");
    let bit_tag = u8::try_from(<BitString as BerTag>::TAG).expect("fits");
    let int_tag = u8::try_from(<Integer as BerTag>::TAG).expect("fits");
    let utf8_tag = u8::try_from(<Utf8String as BerTag>::TAG).expect("fits");

    let mut common = BerEncoder::default();
    common.push_tlv(utf8_tag, params.label).expect("encodes");
    if let Some(puk) = params.protecting {
        common.push_tlv(oct_tag, &[puk]).expect("encodes");
    }
    let class = tlv(
        sequence_tag(),
        &tlv(oct_tag, &[params.auth_id]).expect("encodes"),
    )
    .expect("encodes");
    let mut attrs = BerEncoder::default();
    attrs.push_tlv(bit_tag, params.flags).expect("encodes");
    attrs
        .push_tlv(ENUMERATED_TAG, &[PASSWORD_TYPE_ASCII_NUMERIC])
        .expect("encodes");
    attrs.push_tlv(int_tag, &[params.min]).expect("encodes");
    attrs.push_tlv(int_tag, &[params.stored]).expect("encodes");
    attrs
        .push_tlv(PWD_REFERENCE_TAG, &[DER_ZERO_PREFIX, params.reference])
        .expect("encodes");
    attrs
        .push_tlv(oct_tag, &[params.pad_byte])
        .expect("encodes");
    let typed = tlv(
        TYPE_ATTRIBUTES_TAG,
        &tlv(sequence_tag(), &attrs.finish()).expect("encodes"),
    )
    .expect("encodes");
    let mut rec = tlv(sequence_tag(), &common.finish()).expect("encodes");
    rec.extend_from_slice(&class);
    rec.extend_from_slice(&typed);
    tlv(sequence_tag(), &rec).expect("encodes")
}

fn build_estonian_profile_transport(
    params: &EstonianProfileFixtureParams<'_>,
) -> (ScriptedTransport, Vec<u8>) {
    let oct_tag = u8::try_from(<OctetString as BerTag>::TAG).expect("fits");
    let bit_tag = u8::try_from(<BitString as BerTag>::TAG).expect("fits");
    let int_tag = u8::try_from(<Integer as BerTag>::TAG).expect("fits");
    let utf8_tag = u8::try_from(<Utf8String as BerTag>::TAG).expect("fits");

    let mut dir_inner = BerEncoder::default();
    dir_inner
        .push_tlv(TAG_APP_AID, CUSTOM_ESTONIAN_AID)
        .expect("encodes");
    dir_inner
        .push_tlv(TAG_APP_LABEL, ESTONIAN_EID_APPLICATION_LABEL.as_bytes())
        .expect("encodes");
    let ef_dir = tlv(TAG_APP_TEMPLATE, &dir_inner.finish()).expect("encodes");

    let mut ef_odf = Vec::new();
    ef_odf.extend_from_slice(
        &tlv(
            TAG_ODF_CDF,
            &path_tlv(oct_tag, &[FileId::MF, CUSTOM_CDF_FID]),
        )
        .expect("encodes"),
    );
    ef_odf.extend_from_slice(
        &tlv(
            TAG_ODF_PRKDF,
            &path_tlv(oct_tag, &[FileId::MF, CUSTOM_PRKDF_FID]),
        )
        .expect("encodes"),
    );
    ef_odf.extend_from_slice(
        &tlv(
            TAG_ODF_AOD,
            &path_tlv(oct_tag, &[FileId::MF, CUSTOM_AOD_FID]),
        )
        .expect("encodes"),
    );

    let cdf_common = tlv(
        sequence_tag(),
        &tlv(utf8_tag, params.cert_label).expect("encodes"),
    )
    .expect("encodes");
    let cdf_class = tlv(
        sequence_tag(),
        &tlv(oct_tag, &[params.object_id]).expect("encodes"),
    )
    .expect("encodes");
    let cdf_type = tlv(
        TYPE_ATTRIBUTES_TAG,
        &tlv(
            sequence_tag(),
            &path_tlv(oct_tag, &[FileId::MF, params.cert_df_fid, params.cert_fid]),
        )
        .expect("encodes"),
    )
    .expect("encodes");
    let mut cdf_body = cdf_common;
    cdf_body.extend_from_slice(&cdf_class);
    cdf_body.extend_from_slice(&cdf_type);
    let ef_cdf = tlv(sequence_tag(), &cdf_body).expect("encodes");

    let mut prkdf_common = BerEncoder::default();
    prkdf_common
        .push_tlv(utf8_tag, params.key_label)
        .expect("encodes");
    prkdf_common
        .push_tlv(oct_tag, &[params.pin_auth_id])
        .expect("encodes");
    let mut prkdf_class = BerEncoder::default();
    prkdf_class
        .push_tlv(oct_tag, &[params.object_id])
        .expect("encodes");
    prkdf_class
        .push_tlv(bit_tag, params.usage_bits)
        .expect("encodes");
    prkdf_class
        .push_tlv(int_tag, &[params.key_ref])
        .expect("encodes");
    let prkdf_type = tlv(
        TYPE_ATTRIBUTES_TAG,
        &tlv(
            sequence_tag(),
            &tlv(sequence_tag(), &tlv(oct_tag, &[]).expect("encodes")).expect("encodes"),
        )
        .expect("encodes"),
    )
    .expect("encodes");
    let mut prkdf_body = tlv(sequence_tag(), &prkdf_common.finish()).expect("encodes");
    prkdf_body.extend_from_slice(&tlv(sequence_tag(), &prkdf_class.finish()).expect("encodes"));
    prkdf_body.extend_from_slice(&prkdf_type);
    let ef_prkdf = tlv(TAG_PRIVATE_EC_KEY, &prkdf_body).expect("encodes");

    let mut ef_aod = aod_record(&AodRecordParams {
        label: params.pin_label,
        auth_id: params.pin_auth_id,
        protecting: Some(PUK_AUTH_ID),
        flags: params.pin_flags,
        min: params.pin_min,
        stored: params.pin_stored,
        reference: params.pin_ref,
        pad_byte: params.pad_byte,
    });
    ef_aod.extend_from_slice(&aod_record(&AodRecordParams {
        label: params.puk_label,
        auth_id: PUK_AUTH_ID,
        protecting: None,
        flags: PUK_FLAGS,
        min: PUK_MIN,
        stored: params.pin_stored,
        reference: params.puk_ref,
        pad_byte: params.pad_byte,
    }));

    let custom_aid = Aid::from_slice(CUSTOM_ESTONIAN_AID).expect("valid custom AID");
    let select_custom_aid = SelectByAidNoFci { aid: custom_aid }
        .into_apdu()
        .as_bytes()
        .to_vec();
    let cert_der = certificate_fixture(ONE_CHUNK_CONTENT_LEN);

    let transport = ScriptedTransport::new(vec![
        (select_any_by_fid_wire(FileId::MF), ok_response(&[])),
        (select_ef_wire(EF_DIR_FID), ok_response(&[])),
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&ef_dir, StatusWord::EndOfFile),
        ),
        (select_custom_aid.clone(), ok_response(&[])),
        (select_ef_wire(EF_ODF_FID), ok_response(&[])),
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&ef_odf, StatusWord::EndOfFile),
        ),
        (select_abs(&[CUSTOM_CDF_FID]), ok_response(&[])),
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&ef_cdf, StatusWord::EndOfFile),
        ),
        (select_abs(&[CUSTOM_PRKDF_FID]), ok_response(&[])),
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&ef_prkdf, StatusWord::EndOfFile),
        ),
        (select_abs(&[CUSTOM_AOD_FID]), ok_response(&[])),
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&ef_aod, StatusWord::EndOfFile),
        ),
        (select_custom_aid, ok_response(&[])),
        (
            select_abs(&[params.cert_df_fid, params.cert_fid]),
            ok_response(&[]),
        ),
        (
            read_wire(0, READ_CHUNK_LEN),
            response(&cert_der, StatusWord::EndOfFile),
        ),
    ]);

    (transport, cert_der)
}

#[test]
fn estonian_profile_discovery_resolves_custom_aid_path_key_ref_and_aod_parameters() {
    const CUSTOM_CERT_DF_FID: FileId = FileId::from_u16(0xADF9);
    const CUSTOM_CERT_FID: FileId = FileId::from_u16(0x3499);
    const AUTH_OBJECT_ID: u8 = 0x11;
    const PIN1_AUTH_ID: u8 = 0x01;
    const CUSTOM_KEY_REF: u8 = 0x03;
    const CUSTOM_PIN1_REF: u8 = 0x84;
    const CUSTOM_PUK_REF: u8 = 0x86;
    const CUSTOM_PIN1_MIN: u8 = 5;
    const CUSTOM_PIN1_STORED: u8 = 8;
    const CUSTOM_PAD_BYTE: u8 = 0xFF;
    const AUTH_USAGE_BITS: &[u8] = &[0x07, 0x20, 0x80];
    const PIN1_FLAGS: &[u8] = &[0x04, 0xCC, 0x10];

    let (mut transport, cert_der) =
        build_estonian_profile_transport(&EstonianProfileFixtureParams {
            cert_label: b"authentication certificate",
            key_label: b"authentication key",
            pin_label: b"PIN",
            puk_label: b"PIN",
            cert_df_fid: CUSTOM_CERT_DF_FID,
            cert_fid: CUSTOM_CERT_FID,
            object_id: AUTH_OBJECT_ID,
            pin_auth_id: PIN1_AUTH_ID,
            key_ref: CUSTOM_KEY_REF,
            pin_ref: CUSTOM_PIN1_REF,
            puk_ref: CUSTOM_PUK_REF,
            pin_min: CUSTOM_PIN1_MIN,
            pin_stored: CUSTOM_PIN1_STORED,
            pad_byte: CUSTOM_PAD_BYTE,
            usage_bits: AUTH_USAGE_BITS,
            pin_flags: PIN1_FLAGS,
        });

    let profile = transport
        .discover_estonian_authentication_profile()
        .expect("directory discovery resolves re-keyed custom Estonian profile");
    assert_eq!(profile.application_aid().as_bytes(), CUSTOM_ESTONIAN_AID);
    assert_eq!(
        profile.auth_cert_path().steps(),
        &[FileId::MF, CUSTOM_CERT_DF_FID, CUSTOM_CERT_FID]
    );
    assert_eq!(profile.auth_key_reference().as_u8(), CUSTOM_KEY_REF);
    assert_eq!(profile.pin1().reference(), CUSTOM_PIN1_REF);
    assert_eq!(profile.pin1().stored_length(), CUSTOM_PIN1_STORED);
    assert_eq!(profile.pin1().pad_char(), Some(CUSTOM_PAD_BYTE));
    assert_eq!(profile.pin1().lengths().min(), usize::from(CUSTOM_PIN1_MIN));
    assert_eq!(
        profile.puk().map(PasswordObject::reference),
        Some(CUSTOM_PUK_REF)
    );

    let cert = transport
        .read_certificate_at(profile.auth_cert_path())
        .expect("certificate reads and validates as single DER SEQUENCE");
    assert_eq!(cert.as_bytes(), cert_der.as_slice());
    transport.assert_drained();
}

#[test]
fn estonian_qualified_signature_profile_discovery_resolves_sign_cert_key_ref_and_pin2() {
    const SIGN_DF_FID: FileId = FileId::from_u16(0xADF2);
    const SIGN_CERT_FID: FileId = FileId::from_u16(0x3421);
    const SIGN_OBJECT_ID: u8 = 0x22;
    const PIN2_AUTH_ID: u8 = 0x02;
    const SIGN_KEY_REF: u8 = 0x05;
    const PIN2_REF: u8 = 0x82;
    const PUK_REF: u8 = 0x83;
    const PIN2_MIN: u8 = 5;
    const PIN2_STORED: u8 = 12;
    const ZERO_PAD_BYTE: u8 = 0x00;
    const SIGN_USAGE_BITS: &[u8] = &[0x06, 0x00, 0x40];
    const PIN2_FLAGS: &[u8] = &[0x04, 0xCC, 0x10];

    let (mut transport, cert_der) =
        build_estonian_profile_transport(&EstonianProfileFixtureParams {
            cert_label: b"signature certificate",
            key_label: b"signature key",
            pin_label: b"PIN2",
            puk_label: b"PUK",
            cert_df_fid: SIGN_DF_FID,
            cert_fid: SIGN_CERT_FID,
            object_id: SIGN_OBJECT_ID,
            pin_auth_id: PIN2_AUTH_ID,
            key_ref: SIGN_KEY_REF,
            pin_ref: PIN2_REF,
            puk_ref: PUK_REF,
            pin_min: PIN2_MIN,
            pin_stored: PIN2_STORED,
            pad_byte: ZERO_PAD_BYTE,
            usage_bits: SIGN_USAGE_BITS,
            pin_flags: PIN2_FLAGS,
        });

    let profile = transport
        .discover_estonian_qualified_signature_profile()
        .expect("directory discovery resolves qualified signature Estonian profile");
    assert_eq!(profile.application_aid().as_bytes(), CUSTOM_ESTONIAN_AID);
    assert_eq!(
        profile.sign_cert_path().steps(),
        &[FileId::MF, SIGN_DF_FID, SIGN_CERT_FID]
    );
    assert_eq!(profile.sign_key_reference().as_u8(), SIGN_KEY_REF);
    assert_eq!(profile.pin2().reference(), PIN2_REF);
    assert_eq!(profile.pin2().stored_length(), PIN2_STORED);
    assert_eq!(profile.pin2().pad_char(), Some(ZERO_PAD_BYTE));
    assert_eq!(profile.pin2().lengths().min(), usize::from(PIN2_MIN));
    assert_eq!(profile.puk().map(PasswordObject::reference), Some(PUK_REF));

    let cert = transport
        .read_certificate_at(profile.sign_cert_path())
        .expect("certificate reads and validates as single DER SEQUENCE");
    assert_eq!(cert.as_bytes(), cert_der.as_slice());
    transport.assert_drained();
}
