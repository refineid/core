// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use refineid_apdu::{Aid, FileId};

pub(super) use refineid_ber::{BerEncoder, tlv, tlv2};

pub(super) use super::{
    ApplicationDirectory, ApplicationDirectoryRead, ApplicationLabel,
    AuthenticationCredentialLookup, CertificateDirectory, CertificateDirectoryRead,
    CertificateRead, CredentialDirectory, CredentialPairingError, DER_SEQUENCE_TAG_OCTET,
    DerCertificate, DirectoryLookup, END_OF_CONTENTS_OCTET, FileContent, FileEnd,
    INDEFINITE_LENGTH, KeyUsageFlags, ObjectClass, ObjectDirectory, ObjectDirectoryRead,
    PADDING_FF_OCTET, PrivateKeyDirectory, PrivateKeyDirectoryRead,
    QualifiedSignatureCredentialLookup, TAG_APPLICATION_IDENTIFIER, TAG_APPLICATION_LABEL,
    TAG_APPLICATION_PATH, TAG_APPLICATION_TEMPLATE, TAG_AUTH_OBJECTS, TAG_BIT_STRING,
    TAG_CERTIFICATES, TAG_DIRECT_OBJECT_VALUE, TAG_INTEGER, TAG_OBJECTS, TAG_OCTET_STRING,
    TAG_PATH_LENGTH, TAG_PRINTABLE_STRING, TAG_PRIVATE_EC_KEY, TAG_PRIVATE_KEYS, TAG_SEQUENCE,
    TAG_TYPE_ATTRIBUTES, TAG_UTF8_STRING, TAG_X509_ATTRIBUTE_CERTIFICATE,
};

mod part_1;

mod part_2;

const TEST_AID: &[u8] = b"test-aid-01";

const OTHER_AID: &[u8] = b"other-aid";

const SHORT_AID: &[u8] = b"test";

const LONG_AID: &[u8] = b"test-aid-01-extra";

const TEST_LABEL: &str = "test application";

const OTHER_LABEL: &str = "another application";

const NOT_UTF8: &[u8] = &[0xFF, 0xFE];

const TAG_URL: u16 = 0x5F50;

const TAG_DISCRETIONARY_DATA: u8 = 0x53;

const LONG_VALUE_LEN: usize = 140;

const FILLER_BYTE: u8 = 0xAA;

const NON_ZERO_TRAILER: u8 = 0x01;

const ODD_PATH_OCTETS: &[u8] = &[0x3F, 0x00, 0x50];

const CERT_DF_FID: FileId = FileId::from_u16(0xADF1);

const AUTH_CERT_FID: FileId = FileId::from_u16(0x3411);

const SIGN_DF_FID: FileId = FileId::from_u16(0xADF2);

const SIGN_CERT_FID: FileId = FileId::from_u16(0x3421);

const ODF_CDF_FID: FileId = FileId::from_u16(0x5003);

const ODF_PRKDF_FID: FileId = FileId::from_u16(0x5001);

const ODF_AOD_FID: FileId = FileId::from_u16(0x5006);

const AUTH_OBJECT_ID: u8 = 0x11;

const SIGN_OBJECT_ID: u8 = 0x21;

const PIN1_AUTH_ID: u8 = 0x01;

const PIN2_AUTH_ID: u8 = 0x02;

const AUTH_KEY_REF: u8 = 0x01;

const SIGN_KEY_REF: u8 = 0x05;

/// Observed Estonian eID auth key usage BIT STRING: 7 unused bits,
/// sign (bit 2) and derive (bit 8) set, nonRepudiation (bit 9) clear.
const AUTH_KEY_USAGE_BITSTRING: &[u8] = &[0x07, 0x20, 0x80];

/// Observed Estonian eID signature key usage BIT STRING: 6 unused
/// bits, nonRepudiation (bit 9) set, sign (bit 2) clear.
const SIGN_KEY_USAGE_BITSTRING: &[u8] = &[0x06, 0x00, 0x40];

const SLICE_INDEX: u8 = 4;

const SLICE_LENGTH: u8 = 16;

const SAMPLE_FILE_LEN: usize = 32;

const TWO_ENTRIES: usize = 2;

const LONG_FORM_ONE_OCTET_MARKER: u8 = 0x81;

const LONG_FORM_TWO_OCTET_MARKER: u8 = 0x82;

const LONG_FORM_THREE_OCTET_MARKER: u8 = 0x83;

const SHORT_DER_CONTENT_LEN: u8 = 4;

const TWO_OCTET_CERT_CONTENT_LEN: usize = 300;

const COMMON_FLAGS_BITSTRING: &[u8] = &[0x06, 0xC0];

fn tag1(value: u16) -> u8 {
    u8::try_from(value).expect("one-byte tag")
}

fn aid(bytes: &[u8]) -> Aid {
    Aid::from_slice(bytes).expect("valid test AID")
}

fn label(text: &str) -> ApplicationLabel {
    text.parse::<ApplicationLabel>()
        .expect("non-empty test label")
}

fn ef_dir_entry(text: &str, id: &[u8], path: Option<&[FileId]>) -> Vec<u8> {
    let mut inner = BerEncoder::default();
    inner
        .push_tlv(tag1(TAG_APPLICATION_IDENTIFIER), id)
        .expect("encodes");
    inner
        .push_tlv(tag1(TAG_APPLICATION_LABEL), text.as_bytes())
        .expect("encodes");
    if let Some(steps) = path {
        let mut raw = Vec::new();
        for fid in steps {
            raw.extend_from_slice(fid.as_bytes());
        }
        inner
            .push_tlv(tag1(TAG_APPLICATION_PATH), &raw)
            .expect("encodes");
    }
    tlv(tag1(TAG_APPLICATION_TEMPLATE), &inner.finish()).expect("encodes")
}

fn encode_path(steps: &[FileId], slice: Option<(u8, u8)>) -> Vec<u8> {
    let mut raw = Vec::new();
    for fid in steps {
        raw.extend_from_slice(fid.as_bytes());
    }
    let mut inner = BerEncoder::default();
    inner
        .push_tlv(tag1(TAG_OCTET_STRING), &raw)
        .expect("encodes");
    if let Some((index, length)) = slice {
        inner
            .push_tlv(tag1(TAG_INTEGER), &[index])
            .expect("encodes");
        inner
            .push_tlv(tag1(TAG_PATH_LENGTH), &[length])
            .expect("encodes");
    }
    tlv(tag1(TAG_SEQUENCE), &inner.finish()).expect("encodes")
}

fn encode_cdf_entry(
    outer_tag: u8,
    name: &str,
    id: u8,
    path: &[FileId],
    slice: Option<(u8, u8)>,
) -> Vec<u8> {
    let common = tlv(
        tag1(TAG_SEQUENCE),
        &tlv(tag1(TAG_UTF8_STRING), name.as_bytes()).expect("encodes"),
    )
    .expect("encodes");
    let class = tlv(
        tag1(TAG_SEQUENCE),
        &tlv(tag1(TAG_OCTET_STRING), &[id]).expect("encodes"),
    )
    .expect("encodes");
    let attrs = tlv(tag1(TAG_SEQUENCE), &encode_path(path, slice)).expect("encodes");
    let type_attrs = tlv(tag1(TAG_TYPE_ATTRIBUTES), &attrs).expect("encodes");
    let mut body = common;
    body.extend_from_slice(&class);
    body.extend_from_slice(&type_attrs);
    tlv(outer_tag, &body).expect("encodes")
}

fn encode_prkdf_entry(
    outer_tag: u8,
    name: &str,
    auth_id: Option<u8>,
    id: u8,
    usage: &[u8],
    key_ref: Option<u8>,
) -> Vec<u8> {
    let mut common_inner = BerEncoder::default();
    common_inner
        .push_tlv(tag1(TAG_UTF8_STRING), name.as_bytes())
        .expect("encodes");
    common_inner
        .push_tlv(tag1(TAG_BIT_STRING), COMMON_FLAGS_BITSTRING)
        .expect("encodes");
    if let Some(aid_byte) = auth_id {
        common_inner
            .push_tlv(tag1(TAG_OCTET_STRING), &[aid_byte])
            .expect("encodes");
    }
    let common = tlv(tag1(TAG_SEQUENCE), &common_inner.finish()).expect("encodes");

    let mut class_inner = BerEncoder::default();
    class_inner
        .push_tlv(tag1(TAG_OCTET_STRING), &[id])
        .expect("encodes");
    class_inner
        .push_tlv(tag1(TAG_BIT_STRING), usage)
        .expect("encodes");
    if let Some(reference) = key_ref {
        class_inner
            .push_tlv(tag1(TAG_INTEGER), &[reference])
            .expect("encodes");
    }
    let class = tlv(tag1(TAG_SEQUENCE), &class_inner.finish()).expect("encodes");
    let empty_path = tlv(
        tag1(TAG_SEQUENCE),
        &tlv(tag1(TAG_OCTET_STRING), &[]).expect("encodes"),
    )
    .expect("encodes");
    let attrs = tlv(tag1(TAG_SEQUENCE), &empty_path).expect("encodes");
    let type_attrs = tlv(tag1(TAG_TYPE_ATTRIBUTES), &attrs).expect("encodes");
    let mut body = common;
    body.extend_from_slice(&class);
    body.extend_from_slice(&type_attrs);
    tlv(outer_tag, &body).expect("encodes")
}
