// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    BER_FALSE, DER_TRUE, TAG_BOOLEAN, TAG_OCTET_STRING, TAG_SEQUENCE, TimestampError,
    parse_basic_constraints, parse_extensions, parse_subject_alt_names, parse_timestamp_extensions,
    parse_tst_info, positive_integer, request, select_signer_certificate, token,
    tsa_certificate_is_usable, tsa_name_matches_certificate, verified_token,
    verify_signing_certificate_attribute,
};

pub(super) use crate::ber::{BerTlvAny, Oid as BerOid, tlv};

pub(super) use crate::cades::DigestAlgorithm;

pub(super) use crate::cms::{SignedData, SignerIdentifier};

pub(super) use crate::testkit as kit;

pub(super) use refineid_cms::oid::known;

pub(super) use refineid_cms::x509::DateTime;

mod part_1;

mod part_2;

/// Locally generated ECDSA RFC 3161 token. It deliberately embeds
/// the same signer certificate twice, exercising duplicate-DER
/// de-duplication without creating signer ambiguity.
const TIMESTAMP_TOKEN_HEX: &str = "\
    3082059806092a864886f70d010702a082058930820585020103310f300d060960864801650304020105003081b0060b2a864886f70d0109100104a081a004819d30819a02010106032a03043041300d06096086480165030402020500043038\
    b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b020101180f32303236303830343037353332355a300a020101800201f48101640101ff02087ed2094220bf4c2fa020a41e\
    301c311a301806035504030c11526546696e654944205465737420545341a082036e308201b330820158a00302010202143077c4fc699d4af1b7f82411c474a71737cfd88c300a06082a8648ce3d040302301c311a301806035504030c115265\
    46696e654944205465737420545341301e170d3236303830343037353332355a170d3336303830313037353332355a301c311a301806035504030c11526546696e6549442054657374205453413059301306072a8648ce3d020106082a8648ce\
    3d03010703420004499aff663c52acc174d8bdbe52e8150f961c55bc3c24eeebb374926863975f04bb49048d3aed17acb9c05d555dff64b457675095fe473e85112e3d9301bb703ba3783076301d0603551d0e04160414d8f8beb89ad21c40c5\
    124fd26fd9709a44d78b9b301f0603551d23041830168014d8f8beb89ad21c40c5124fd26fd9709a44d78b9b300c0603551d130101ff04023000300e0603551d0f0101ff0404030206c030160603551d250101ff040c300a06082b0601050507\
    0308300a06082a8648ce3d0403020349003046022100c2fc9f9a589bc7a3dff0a9ab63b55f818c316ebe7a03cd110736bf27870f625102210098b22e62a20207d43ac51840c10eb52b8da6a77cc397a7c1a2b618c833dee886308201b3308201\
    58a00302010202143077c4fc699d4af1b7f82411c474a71737cfd88c300a06082a8648ce3d040302301c311a301806035504030c11526546696e654944205465737420545341301e170d3236303830343037353332355a170d33363038303130\
    37353332355a301c311a301806035504030c11526546696e6549442054657374205453413059301306072a8648ce3d020106082a8648ce3d03010703420004499aff663c52acc174d8bdbe52e8150f961c55bc3c24eeebb374926863975f04bb\
    49048d3aed17acb9c05d555dff64b457675095fe473e85112e3d9301bb703ba3783076301d0603551d0e04160414d8f8beb89ad21c40c5124fd26fd9709a44d78b9b301f0603551d23041830168014d8f8beb89ad21c40c5124fd26fd9709a44\
    d78b9b300c0603551d130101ff04023000300e0603551d0f0101ff0404030206c030160603551d250101ff040c300a06082b06010505070308300a06082a8648ce3d0403020349003046022100c2fc9f9a589bc7a3dff0a9ab63b55f818c316e\
    be7a03cd110736bf27870f625102210098b22e62a20207d43ac51840c10eb52b8da6a77cc397a7c1a2b618c833dee88631820148308201440201013034301c311a301806035504030c11526546696e65494420546573742054534102143077c4\
    fc699d4af1b7f82411c474a71737cfd88c300d06096086480165030402010500a081a4301a06092a864886f70d010903310d060b2a864886f70d0109100104301c06092a864886f70d010905310f170d3236303830343037353332355a302f06\
    092a864886f70d0109043122042009fb1854c4329c0ec28f3e36d3e525db4ccd62ee1d9669485242b637c6bae9dc3037060b2a864886f70d010910022f31283026302430220420e0c8e5e288bd9b94630097cd0937e1d6e3397bb7e4dc5469f2\
    a5151402a24748300a06082a8648ce3d04030204473045022100d6ccde399b1dd61a96d549a47d9d011fead6b02c6a6285d452edf0fad999792402206ec63c57bc92af50d9ce80e8730e9760ccf255242ed6a394a90806223319bc56";

const TIMESTAMP_CERTIFICATE_HEX: &str = "\
    308201b330820158a00302010202143077c4fc699d4af1b7f82411c474a71737cfd88c300a06082a8648ce3d040302301c311a301806035504030c11526546696e654944205465737420545341301e170d3236303830343037353332355a170d\
    3336303830313037353332355a301c311a301806035504030c11526546696e6549442054657374205453413059301306072a8648ce3d020106082a8648ce3d03010703420004499aff663c52acc174d8bdbe52e8150f961c55bc3c24eeebb374\
    926863975f04bb49048d3aed17acb9c05d555dff64b457675095fe473e85112e3d9301bb703ba3783076301d0603551d0e04160414d8f8beb89ad21c40c5124fd26fd9709a44d78b9b301f0603551d23041830168014d8f8beb89ad21c40c512\
    4fd26fd9709a44d78b9b300c0603551d130101ff04023000300e0603551d0f0101ff0404030206c030160603551d250101ff040c300a06082b06010505070308300a06082a8648ce3d0403020349003046022100c2fc9f9a589bc7a3dff0a9ab\
    63b55f818c316ebe7a03cd110736bf27870f625102210098b22e62a20207d43ac51840c10eb52b8da6a77cc397a7c1a2b618c833dee886";

const TAG_INTEGER: u8 = 0x02;
const TAG_OID: u8 = 0x06;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_CONTEXT_0_EXPLICIT: u8 = 0xA0;
const TAG_SEQUENCE_U16: u16 = 0x30;
const TAG_CONTEXT_0_U16: u16 = 0xA0;
const PKI_STATUS_GRANTED: &[u8] = &[0x00];
const TST_INFO_VERSION_V1: &[u8] = &[0x01];
const TST_INFO_SERIAL_ONE: &[u8] = &[0x01];
const CONTENT_INFO_FIELD_COUNT: usize = 2;

const FIXTURE_YEAR: u16 = 2026;
const FIXTURE_MONTH: u8 = 8;
const FIXTURE_DAY: u8 = 4;
const FIXTURE_HOUR: u8 = 7;
const FIXTURE_MINUTE: u8 = 53;
const FIXTURE_SECOND: u8 = 25;

fn intermediate_certificate_der() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/fineid-intermediate-01-citizen-g4e.der"
    ))
    .expect("read intermediate certificate test vector")
}

const EMPTY_SHA384_HEX: &str = "\
    38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da\
    274edebfe76f65fbd51ad2f14898b95b";

const TIMESTAMP_NONCE_HEX: &str = "7ed2094220bf4c2f";

fn unhex(hex_fixture: &str) -> Vec<u8> {
    let cleaned: String = hex_fixture
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    hex::decode(cleaned).expect("fixture hex decodes")
}

fn granted_response(token_der: &[u8]) -> Vec<u8> {
    let status = tlv(TAG_SEQUENCE, &tlv(TAG_INTEGER, PKI_STATUS_GRANTED));
    let mut body = status;
    body.extend_from_slice(token_der);
    tlv(TAG_SEQUENCE, &body)
}

fn certificate_extension(oid: const_oid::ObjectIdentifier, critical: bool) -> Vec<u8> {
    let oid_tag = u8::try_from(<BerOid as crate::ber::BerTag>::TAG)
        .expect("universal OID tag fits in one octet");
    let mut body = tlv(oid_tag, oid.as_bytes());
    if critical {
        body.extend_from_slice(&tlv(TAG_BOOLEAN, &[DER_TRUE]));
    }
    body.extend_from_slice(&tlv(TAG_OCTET_STRING, &tlv(TAG_SEQUENCE, &[])));
    tlv(TAG_SEQUENCE, &body)
}

fn split_tlvs(mut encoded: &[u8]) -> Vec<&[u8]> {
    let mut children = Vec::new();
    while !encoded.is_empty() {
        let child = BerTlvAny::parse(encoded).expect("fixture child TLV parses");
        let (child_der, rest) = encoded.split_at(child.size());
        children.push(child_der);
        encoded = rest;
    }
    children
}

/// Add two copies of a certificate without changing any signed CMS data.
fn token_with_extra_certificate(token_der: &[u8], extra_der: &[u8]) -> Vec<u8> {
    let content_info = BerTlvAny::parse(token_der).expect("ContentInfo parses");
    assert_eq!(content_info.tag(), TAG_SEQUENCE_U16);
    assert_eq!(content_info.size(), token_der.len());
    let content_info_fields = split_tlvs(content_info.value());
    assert_eq!(content_info_fields.len(), CONTENT_INFO_FIELD_COUNT);

    let explicit = BerTlvAny::parse(content_info_fields[1]).expect("[0] content parses");
    assert_eq!(explicit.tag(), TAG_CONTEXT_0_U16);
    let signed_data = BerTlvAny::parse(explicit.value()).expect("SignedData parses");
    assert_eq!(signed_data.tag(), TAG_SEQUENCE_U16);
    assert_eq!(signed_data.size(), explicit.value().len());

    let mut replaced_certificates = false;
    let mut signed_data_body = Vec::new();
    for field_der in split_tlvs(signed_data.value()) {
        let field = BerTlvAny::parse(field_der).expect("SignedData field parses");
        if field.tag() == super::TAG_CONTEXT_0_CONSTRUCTED && !replaced_certificates {
            let mut certificates = split_tlvs(field.value());
            certificates.push(extra_der);
            certificates.push(extra_der);
            certificates.sort_unstable();
            let mut certificate_body = Vec::new();
            for certificate_der in certificates {
                certificate_body.extend_from_slice(certificate_der);
            }
            signed_data_body.extend_from_slice(&tlv(TAG_CONTEXT_0_EXPLICIT, &certificate_body));
            replaced_certificates = true;
        } else {
            signed_data_body.extend_from_slice(field_der);
        }
    }
    assert!(replaced_certificates, "fixture carries certificates");

    let mut content_info_body = content_info_fields[0].to_vec();
    content_info_body.extend_from_slice(&tlv(
        TAG_CONTEXT_0_EXPLICIT,
        &tlv(TAG_SEQUENCE, &signed_data_body),
    ));
    tlv(TAG_SEQUENCE, &content_info_body)
}

fn fixture_time() -> DateTime {
    DateTime::new(
        FIXTURE_YEAR,
        FIXTURE_MONTH,
        FIXTURE_DAY,
        FIXTURE_HOUR,
        FIXTURE_MINUTE,
        FIXTURE_SECOND,
    )
    .expect("valid fixture time")
}

/// A self-issued kit certificate for `key` named `common_name`.
fn kit_certificate(key: &kit::TestKey, common_name: &str) -> Vec<u8> {
    kit::certificate(
        &kit::CertificateSpec {
            serial: kit::TOKEN_SERIAL,
            subject: common_name,
            issuer: common_name,
            not_before: kit::day(kit::TOKEN_SERIAL),
            not_after: kit::day(kit::FIXTURE_LAST_DAY),
            extensions: kit::timestamping_extensions(),
        },
        key,
        key,
    )
}

fn tst_info(digest: &[u8], algorithm: DigestAlgorithm, nonce: Option<&[u8]>) -> Vec<u8> {
    tst_info_with_tsa(digest, algorithm, nonce, None)
}

fn tst_info_with_tsa(
    digest: &[u8],
    algorithm: DigestAlgorithm,
    nonce: Option<&[u8]>,
    tsa: Option<&[u8]>,
) -> Vec<u8> {
    let mut imprint = algorithm.algorithm_identifier();
    imprint.extend_from_slice(&tlv(TAG_OCTET_STRING, digest));
    let mut body = tlv(TAG_INTEGER, TST_INFO_VERSION_V1);
    body.extend_from_slice(&tlv(TAG_OID, crate::oids::TST_INFO.as_bytes()));
    body.extend_from_slice(&tlv(TAG_SEQUENCE, &imprint));
    body.extend_from_slice(&tlv(TAG_INTEGER, TST_INFO_SERIAL_ONE));
    body.extend_from_slice(&tlv(TAG_GENERALIZED_TIME, b"20260803120000Z"));
    if let Some(nonce) = nonce {
        body.extend_from_slice(&tlv(TAG_INTEGER, &positive_integer(nonce)));
    }
    if let Some(tsa) = tsa {
        body.extend_from_slice(&tlv(TAG_CONTEXT_0_EXPLICIT, tsa));
    }
    tlv(TAG_SEQUENCE, &body)
}
