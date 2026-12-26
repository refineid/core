// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    LOGIN_READER_EVENTS, TOKEN_INFO_READ_CHUNK, apdu_response, der_tlv, login_cache,
    read_test_cert, read_token_info_wire, retries, select_pkcs15_wire, select_token_info_wire,
    token_info_der_fixture,
};
use super::{
    DER_TAG_INTEGER, DER_TAG_OCTET_STRING, ScriptedLoginCard, StatusWord, build_aod_record,
    probe_ref_wire, read_binary_wire, select_abs_path_no_fci_wire, select_aid_wire,
    select_any_fid_wire, select_ef_wire, select_mf_wire,
};

#[test]
fn directory_discovery_login_and_sign_honor_custom_aid_path_key_ref_and_aod_parameters() {
    exercise_directory(DirectoryFixture::Custom);
}

#[test]
fn discovery_enables_pin_change_for_the_accepted_estonian_directory() {
    exercise_directory(DirectoryFixture::Estonian2025);
}

#[derive(Clone, Copy)]
enum DirectoryFixture {
    Custom,
    Estonian2025,
}

fn exercise_directory(fixture: DirectoryFixture) {
    const CUSTOM_AID: &[u8] = &[0xD2, 0x33, 0x00, 0x00, 0x00, 0x45, 0x45, 0x32];
    const CUSTOM_CERT_DF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0xDF22);
    const CUSTOM_CERT_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x4411);
    const CUSTOM_CDF_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5201);
    const CUSTOM_PRKDF_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5202);
    const CUSTOM_AOD_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5203);
    const CUSTOM_KEY_REF: u8 = 0x03;
    const CUSTOM_PIN1_REF: u8 = 0x84;
    const CUSTOM_MIN: u8 = 5;
    const CUSTOM_STORED: u8 = 8;
    const CUSTOM_MAX: u8 = 8;
    const CUSTOM_PAD: u8 = 0xFF;
    const CUSTOM_PIN1_DIGITS: &[u8] = b"54321";
    const SIGNATURE_FILL: u8 = 0x5A;
    const CUSTOM_AUTH_ID: u8 = 0x11;
    const DER_TAG_AID: u8 = 0x4F;
    const DER_TAG_APP_LABEL: u8 = 0x50;
    const DER_TAG_APP_TEMPLATE: u8 = 0x61;
    const DER_TAG_SEQUENCE: u8 = 0x30;
    const DER_TAG_UTF8_STRING: u8 = 0x0C;
    const DER_TAG_CONTEXT_CONSTRUCTED_0: u8 = 0xA0;
    const DER_TAG_CONTEXT_CONSTRUCTED_1: u8 = 0xA1;
    const DER_TAG_ODF_CERTIFICATES: u8 = 0xA4;
    const DER_TAG_ODF_AUTH_OBJECTS: u8 = 0xA8;
    const ODF_PRKDF_PATH: &[u8] = &[0x3F, 0x00, 0x52, 0x02];
    const ODF_CDF_PATH: &[u8] = &[0x3F, 0x00, 0x52, 0x01];
    const ODF_AOD_PATH: &[u8] = &[0x3F, 0x00, 0x52, 0x03];
    const CERT_OBJECT_ID: &[u8] = &[0x01];
    let path = match fixture {
        DirectoryFixture::Custom => [CUSTOM_CERT_DF, CUSTOM_CERT_EF],
        DirectoryFixture::Estonian2025 => [
            refineid_pkcs15::DF_ESTONIAN_AWP_FID,
            refineid_pkcs15::EF_ESTONIAN_2025_AUTH_CERT_FID,
        ],
    };
    let mut cert_path = refineid_apdu::FileId::MF.as_bytes().to_vec();
    for step in path {
        cert_path.extend_from_slice(step.as_bytes());
    }
    const KEY_USAGE_SIGN_TLV: &[u8] = &[0x03, 0x02, 0x05, 0x20];
    const ONE_OCTET_LEN: u8 = 0x01;
    const APDU_P2_INDEX: usize = 3;
    const APDU_LC_INDEX: usize = 4;
    const APDU_DATA_START: usize = 5;

    let auth_cert_der = read_test_cert("fineid-intermediate-01-citizen-g4e.der");

    // Build synthetic EF.DIR -> EF.ODF -> EF.CDF / EF.PrKDF / EF.AOD.
    let mut dir_entry_body = Vec::new();
    dir_entry_body.extend_from_slice(&der_tlv(DER_TAG_AID, CUSTOM_AID));
    dir_entry_body.extend_from_slice(&der_tlv(
        DER_TAG_APP_LABEL,
        refineid_pkcs15::ESTONIAN_EID_APPLICATION_LABEL.as_bytes(),
    ));
    let ef_dir = der_tlv(DER_TAG_APP_TEMPLATE, &dir_entry_body);

    let odf_entry = |tag: u8, path: &[u8]| {
        der_tlv(
            tag,
            &der_tlv(DER_TAG_SEQUENCE, &der_tlv(DER_TAG_OCTET_STRING, path)),
        )
    };
    let mut ef_odf = Vec::new();
    ef_odf.extend_from_slice(&odf_entry(DER_TAG_CONTEXT_CONSTRUCTED_0, ODF_PRKDF_PATH));
    ef_odf.extend_from_slice(&odf_entry(DER_TAG_ODF_CERTIFICATES, ODF_CDF_PATH));
    ef_odf.extend_from_slice(&odf_entry(DER_TAG_ODF_AUTH_OBJECTS, ODF_AOD_PATH));

    // EF.CDF: single X.509 cert entry at the selected path.
    let mut cdf_body = Vec::new();
    cdf_body.extend_from_slice(&der_tlv(
        DER_TAG_SEQUENCE,
        &der_tlv(DER_TAG_UTF8_STRING, b"Auth Cert"),
    ));
    cdf_body.extend_from_slice(&der_tlv(
        DER_TAG_SEQUENCE,
        &der_tlv(DER_TAG_OCTET_STRING, CERT_OBJECT_ID),
    ));
    let cert_type_attrs = der_tlv(
        DER_TAG_SEQUENCE,
        &der_tlv(DER_TAG_SEQUENCE, &der_tlv(DER_TAG_OCTET_STRING, &cert_path)),
    );
    cdf_body.extend_from_slice(&der_tlv(DER_TAG_CONTEXT_CONSTRUCTED_1, &cert_type_attrs));
    let ef_cdf = der_tlv(DER_TAG_SEQUENCE, &cdf_body);

    // EF.PrKDF: single auth private key (sign=1, nonRepudiation=0) bound to CUSTOM_AUTH_ID and CUSTOM_KEY_REF.
    let mut prkdf_coa = Vec::new();
    prkdf_coa.extend_from_slice(&der_tlv(DER_TAG_UTF8_STRING, b"Auth Key"));
    prkdf_coa.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, &[CUSTOM_AUTH_ID]));
    let mut prkdf_cka = Vec::new();
    prkdf_cka.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, CERT_OBJECT_ID));
    // usage BIT STRING: sign bit set with five unused bits.
    prkdf_cka.extend_from_slice(KEY_USAGE_SIGN_TLV);
    prkdf_cka.extend_from_slice(&[DER_TAG_INTEGER, ONE_OCTET_LEN, CUSTOM_KEY_REF]);
    let mut prkdf_body = Vec::new();
    prkdf_body.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, &prkdf_coa));
    prkdf_body.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, &prkdf_cka));
    prkdf_body.extend_from_slice(&der_tlv(
        DER_TAG_CONTEXT_CONSTRUCTED_1,
        &der_tlv(
            DER_TAG_SEQUENCE,
            &der_tlv(DER_TAG_SEQUENCE, &der_tlv(DER_TAG_OCTET_STRING, &[])),
        ),
    ));
    let ef_prkdf = der_tlv(DER_TAG_CONTEXT_CONSTRUCTED_0, &prkdf_body);

    let ef_aod = match fixture {
        DirectoryFixture::Estonian2025 => {
            // GED24035_015 section 8.3, AUTH PIN.
            const AUTH: u8 = 0x81;
            const MIN: u8 = 4;
            const BLOCK: u8 = 12;
            const PAD: u8 = 0;
            build_aod_record(CUSTOM_AUTH_ID, AUTH, MIN, BLOCK, BLOCK, Some(PAD))
        }
        DirectoryFixture::Custom => build_aod_record(
            CUSTOM_AUTH_ID,
            CUSTOM_PIN1_REF,
            CUSTOM_MIN,
            CUSTOM_STORED,
            CUSTOM_MAX,
            Some(CUSTOM_PAD),
        ),
    };

    let token_info = token_info_der_fixture();

    // 1. Token discovery via `build_token_objects_from_card`.
    let doc_path = refineid_apdu::iso7816::AbsolutePath::new(vec![
        refineid_pkcs15::DF_ESTONIAN_PERSONAL_DATA_FID,
        refineid_pkcs15::EF_ESTONIAN_DOCUMENT_NUMBER_FID,
    ])
    .expect("DF.DD / EF.5007 absolute path is valid");
    let select_doc_wire = refineid_apdu::iso7816::SelectFile {
        class: refineid_apdu::ApduClass::Plain,
        target: refineid_apdu::iso7816::SelectFileTarget::AbsolutePath(doc_path),
        response_mode: refineid_apdu::iso7816::SelectFileResponseMode::Fcp,
    }
    .into_apdu()
    .as_bytes()
    .to_vec();
    let mut discovery_steps: Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)> = vec![
        // FINEID probe fails (card does not publish standard PKCS15_AID).
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::FileNotFound)),
        ),
        // EF.DIR discovery.
        (
            select_mf_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            select_ef_wire(refineid_pkcs15::EF_DIR_FID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_binary_wire(0),
            Ok(apdu_response(&ef_dir, StatusWord::EndOfFile)),
        ),
        // EF.ODF under custom AID.
        (
            select_aid_wire(CUSTOM_AID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            select_ef_wire(refineid_pkcs15::EF_ODF_FID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_binary_wire(0),
            Ok(apdu_response(&ef_odf, StatusWord::EndOfFile)),
        ),
        // EF.CDF at 3F00/5201.
        (
            select_abs_path_no_fci_wire(&[CUSTOM_CDF_EF]),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_binary_wire(0),
            Ok(apdu_response(&ef_cdf, StatusWord::EndOfFile)),
        ),
        // EF.PrKDF at 3F00/5202.
        (
            select_abs_path_no_fci_wire(&[CUSTOM_PRKDF_EF]),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_binary_wire(0),
            Ok(apdu_response(&ef_prkdf, StatusWord::EndOfFile)),
        ),
        // EF.AOD at 3F00/5203.
        (
            select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_binary_wire(0),
            Ok(apdu_response(&ef_aod, StatusWord::EndOfFile)),
        ),
        // Re-select custom AID at end of discover_authentication_profile.
        (
            select_aid_wire(CUSTOM_AID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        // Read certificate at the advertised path in chunked READ BINARY.
        (
            select_abs_path_no_fci_wire(&path),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
    ];
    let mut cert_offset = 0_usize;
    while cert_offset < auth_cert_der.len() {
        let chunk_end = cert_offset
            .saturating_add(usize::from(TOKEN_INFO_READ_CHUNK))
            .min(auth_cert_der.len());
        let sw = if chunk_end == auth_cert_der.len() {
            StatusWord::EndOfFile
        } else {
            StatusWord::Success
        };
        discovery_steps.push((
            read_binary_wire(u16::try_from(cert_offset).expect("offset fits u16")),
            Ok(apdu_response(&auth_cert_der[cert_offset..chunk_end], sw)),
        ));
        cert_offset = chunk_end;
    }
    // Document number absent (DF.DD/5007 + legacy MF/D003) -> fallback to EF.TokenInfo under custom AID.
    discovery_steps.push((
        select_doc_wire,
        Ok(apdu_response(&[], StatusWord::FileNotFound)),
    ));
    discovery_steps.push((
        select_mf_wire(),
        Ok(apdu_response(&[], StatusWord::Success)),
    ));
    discovery_steps.push((
        select_ef_wire(refineid_pkcs15::EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID),
        Ok(apdu_response(&[], StatusWord::FileNotFound)),
    ));
    discovery_steps.push((
        select_any_fid_wire(refineid_pkcs15::EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID),
        Ok(apdu_response(&[], StatusWord::FileNotFound)),
    ));
    discovery_steps.push((
        select_aid_wire(CUSTOM_AID),
        Ok(apdu_response(&[], StatusWord::Success)),
    ));
    discovery_steps.push((
        select_token_info_wire(),
        Ok(apdu_response(&[], StatusWord::Success)),
    ));
    discovery_steps.push((
        read_token_info_wire(),
        Ok(apdu_response(&token_info, StatusWord::Success)),
    ));

    let mut discovery_card = ScriptedLoginCard::new(discovery_steps, None);
    let mut loaded = false;
    let mut objects = super::super::build_token_objects_from_card(
        &mut discovery_card,
        || {
            loaded = true;
            Vec::new()
        },
        &mut None,
    )
    .expect("directory-driven discovery builds Estonian TokenObjects");
    assert!(!loaded);
    if matches!(fixture, DirectoryFixture::Estonian2025) {
        discovery_card.assert_drained();
        assert_eq!(
            objects.kind,
            refineid_card_ops::document::DocumentKind::EstonianId2025
        );
        assert!(super::super::supports_pin_change(objects.session_profile()));
        return;
    }
    assert!(objects.pending_directory());
    assert!(objects.awaits_issuers());
    objects.resolve_offline(&[]);
    assert!(objects.pending_directory());
    let root = super::OwnedCert::from_der(&read_test_cert("dvv-gov-root-ca-g3-ecc.der"))
        .expect("test root");
    let handle = objects.handle(super::ObjectKind::Certificate);
    objects.resolve_offline(core::slice::from_ref(&root));
    assert!(!objects.awaits_issuers());
    assert_eq!(objects.handle(super::ObjectKind::Certificate), handle);
    assert!(objects.object_exists(super::ObjectKind::Ca(0)));
    #[cfg(not(feature = "pin-change"))]
    assert!(!super::super::supports_pin_change(
        objects.session_profile()
    ));
    discovery_card.assert_drained();
    assert_eq!(
        objects.session_profile().pin_scheme(),
        Some(refineid_auth::PinReferenceScheme::Estonian)
    );
    assert_eq!(
        objects.session_profile().pin1_length_range(),
        Some(refineid_auth::PasswordLengthRange::new(CUSTOM_MIN, CUSTOM_MAX).expect("range"))
    );
    let profile = objects.session_profile().clone();

    // 2. Login confirms live EF.AOD and verifies with CUSTOM_PIN1_REF, CUSTOM_STORED, and CUSTOM_PAD.
    let pristine = refineid_auth::PinReferenceScheme::Estonian.pin_retry_limit();
    let probe_ok = Ok(apdu_response(
        &[],
        StatusWord::PinIncorrect {
            retries: retries(pristine),
        },
    ));
    let login_steps = vec![
        (
            select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_binary_wire(0),
            Ok(apdu_response(&ef_aod, StatusWord::EndOfFile)),
        ),
        (
            select_aid_wire(CUSTOM_AID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (probe_ref_wire(CUSTOM_PIN1_REF), probe_ok.clone()),
        (
            select_aid_wire(CUSTOM_AID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            select_token_info_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_token_info_wire(),
            Ok(apdu_response(&token_info, StatusWord::Success)),
        ),
        (probe_ref_wire(CUSTOM_PIN1_REF), probe_ok.clone()),
    ];
    let mut login_card = ScriptedLoginCard::new(login_steps, Some(Ok(StatusWord::Success)));
    let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(login_cache()));
    let pin =
        crate::pin::PinBytes::new(CUSTOM_PIN1_DIGITS.to_vec()).expect("5-digit PIN fits 5..=8");
    super::super::run_card_login_with_profile(
        &mut login_card,
        || Ok(LOGIN_READER_EVENTS),
        &pin_cache,
        pin,
        &profile,
    )
    .expect("directory login succeeds with live-confirmed EF.AOD parameters");
    login_card.assert_drained();
    let verify_wire = login_card
        .last_credential_wire
        .as_ref()
        .expect("VERIFY wire recorded");
    assert_eq!(verify_wire[APDU_P2_INDEX], CUSTOM_PIN1_REF);
    assert_eq!(verify_wire[APDU_LC_INDEX], CUSTOM_STORED);
    assert_eq!(
        &verify_wire[APDU_DATA_START..],
        &[
            b'5', b'4', b'3', b'2', b'1', CUSTOM_PAD, CUSTOM_PAD, CUSTOM_PAD
        ]
    );

    // 3. Sign re-confirms live EF.AOD, checks out bound PIN1, verifies with custom P2/pad,
    //    and issues MSE:Set with re-keyed EF.PrKDF key reference CUSTOM_KEY_REF.
    let digest = refineid_digest::Sha384::of(b"directory re-keyed estonian sign test");
    let signature = vec![SIGNATURE_FILL; super::super::ECDSA_P384_SIGNATURE_BYTES];
    let mse_wire = refineid_sign::commands::MseSet {
        alg_ref: refineid_sign::commands::SignatureAlgRef::SHA384_ECDSA,
        key_ref: CUSTOM_KEY_REF,
    }
    .into_apdu()
    .expect("MSE:Set encodes")
    .as_bytes()
    .to_vec();
    let hash_wire = refineid_sign::commands::PsoHashExternal {
        hash: refineid_sign::commands::ExternalHashValue::Sha384(digest),
    }
    .into_apdu()
    .expect("PSO:HASH encodes")
    .as_bytes()
    .to_vec();
    let cds_le =
        refineid_sign::commands::expected_length_le(super::super::ECDSA_P384_SIGNATURE_BYTES);
    let cds_wire = refineid_sign::commands::PsoComputeDigitalSignature
        .into_apdu(cds_le)
        .as_bytes()
        .to_vec();
    let sign_steps = vec![
        (
            select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_binary_wire(0),
            Ok(apdu_response(&ef_aod, StatusWord::EndOfFile)),
        ),
        (
            select_aid_wire(CUSTOM_AID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (probe_ref_wire(CUSTOM_PIN1_REF), probe_ok.clone()),
        (
            select_aid_wire(CUSTOM_AID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            select_token_info_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_token_info_wire(),
            Ok(apdu_response(&token_info, StatusWord::Success)),
        ),
        (probe_ref_wire(CUSTOM_PIN1_REF), probe_ok),
        (mse_wire, Ok(apdu_response(&[], StatusWord::Success))),
        (hash_wire, Ok(apdu_response(&[], StatusWord::Success))),
        (cds_wire, Ok(apdu_response(&signature, StatusWord::Success))),
    ];
    let mut sign_card = ScriptedLoginCard::new(sign_steps, Some(Ok(StatusWord::Success)));
    let request =
        crate::sign::CardSignInput::parse(crate::sign::UnvalidatedPkcs11Input::for_mechanism(
            crate::sign::Mechanism::Ecdsa,
            digest.as_bytes(),
        ))
        .expect("SHA-384 ECDSA digest parses");
    let signed = super::super::run_card_sign_with_profile(
        &mut sign_card,
        || Ok(LOGIN_READER_EVENTS),
        &pin_cache,
        &profile,
        request,
    )
    .expect("directory sign checks out bound PIN1 and uses EF.PrKDF key ref");
    assert_eq!(signed.as_bytes(), signature);
    sign_card.assert_drained();
    assert_eq!(sign_card.credentials_sent, 1);
    assert!(
        pin_cache
            .lock()
            .expect("cache mutex is unpoisoned")
            .holds_pin1()
    );
}
