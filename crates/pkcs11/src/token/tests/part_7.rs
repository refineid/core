// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::*;
use super::*;

#[test]
fn directory_discovery_login_and_sign_honor_custom_aid_path_key_ref_and_aod_parameters() {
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
    const SIGNATURE_FILL: u8 = 0x5A;
    const AUTH_CERT_DER: &[u8] =
        include_bytes!("../../../test-certs/fineid-intermediate-01-citizen-g4e.der");

    // Build synthetic EF.DIR -> EF.ODF -> EF.CDF / EF.PrKDF / EF.AOD.
    let mut dir_entry_body = Vec::new();
    dir_entry_body.extend_from_slice(&der_tlv(0x4F, CUSTOM_AID));
    dir_entry_body.extend_from_slice(&der_tlv(
        0x50,
        refineid_pkcs15::ESTONIAN_EID_APPLICATION_LABEL.as_bytes(),
    ));
    let ef_dir = der_tlv(0x61, &dir_entry_body);

    let odf_entry = |tag: u8, path: &[u8]| der_tlv(tag, &der_tlv(0x30, &der_tlv(0x04, path)));
    let mut ef_odf = Vec::new();
    ef_odf.extend_from_slice(&odf_entry(0xA0, &[0x3F, 0x00, 0x52, 0x02]));
    ef_odf.extend_from_slice(&odf_entry(0xA4, &[0x3F, 0x00, 0x52, 0x01]));
    ef_odf.extend_from_slice(&odf_entry(0xA8, &[0x3F, 0x00, 0x52, 0x03]));

    // EF.CDF: single X.509 cert entry with id=[0x01], path=3F00/DF22/4411.
    let mut cdf_body = Vec::new();
    cdf_body.extend_from_slice(&der_tlv(0x30, &der_tlv(0x0C, b"Auth Cert")));
    cdf_body.extend_from_slice(&der_tlv(0x30, &der_tlv(0x04, &[0x01])));
    let cert_type_attrs = der_tlv(
        0x30,
        &der_tlv(0x30, &der_tlv(0x04, &[0x3F, 0x00, 0xDF, 0x22, 0x44, 0x11])),
    );
    cdf_body.extend_from_slice(&der_tlv(0xA1, &cert_type_attrs));
    let ef_cdf = der_tlv(0x30, &cdf_body);

    // EF.PrKDF: single auth private key (sign=1, nonRepudiation=0), id=[0x01],
    // authId=[0x11], keyReference=0x03.
    let mut prkdf_coa = Vec::new();
    prkdf_coa.extend_from_slice(&der_tlv(0x0C, b"Auth Key"));
    prkdf_coa.extend_from_slice(&der_tlv(0x04, &[0x11]));
    let mut prkdf_cka = Vec::new();
    prkdf_cka.extend_from_slice(&der_tlv(0x04, &[0x01]));
    // usage BIT STRING: bit 2 (sign) = 0x20, 5 unused bits
    prkdf_cka.extend_from_slice(&[0x03, 0x02, 0x05, 0x20]);
    prkdf_cka.extend_from_slice(&[0x02, 0x01, CUSTOM_KEY_REF]);
    let mut prkdf_body = Vec::new();
    prkdf_body.extend_from_slice(&der_tlv(0x30, &prkdf_coa));
    prkdf_body.extend_from_slice(&der_tlv(0x30, &prkdf_cka));
    prkdf_body.extend_from_slice(&der_tlv(
        0xA1,
        &der_tlv(0x30, &der_tlv(0x30, &der_tlv(0x04, &[]))),
    ));
    let ef_prkdf = der_tlv(0xA0, &prkdf_body);

    let ef_aod = build_aod_record(
        0x11,
        CUSTOM_PIN1_REF,
        CUSTOM_MIN,
        CUSTOM_STORED,
        CUSTOM_MAX,
        Some(CUSTOM_PAD),
    );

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
        // Read certificate at 3F00/DF22/4411 in chunked READ BINARY.
        (
            select_abs_path_no_fci_wire(&[CUSTOM_CERT_DF, CUSTOM_CERT_EF]),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
    ];
    let mut cert_offset = 0_usize;
    while cert_offset < AUTH_CERT_DER.len() {
        let chunk_end = cert_offset
            .saturating_add(usize::from(TOKEN_INFO_READ_CHUNK))
            .min(AUTH_CERT_DER.len());
        let sw = if chunk_end == AUTH_CERT_DER.len() {
            StatusWord::EndOfFile
        } else {
            StatusWord::Success
        };
        discovery_steps.push((
            read_binary_wire(u16::try_from(cert_offset).expect("offset fits u16")),
            Ok(apdu_response(&AUTH_CERT_DER[cert_offset..chunk_end], sw)),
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
    let objects = super::super::build_token_objects_from_card(&mut discovery_card, &[])
        .expect("directory-driven discovery builds Estonian TokenObjects");
    discovery_card.assert_drained();
    assert_eq!(
        objects.pin_scheme(),
        Some(refineid_auth::PinReferenceScheme::Estonian)
    );
    assert_eq!(
        objects.pin1_length_range(),
        Some(refineid_auth::PasswordLengthRange::new(CUSTOM_MIN, CUSTOM_MAX).expect("range"))
    );
    let profile = objects.session_profile().clone();

    // 2. Login confirms live EF.AOD and verifies with custom P2=0x84, storedLength=8, padChar=0xFF.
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
    let pin_digits = *b"54321";
    let pin = crate::pin::PinBytes::try_from(pin_digits).expect("5-digit PIN fits 5..=8");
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
    assert_eq!(verify_wire[3], CUSTOM_PIN1_REF);
    assert_eq!(verify_wire[4], CUSTOM_STORED);
    assert_eq!(
        &verify_wire[5..],
        &[
            b'5', b'4', b'3', b'2', b'1', CUSTOM_PAD, CUSTOM_PAD, CUSTOM_PAD
        ]
    );

    // 3. Sign re-confirms live EF.AOD, checks out bound PIN1, verifies with custom P2/pad,
    //    and issues MSE:Set with re-keyed EF.PrKDF key reference 0x03.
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
        hash: refineid_sign::commands::ExternalHashValue::Sha384(*digest.as_bytes()),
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
        crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
            .expect("SHA-384 ECDSA digest parses");
    let signed = super::super::run_card_sign_with_profile(
        &mut sign_card,
        || Ok(LOGIN_READER_EVENTS),
        &pin_cache,
        &profile,
        request,
    )
    .expect("directory sign checks out bound PIN1 and uses EF.PrKDF key ref");
    assert_eq!(signed, signature);
    sign_card.assert_drained();
    assert_eq!(sign_card.credentials_sent, 1);
    assert!(
        pin_cache
            .lock()
            .expect("cache mutex is unpoisoned")
            .holds_pin1()
    );
}

#[test]
fn directory_login_and_sign_fail_closed_with_zero_credentials_when_live_aod_drifts_or_omits_pad() {
    const CUSTOM_AID: &[u8] = &[0xD2, 0x33, 0x00, 0x00, 0x00, 0x45, 0x45, 0x32];
    const CUSTOM_AOD_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5203);
    let original_aod = build_aod_record(0x11, 0x84, 4, 12, 12, Some(0x00));
    let profile = super::super::CardSessionProfile::Directory(parsed_directory_profile(
        CUSTOM_AID,
        CUSTOM_AOD_EF,
        0x01,
        0x11,
        &original_aod,
        0x84,
    ));

    let drifted_pad = build_aod_record(0x11, 0x84, 4, 12, 12, Some(0xFF));
    let omitted_pad = build_aod_record(0x11, 0x84, 4, 12, 12, None);
    let digest = refineid_digest::Sha384::of(b"drifted aod sign must send zero credentials");

    for bad_aod in [drifted_pad, omitted_pad] {
        let login_steps = vec![
            (
                select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&bad_aod, StatusWord::EndOfFile)),
            ),
        ];
        let mut login_card = ScriptedLoginCard::new(login_steps.clone(), None);
        let login_cache_arc = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let login_res = super::super::run_card_login_with_profile(
            &mut login_card,
            || Ok(LOGIN_READER_EVENTS),
            &login_cache_arc,
            random_pin(),
            &profile,
        );
        assert_eq!(login_res, Err(CKR_DEVICE_ERROR));
        login_card.assert_drained();
        assert_eq!(login_card.credentials_sent, 0);
        assert!(
            !login_cache_arc
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );

        let mut sign_card = ScriptedLoginCard::new(login_steps, None);
        let sign_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let request =
            crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
                .expect("SHA-384 ECDSA digest parses");
        let sign_res = super::super::run_card_sign_with_profile(
            &mut sign_card,
            || Ok(LOGIN_READER_EVENTS),
            &sign_cache,
            &profile,
            request,
        );
        assert_eq!(sign_res, Err(CKR_DEVICE_ERROR));
        sign_card.assert_drained();
        assert_eq!(sign_card.credentials_sent, 0);
        assert!(
            !sign_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }
}
