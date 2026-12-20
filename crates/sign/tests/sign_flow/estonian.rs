// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Estonian card signing, DF 2F gate, and re-keyed qualified reference tests.

use refineid_apdu::iso7816::{
    AbsolutePath, DirectOffset15, ReadBinary, ReadBinaryOffset, SelectByAidNoFci, SelectEfNoFci,
    SelectFile, SelectFileResponseMode, SelectFileTarget,
};
use refineid_apdu::{Aid, ApduClass, FileId, ResponseApdu, StatusWord};
use refineid_auth::PinReferenceScheme;
use refineid_digest::Sha384;
use refineid_pkcs15::{EF_ODF_FID, PKCS15_AID, Pkcs15Ops as _};
use refineid_sign::commands::{
    DecipherAlgRef, ExternalHashValue, MseSet, SHA384_LEN, SignatureAlgRef,
};
use refineid_sign::{
    ECDSA_P384_SIG_BYTES, ESTONIAN_QUALIFIED_KEY_REF, KEY_REF_AUTH, KeyRef, QualifiedSignSession,
    QualifiedUnlockError, RSA_3072_SIG_BYTES, RsaCryptogram, SignError, SignOps, SignScheme,
};

use crate::harness::{
    DIGEST_FILL, ESTONIAN_TRIES_FLOOR, ESTONIAN_TRIES_PRISTINE, Path, SIG_FILL, Scripted,
    df2f_body, ecdsa_le, get_data_pin2_wire, mse_wire, pin2, probe_pin2_wire, probe_served,
    pso_cds_empty_wire, pso_hash_wire, success, verify_pin2_wire,
};

#[test]
fn estonian_scheme_preserves_numbering_and_default_qualified_key_reference() {
    let scheme = SignScheme::from(PinReferenceScheme::Estonian);
    assert_eq!(scheme, SignScheme::Estonian);
    assert_eq!(scheme.pin_numbering(), PinReferenceScheme::Estonian);
    assert_eq!(KeyRef::Auth.reference(scheme), Some(KEY_REF_AUTH));
    assert_eq!(
        KeyRef::Sign.reference(scheme),
        Some(ESTONIAN_QUALIFIED_KEY_REF)
    );
}

#[test]
fn estonian_authentication_key_signs_p384_over_pso_hash_and_pso_cds() {
    let digest = [DIGEST_FILL; SHA384_LEN];
    let signature = vec![SIG_FILL; ECDSA_P384_SIG_BYTES];
    let mse = mse_wire(
        SignScheme::Estonian,
        SignatureAlgRef::SHA384_ECDSA,
        KeyRef::Auth,
    );
    assert_eq!(mse.last().copied(), Some(KEY_REF_AUTH));
    let mut transport = Scripted::new(vec![
        (mse, success(vec![])),
        (
            pso_hash_wire(ExternalHashValue::Sha384(Sha384::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(ecdsa_le()), success(signature.clone())),
    ]);

    let result = transport
        .authentication_key(SignScheme::Estonian)
        .sign_prehashed_sha384_ecdsa(Sha384::from_bytes(digest))
        .expect("scripted Estonian authentication sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert!(transport.drained());
}

#[test]
fn estonian_qualified_unlock_blocks_unchanged_pin2_and_signs_once_changed_while_decipher_fails_closed()
 {
    // Unchanged initial PIN 2 (DF 2F == 00) refuses before VERIFY PIN 2.
    let mut blocked_transport = Scripted::with_paths(vec![
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Estonian),
            probe_served(ESTONIAN_TRIES_PRISTINE),
        ),
        (
            Path::Plain,
            get_data_pin2_wire(PinReferenceScheme::Estonian),
            success(df2f_body(false)),
        ),
    ]);
    let unlock_err = blocked_transport
        .unlock_qualified_key(SignScheme::Estonian, pin2())
        .expect_err("Estonian unchanged initial PIN 2 must refuse before VERIFY");
    assert!(matches!(
        unlock_err,
        QualifiedUnlockError::Pin2ChangeRequired
    ));
    assert!(
        blocked_transport.drained(),
        "zero VERIFY PIN 2 APDUs transmitted"
    );

    // Changed PIN 2 (DF 2F == 01) verifies PIN 2 at both 3 and 2 tries left and signs over PSO:HASH + PSO:CDS.
    let digest = [DIGEST_FILL; SHA384_LEN];
    let signature = vec![SIG_FILL; ECDSA_P384_SIG_BYTES];
    for tries in [ESTONIAN_TRIES_PRISTINE, ESTONIAN_TRIES_FLOOR] {
        let mut sign_transport = Scripted::with_paths(vec![
            (
                Path::Plain,
                probe_pin2_wire(PinReferenceScheme::Estonian),
                probe_served(tries),
            ),
            (
                Path::Plain,
                get_data_pin2_wire(PinReferenceScheme::Estonian),
                success(df2f_body(true)),
            ),
            (
                Path::Credential,
                verify_pin2_wire(PinReferenceScheme::Estonian),
                success(vec![]),
            ),
            (
                Path::Plain,
                mse_wire(
                    SignScheme::Estonian,
                    SignatureAlgRef::SHA384_ECDSA,
                    KeyRef::Sign,
                ),
                success(vec![]),
            ),
            (
                Path::Plain,
                pso_hash_wire(ExternalHashValue::Sha384(Sha384::from_bytes(digest))),
                success(vec![]),
            ),
            (
                Path::Plain,
                pso_cds_empty_wire(ecdsa_le()),
                success(signature.clone()),
            ),
        ]);
        let sig = sign_transport
            .unlock_qualified_key(SignScheme::Estonian, pin2())
            .expect("Estonian changed PIN 2 unlocks qualified key")
            .sign_prehashed_sha384_ecdsa(Sha384::from_bytes(digest))
            .expect("Estonian qualified ECDSA sign succeeds");
        assert_eq!(sig.as_bytes(), signature.as_slice());
        assert!(sign_transport.drained());
    }

    let cryptogram =
        RsaCryptogram::from_bytes(vec![DIGEST_FILL; RSA_3072_SIG_BYTES]).expect("modulus-wide");
    let mut decipher_transport = Scripted::new(vec![]);
    let decipher_err = decipher_transport
        .decipher_rsa(
            SignScheme::Estonian,
            KeyRef::Sign,
            DecipherAlgRef::RSA_PKCS1,
            &cryptogram,
        )
        .expect_err("Estonian qualified key does not support RSA decipher");
    assert!(matches!(
        decipher_err,
        SignError::UnsupportedKey {
            scheme: SignScheme::Estonian,
            key: KeyRef::Sign,
        }
    ));
    assert!(decipher_transport.drained(), "zero APDUs transmitted");
}

#[test]
fn estonian_rekeyed_qualified_reference_gates_df2f_and_drives_mse_set() {
    const REKEYED_SIGN_KEY_REF: u8 = 0x07;
    const READ_CHUNK_LEN: u8 = 0xDF;
    const CDF_FID: FileId = FileId::from_u16(0x5103);
    const PRKDF_FID: FileId = FileId::from_u16(0x5101);
    const AOD_FID: FileId = FileId::from_u16(0x5106);

    const ODF_DER: &[u8] = &[
        0xA4, 0x08, 0x30, 0x06, 0x04, 0x04, 0x3F, 0x00, 0x51, 0x03, // Certificates -> MF/5103
        0xA0, 0x08, 0x30, 0x06, 0x04, 0x04, 0x3F, 0x00, 0x51, 0x01, // PrivateKeys -> MF/5101
        0xA8, 0x08, 0x30, 0x06, 0x04, 0x04, 0x3F, 0x00, 0x51, 0x06, // AuthObjects -> MF/5106
    ];
    const CDF_DER: &[u8] = &[
        0x30, 0x15, 0x30, 0x00, 0x30, 0x03, 0x04, 0x01, 0x22, 0xA1, 0x0C, 0x30, 0x0A, 0x30, 0x08,
        0x04, 0x06, 0x3F, 0x00, 0xAD, 0xF2, 0x34, 0x21,
    ];
    const PRKDF_DER: &[u8] = &[
        0xA0,
        0x1A,
        0x30,
        0x03,
        0x04,
        0x01,
        0x02,
        0x30,
        0x0B,
        0x04,
        0x01,
        0x22,
        0x03,
        0x03,
        0x06,
        0x00,
        0x40,
        0x02,
        0x01,
        REKEYED_SIGN_KEY_REF,
        0xA1,
        0x06,
        0x30,
        0x04,
        0x30,
        0x02,
        0x04,
        0x00,
    ];
    const AOD_DER: &[u8] = &[
        0x30, 0x20, 0x30, 0x00, 0x30, 0x03, 0x04, 0x01, 0x02, 0xA1, 0x17, 0x30, 0x15, 0x03, 0x03,
        0x04, 0xCC, 0x10, 0x0A, 0x01, 0x01, 0x02, 0x01, 0x05, 0x02, 0x01, 0x0C, 0x80, 0x02, 0x00,
        0x82, 0x04, 0x01, 0x00,
    ];

    let aid = Aid::from_slice(PKCS15_AID).expect("standard PKCS#15 AID");
    let select_app = SelectByAidNoFci { aid: aid.clone() }
        .into_apdu()
        .as_bytes()
        .to_vec();
    let select_ef = |fid: FileId| SelectEfNoFci { fid }.into_apdu().as_bytes().to_vec();
    let select_abs = |fid: FileId| {
        SelectFile {
            class: ApduClass::Plain,
            target: SelectFileTarget::AbsolutePath(AbsolutePath::new(vec![fid]).expect("path")),
            response_mode: SelectFileResponseMode::None,
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    };
    let read_zero = ReadBinary {
        class: ApduClass::Plain,
        offset: ReadBinaryOffset::Direct(DirectOffset15::try_new(0).expect("zero offset")),
        le: READ_CHUNK_LEN,
    }
    .into_apdu()
    .as_bytes()
    .to_vec();
    let eof_resp = |body: &[u8]| {
        let [sw1, sw2] = StatusWord::EndOfFile.as_u16().to_be_bytes();
        ResponseApdu {
            body: body.to_vec(),
            sw1,
            sw2,
        }
    };

    let mut discovery_transport = Scripted::new(vec![
        (select_app.clone(), success(vec![])),
        (select_ef(EF_ODF_FID), success(vec![])),
        (read_zero.clone(), eof_resp(ODF_DER)),
        (select_abs(CDF_FID), success(vec![])),
        (read_zero.clone(), eof_resp(CDF_DER)),
        (select_abs(PRKDF_FID), success(vec![])),
        (read_zero.clone(), eof_resp(PRKDF_DER)),
        (select_abs(AOD_FID), success(vec![])),
        (read_zero, eof_resp(AOD_DER)),
        (select_app, success(vec![])),
    ]);
    let profile = discovery_transport
        .discover_qualified_signature_profile(&aid)
        .expect("discovers re-keyed qualified profile");
    assert!(discovery_transport.drained());
    let qualified_ref = profile.sign_key_reference();
    assert_eq!(qualified_ref.as_u8(), REKEYED_SIGN_KEY_REF);

    // Unchanged initial PIN 2 is blocked by *_with_reference before VERIFY.
    let mut blocked = Scripted::with_paths(vec![
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Estonian),
            probe_served(ESTONIAN_TRIES_PRISTINE),
        ),
        (
            Path::Plain,
            get_data_pin2_wire(PinReferenceScheme::Estonian),
            success(df2f_body(false)),
        ),
    ]);
    let err = blocked
        .unlock_qualified_key_with_reference(SignScheme::Estonian, qualified_ref, pin2())
        .expect_err("unchanged initial PIN 2 refuses unlock_qualified_key_with_reference");
    assert!(matches!(err, QualifiedUnlockError::Pin2ChangeRequired));
    assert!(blocked.drained());

    // Changed PIN 2 passes the discovered key reference to MSE:Set in both direct and split-session APIs.
    let digest = [DIGEST_FILL; SHA384_LEN];
    let signature = vec![SIG_FILL; ECDSA_P384_SIG_BYTES];
    let rekeyed_mse = MseSet {
        alg_ref: SignatureAlgRef::SHA384_ECDSA,
        key_ref: REKEYED_SIGN_KEY_REF,
    }
    .into_apdu()
    .expect("MSE encodes")
    .as_bytes()
    .to_vec();

    let sign_steps = || {
        vec![
            (
                Path::Plain,
                probe_pin2_wire(PinReferenceScheme::Estonian),
                probe_served(ESTONIAN_TRIES_FLOOR),
            ),
            (
                Path::Plain,
                get_data_pin2_wire(PinReferenceScheme::Estonian),
                success(df2f_body(true)),
            ),
            (
                Path::Credential,
                verify_pin2_wire(PinReferenceScheme::Estonian),
                success(vec![]),
            ),
            (Path::Plain, rekeyed_mse.clone(), success(vec![])),
            (
                Path::Plain,
                pso_hash_wire(ExternalHashValue::Sha384(Sha384::from_bytes(digest))),
                success(vec![]),
            ),
            (
                Path::Plain,
                pso_cds_empty_wire(ecdsa_le()),
                success(signature.clone()),
            ),
        ]
    };

    let mut direct = Scripted::with_paths(sign_steps());
    let direct_sig = direct
        .unlock_qualified_key_with_reference(SignScheme::Estonian, qualified_ref, pin2())
        .expect("re-keyed direct unlock succeeds")
        .sign_prehashed_sha384_ecdsa(Sha384::from_bytes(digest))
        .expect("re-keyed direct sign succeeds");
    assert_eq!(direct_sig.as_bytes(), signature.as_slice());
    assert!(direct.drained());

    let split_transport = Scripted::with_paths(sign_steps());
    let session = QualifiedSignSession::open_with_reference(
        split_transport,
        SignScheme::Estonian,
        qualified_ref,
        pin2(),
    )
    .expect("re-keyed split session opens");
    let (split_transport, split_sig) =
        session.sign_once(|key| key.sign_prehashed_sha384_ecdsa(Sha384::from_bytes(digest)));
    assert_eq!(
        split_sig.expect("re-keyed split sign succeeds").as_bytes(),
        signature.as_slice()
    );
    assert!(split_transport.drained());
}
