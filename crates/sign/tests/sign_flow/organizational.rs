// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Organizational card signing, DF.ESIGN selection, and PIN 2 refusal tests.

use refineid_apdu::iso7816::{SelectFile, SelectFileResponseMode, SelectFileTarget};
use refineid_apdu::{ApduClass, CommandApdu, CommandHeader, PinRetries, ResponseApdu, StatusWord};
use refineid_auth::{
    AuthError, FlooredCredential, PinReferenceScheme, RetryFloorRefusal, VerifyOutcome,
};
use refineid_digest::{Sha256, Sha384};
use refineid_pkcs15::{DF_ESIGN_FID, Pkcs15Error};
use refineid_sign::commands::{ExternalHashValue, SHA256_LEN, SHA384_LEN, SignatureAlgRef};
use refineid_sign::{
    ECDSA_P384_SIG_BYTES, KEY_REF_AUTH, KeyRef, ORG_QUALIFIED_KEY_REF, QualifiedUnlockError,
    RSA_3072_SIG_BYTES, SignOps, SignScheme,
};

use crate::harness::{
    DIGEST_FILL, Path, SIG_FILL, Scripted, TRIES_AFTER_WRONG, TRIES_BELOW_FLOOR, TRIES_PRISTINE,
    ecdsa_le, mse_wire, pin2, probe_pin2_wire, probe_served, pso_cds_inline_wire, rsa_le,
    select_esign_by_name_wire, select_mf_wire, status, success, verify_pin2_wire,
};

/// SELECT P1 for a child DF under the current DF, the fallback the
/// directory walk tries second (FINEID S1 v4.2 section 3.2.2).
const SELECT_CHILD_DF_P1: u8 = 0x01;

/// The organizational qualified sequence up to the signature: SELECT MF,
/// SELECT DF.ESIGN by name, the counter-safe probe of PIN 2, VERIFY
/// PIN 2 under the organizational reference there, and MSE:Set naming
/// the DF.ESIGN-local key.
pub(crate) fn organizational_unlock_steps(
    alg: SignatureAlgRef,
) -> Vec<(Path, Vec<u8>, ResponseApdu)> {
    let mse = mse_wire(SignScheme::Organizational, alg, KeyRef::Sign);
    // The organizational qualified key is named by its local reference,
    // the last byte of the MSE:Set control-reference body.
    assert_eq!(mse.last().copied(), Some(ORG_QUALIFIED_KEY_REF));
    vec![
        (Path::Plain, select_mf_wire(), success(vec![])),
        (Path::Plain, select_esign_by_name_wire(), success(vec![])),
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Organizational),
            probe_served(TRIES_PRISTINE),
        ),
        super::harness::organizational_pin1(),
        (
            Path::Credential,
            verify_pin2_wire(PinReferenceScheme::Organizational),
            success(vec![]),
        ),
        (Path::Plain, mse, success(vec![])),
    ]
}

#[test]
fn organizational_qualified_rsa_enters_esign_verifies_pin2_and_signs_inline() {
    let digest = [DIGEST_FILL; SHA256_LEN];
    let signature = vec![SIG_FILL; RSA_3072_SIG_BYTES];
    let mut steps = organizational_unlock_steps(SignatureAlgRef::SHA256_RSA_PKCS1);
    steps.push((
        Path::Plain,
        pso_cds_inline_wire(
            ExternalHashValue::Sha256(Sha256::from_bytes(digest)),
            rsa_le(),
        ),
        success(signature.clone()),
    ));
    let mut transport = Scripted::with_paths(steps);

    let result = transport
        .unlock_qualified_key(SignScheme::Organizational, pin2())
        .expect("scripted PIN 2 is accepted in DF.ESIGN")
        .sign_prehashed_sha256_rsa(Sha256::from_bytes(digest))
        .expect("scripted organizational RSA sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert!(
        transport.drained(),
        "SELECT MF, SELECT DF.ESIGN, the probe, VERIFY, MSE:Set and one PSO:CDS, nothing else"
    );
}

#[test]
fn organizational_qualified_ecdsa_skips_pso_hash_and_carries_the_digest_inline() {
    let digest = [DIGEST_FILL; SHA384_LEN];
    let signature = vec![SIG_FILL; ECDSA_P384_SIG_BYTES];
    let mut steps = organizational_unlock_steps(SignatureAlgRef::SHA384_ECDSA);
    steps.push((
        Path::Plain,
        pso_cds_inline_wire(
            ExternalHashValue::Sha384(Sha384::from_bytes(digest)),
            ecdsa_le(),
        ),
        success(signature.clone()),
    ));
    let mut transport = Scripted::with_paths(steps);

    let result = transport
        .unlock_qualified_key(SignScheme::Organizational, pin2())
        .expect("scripted PIN 2 is accepted in DF.ESIGN")
        .sign_prehashed_sha384_ecdsa(Sha384::from_bytes(digest))
        .expect("scripted organizational sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert!(transport.drained());
}

#[test]
fn organizational_authentication_key_signs_inline_without_entering_esign() {
    let digest = [DIGEST_FILL; SHA256_LEN];
    let signature = vec![SIG_FILL; RSA_3072_SIG_BYTES];
    let mse = mse_wire(
        SignScheme::Organizational,
        SignatureAlgRef::SHA256_RSA_PSS,
        KeyRef::Auth,
    );
    assert_eq!(mse.last().copied(), Some(KEY_REF_AUTH));
    let mut transport = Scripted::new(vec![
        (mse, success(vec![])),
        (
            pso_cds_inline_wire(
                ExternalHashValue::Sha256(Sha256::from_bytes(digest)),
                rsa_le(),
            ),
            success(signature.clone()),
        ),
    ]);

    let result = transport
        .authentication_key(SignScheme::Organizational)
        .sign_prehashed_sha256_rsa_pss(Sha256::from_bytes(digest))
        .expect("scripted organizational authentication sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert!(transport.drained());
}

#[test]
fn a_refused_esign_directory_sends_no_pin2() {
    let not_found = status(StatusWord::FileNotFound);
    // Every DF.ESIGN variant is refused: by name, then the two file-
    // identifier forms. The script ends there, so a VERIFY would fail it.
    let child_df = CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: SelectFile::INS,
            p1: SELECT_CHILD_DF_P1,
            p2: SelectFileResponseMode::None.as_p2(),
        },
        DF_ESIGN_FID.as_bytes(),
    )
    .expect("child-DF SELECT encodes");
    let any_file = SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AnyByFileId(Some(DF_ESIGN_FID)),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu();
    let mut transport = Scripted::new(vec![
        (select_mf_wire(), success(vec![])),
        (select_esign_by_name_wire(), not_found.clone()),
        (child_df.as_bytes().to_vec(), not_found.clone()),
        (any_file.as_bytes().to_vec(), not_found),
    ]);

    let error = transport
        .unlock_qualified_key(SignScheme::Organizational, pin2())
        .expect_err("no DF.ESIGN, no PIN 2");
    assert!(matches!(
        error,
        QualifiedUnlockError::Directory(Pkcs15Error::Status(StatusWord::FileNotFound))
    ));
    assert!(transport.drained());
}

#[test]
fn a_refused_pin2_yields_no_key() {
    let wrong = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(TRIES_AFTER_WRONG).expect("counter value"),
    };
    let mut transport = Scripted::with_paths(vec![
        (Path::Plain, select_mf_wire(), success(vec![])),
        (Path::Plain, select_esign_by_name_wire(), success(vec![])),
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Organizational),
            probe_served(TRIES_PRISTINE),
        ),
        super::harness::organizational_pin1(),
        (
            Path::Credential,
            verify_pin2_wire(PinReferenceScheme::Organizational),
            status(wrong),
        ),
    ]);

    let error = transport
        .unlock_qualified_key(SignScheme::Organizational, pin2())
        .expect_err("a refused PIN 2 unlocks nothing");
    assert!(matches!(
        error,
        QualifiedUnlockError::PinRefused(VerifyOutcome::WrongPin { .. })
    ));
    assert!(transport.drained(), "no MSE:Set after a refused PIN 2");
}

#[test]
fn a_pin2_at_one_try_left_is_refused_after_the_probe_and_never_sent() {
    // The script ends at the probe: a VERIFY carrying PIN 2 would fail it.
    let mut transport = Scripted::with_paths(vec![
        (Path::Plain, select_mf_wire(), success(vec![])),
        (Path::Plain, select_esign_by_name_wire(), success(vec![])),
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Organizational),
            probe_served(TRIES_BELOW_FLOOR),
        ),
    ]);

    let error = transport
        .unlock_qualified_key(SignScheme::Organizational, pin2())
        .expect_err("the retry floor refuses PIN 2");
    assert!(matches!(
        error,
        QualifiedUnlockError::Verify(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
            credential: FlooredCredential::Pin2,
            ..
        }))
    ));
    assert!(transport.drained(), "nothing after the probe");
}
