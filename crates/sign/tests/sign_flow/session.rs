// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Split `QualifiedSignSession` tests across citizen, organizational, and Estonian cards.

use refineid_apdu::{PinRetries, StatusWord};
use refineid_auth::{PinReferenceScheme, VerifyOutcome};
use refineid_digest::{Sha256, Sha384};
use refineid_sign::commands::{ExternalHashValue, SHA256_LEN, SHA384_LEN, SignatureAlgRef};
use refineid_sign::{
    ECDSA_P384_SIG_BYTES, KeyRef, QualifiedSignSession, QualifiedUnlockError, SignScheme,
};

use crate::harness::{
    DIGEST_FILL, ESTONIAN_TRIES_PRISTINE, EXPECTED_P256_LE, EXPECTED_P256_SIG_LEN, Path, SIG_FILL,
    Scripted, TRIES_AFTER_WRONG, TRIES_PRISTINE, df2f_body, ecdsa_le, get_data_pin2_wire, mse_wire,
    pin2, probe_pin2_wire, probe_served, pso_cds_empty_wire, pso_cds_inline_wire, pso_hash_wire,
    status, success, verify_pin2_wire,
};
use crate::organizational::organizational_unlock_steps;

#[test]
fn qualified_sign_session_drives_citizen_organizational_cancel_and_refuses_estonian() {
    let digest = [DIGEST_FILL; SHA256_LEN];
    let signature = vec![SIG_FILL; EXPECTED_P256_SIG_LEN];

    let mut org_steps = organizational_unlock_steps(SignatureAlgRef::SHA256_ECDSA);
    org_steps.push((
        Path::Plain,
        pso_cds_inline_wire(
            ExternalHashValue::Sha256(Sha256::from_bytes(digest)),
            EXPECTED_P256_LE,
        ),
        success(signature.clone()),
    ));
    let org_transport = Scripted::with_paths(org_steps);
    let org_session = QualifiedSignSession::open(org_transport, SignScheme::Organizational, pin2())
        .expect("organizational PIN 2 verification succeeds");
    assert_eq!(org_session.scheme(), SignScheme::Organizational);
    let (org_transport, org_sig) = org_session
        .sign_once(|key| key.sign_prehashed_sha256_ecdsa_p256(Sha256::from_bytes(digest)));
    assert_eq!(
        org_sig
            .expect("split organizational qualified sign succeeds")
            .as_bytes(),
        signature.as_slice()
    );
    assert!(org_transport.drained());

    let citizen_transport = Scripted::with_paths(vec![
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Citizen),
            probe_served(TRIES_PRISTINE),
        ),
        super::harness::configured_pin(refineid_auth::PinSlot::Pin1),
        super::harness::configured_pin(refineid_auth::PinSlot::Pin2),
        (
            Path::Credential,
            verify_pin2_wire(PinReferenceScheme::Citizen),
            success(vec![]),
        ),
        (
            Path::Plain,
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA256_ECDSA,
                KeyRef::Sign,
            ),
            success(vec![]),
        ),
        (
            Path::Plain,
            pso_hash_wire(ExternalHashValue::Sha256(Sha256::from_bytes(digest))),
            success(vec![]),
        ),
        (
            Path::Plain,
            pso_cds_empty_wire(EXPECTED_P256_LE),
            success(signature.clone()),
        ),
    ]);
    let citizen_session =
        QualifiedSignSession::open(citizen_transport, SignScheme::Citizen, pin2())
            .expect("citizen PIN 2 verification succeeds");
    assert_eq!(citizen_session.scheme(), SignScheme::Citizen);
    let (citizen_transport, citizen_sig) = citizen_session
        .sign_once(|key| key.sign_prehashed_sha256_ecdsa_p256(Sha256::from_bytes(digest)));
    assert_eq!(
        citizen_sig
            .expect("split citizen qualified sign succeeds")
            .as_bytes(),
        signature.as_slice()
    );
    assert!(citizen_transport.drained());

    let cancelled_transport = Scripted::with_paths(vec![
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Citizen),
            probe_served(TRIES_PRISTINE),
        ),
        super::harness::configured_pin(refineid_auth::PinSlot::Pin1),
        super::harness::configured_pin(refineid_auth::PinSlot::Pin2),
        (
            Path::Credential,
            verify_pin2_wire(PinReferenceScheme::Citizen),
            success(vec![]),
        ),
    ]);
    let cancelled_session =
        QualifiedSignSession::open(cancelled_transport, SignScheme::Citizen, pin2())
            .expect("citizen PIN 2 verification succeeds before cancel");
    let returned = cancelled_session.into_transport();
    assert!(returned.drained(), "cancel sends no signing APDUs");

    let estonian_blocked_transport = Scripted::with_paths(vec![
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
    let (returned, err) =
        QualifiedSignSession::open(estonian_blocked_transport, SignScheme::Estonian, pin2())
            .expect_err("Estonian unchanged initial PIN 2 refuses session open");
    assert!(matches!(err, QualifiedUnlockError::Pin2ChangeRequired));
    assert!(returned.drained(), "no VERIFY PIN 2 sent");

    let estonian_signature = vec![SIG_FILL; ECDSA_P384_SIG_BYTES];
    let estonian_digest = [DIGEST_FILL; SHA384_LEN];
    let estonian_transport = Scripted::with_paths(vec![
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Estonian),
            probe_served(ESTONIAN_TRIES_PRISTINE),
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
            pso_hash_wire(ExternalHashValue::Sha384(Sha384::from_bytes(
                estonian_digest,
            ))),
            success(vec![]),
        ),
        (
            Path::Plain,
            pso_cds_empty_wire(ecdsa_le()),
            success(estonian_signature.clone()),
        ),
    ]);
    let estonian_session =
        QualifiedSignSession::open(estonian_transport, SignScheme::Estonian, pin2())
            .expect("Estonian changed PIN 2 opens qualified session");
    let (estonian_transport, estonian_sig) = estonian_session
        .sign_once(|key| key.sign_prehashed_sha384_ecdsa(Sha384::from_bytes(estonian_digest)));
    assert_eq!(
        estonian_sig
            .expect("split Estonian qualified sign succeeds")
            .as_bytes(),
        estonian_signature.as_slice()
    );
    assert!(estonian_transport.drained());

    let wrong = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(TRIES_AFTER_WRONG).expect("counter value"),
    };
    let refused_transport = Scripted::with_paths(vec![
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Citizen),
            probe_served(TRIES_PRISTINE),
        ),
        super::harness::configured_pin(refineid_auth::PinSlot::Pin1),
        super::harness::configured_pin(refineid_auth::PinSlot::Pin2),
        (
            Path::Credential,
            verify_pin2_wire(PinReferenceScheme::Citizen),
            status(wrong),
        ),
    ]);
    let (returned, err) =
        QualifiedSignSession::open(refused_transport, SignScheme::Citizen, pin2())
            .expect_err("refused PIN 2 returns the transport without opening a session");
    assert!(matches!(
        err,
        QualifiedUnlockError::PinRefused(VerifyOutcome::WrongPin { .. })
    ));
    assert!(returned.drained(), "no signing APDU after refused PIN 2");
}
