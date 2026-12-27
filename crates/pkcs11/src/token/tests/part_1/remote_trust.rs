// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::{super::ulong_attr, phone_token};
use super::{INTERMEDIATE_G4E_CERT, ObjectKind, OwnedCert, ROOT_G3_ECC_CERT, read_test_cert};

/// Synthetic 16-byte remote pairing identifier encoded as 32 hex characters.
const SAMPLE_REMOTE_PAIR_ID_HEX: &str = "42424242424242424242424242424242";

#[test]
fn phone_issuers_are_presented_but_only_eu_grants_confer_trust() {
    use crate::ck::{
        CKA_NSS_TRUST_CLIENT_AUTH, CKA_NSS_TRUST_CODE_SIGNING, CKA_NSS_TRUST_EMAIL_PROTECTION,
        CKA_NSS_TRUST_SERVER_AUTH, CKT_NSS_MUST_VERIFY_TRUST, CKT_NSS_TRUSTED_DELEGATOR,
    };
    let leaf_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let root_der = read_test_cert(ROOT_G3_ECC_CERT);
    let pair_id =
        crate::slot_kind::RemoteSlotId::parse(SAMPLE_REMOTE_PAIR_ID_HEX).expect("valid pair id");
    let session_cert =
        crate::remote::SessionCertificate::new(&leaf_der).expect("valid test certificate");
    let root = OwnedCert::from_der(&root_der).expect("valid root");

    let supplied = session_cert.clone().with_issuers(
        core::slice::from_ref(&root),
        session_cert.certificate().view().not_before,
    );
    let mut presentation = phone_token(&pair_id, &supplied).expect("phone with issuer");
    presentation.resolve_offline(&[]);
    assert!(presentation.object_exists(ObjectKind::Ca(0)));
    assert_eq!(
        presentation.attribute(ObjectKind::Trust(0), CKA_NSS_TRUST_CLIENT_AUTH),
        Some(ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );

    let mut verified = phone_token(&pair_id, &session_cert).expect("phone leaf");
    let handle = verified.handle(ObjectKind::Certificate);
    assert!(verified.pending_phone());
    assert!(!verified.object_exists(ObjectKind::Ca(0)));
    let mut unverified = verified.clone();
    unverified.resolve_offline(&[]);
    assert!(unverified.pending_phone());
    assert!(!unverified.object_exists(ObjectKind::Ca(0)));

    unverified.resolve_offline(core::slice::from_ref(&root));
    assert!(unverified.object_exists(ObjectKind::Ca(0)));
    verified.resolve_offline(core::slice::from_ref(&root));
    assert!(!verified.pending_phone());
    assert_eq!(verified.handle(ObjectKind::Certificate), handle);
    verified.resolve_offline(&[]);
    assert!(verified.object_exists(ObjectKind::Ca(0)));
    assert_eq!(
        verified.attribute(ObjectKind::Trust(0), CKA_NSS_TRUST_CLIENT_AUTH),
        Some(ulong_attr(CKT_NSS_TRUSTED_DELEGATOR))
    );
    assert_eq!(
        verified.attribute(ObjectKind::Trust(0), CKA_NSS_TRUST_EMAIL_PROTECTION),
        Some(ulong_attr(CKT_NSS_TRUSTED_DELEGATOR))
    );
    assert_eq!(
        verified.attribute(ObjectKind::Trust(0), CKA_NSS_TRUST_SERVER_AUTH),
        Some(ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
    assert_eq!(
        verified.attribute(ObjectKind::Trust(0), CKA_NSS_TRUST_CODE_SIGNING),
        Some(ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
    let ca = verified.handle(ObjectKind::Ca(0));
    verified.refresh_grants(&[]);
    assert!(!verified.delegates_trust(0));
    assert_eq!(verified.handle(ObjectKind::Ca(0)), ca);
    verified.refresh_grants(&[root]);
    assert!(verified.delegates_trust(0));
}

#[test]
fn partial_phone_path_can_gain_a_verified_root_without_replacing_the_intermediate() {
    use refineid_cms::testkit::{
        CertificateSpec, TestCurve, TestKey, ca_extensions, certificate, day,
    };
    const LAST_DAY: u8 = 28;
    let root_key = TestKey::derive(TestCurve::P384, b"phone-root");
    let issuing = TestKey::derive(TestCurve::P384, b"phone-issuer");
    let holder = TestKey::derive(TestCurve::P384, b"phone-holder");
    let issue = |subject, issuer, key: &TestKey, signer: &TestKey, extensions| {
        let spec = CertificateSpec {
            serial: 1,
            subject,
            issuer,
            not_before: day(1),
            not_after: day(LAST_DAY),
            extensions,
        };
        OwnedCert::from_der(&certificate(&spec, key, signer)).expect("fixture")
    };
    let root = issue("Root", "Root", &root_key, &root_key, ca_extensions());
    let intermediate = issue("Intermediate", "Root", &issuing, &root_key, ca_extensions());
    let leaf = issue("Holder", "Intermediate", &holder, &issuing, Vec::new());
    let session = crate::remote::SessionCertificate::from_certificate(leaf)
        .with_issuers(&[intermediate], day(1));
    assert!(session.issuers_current_at(day(1)));
    let pair = crate::slot_kind::RemoteSlotId::parse(SAMPLE_REMOTE_PAIR_ID_HEX).expect("pair");
    let mut token = phone_token(&pair, &session).expect("phone");
    token.resolve_offline(&[]);
    let handle = token.handle(ObjectKind::Ca(0));
    assert!(token.pending_phone());
    assert!(!token.delegates_trust(0));
    token.resolve_offline(&[root]);
    assert!(!token.pending_phone());
    assert_eq!(token.handle(ObjectKind::Ca(0)), handle);
    assert!(!token.delegates_trust(0));
    assert!(token.delegates_trust(1));
    token.refresh_grants(&[]);
    assert!(!token.delegates_trust(1));
}
