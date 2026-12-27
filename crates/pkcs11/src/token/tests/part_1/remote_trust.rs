// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::{super::ulong_attr, phone_token};
use super::{INTERMEDIATE_G4E_CERT, ObjectKind, OwnedCert, ROOT_G3_ECC_CERT, read_test_cert};

#[test]
fn phone_issuers_are_presented_but_only_eu_grants_confer_trust() {
    use crate::ck::{
        CKA_NSS_TRUST_CLIENT_AUTH, CKA_NSS_TRUST_CODE_SIGNING, CKA_NSS_TRUST_EMAIL_PROTECTION,
        CKA_NSS_TRUST_SERVER_AUTH, CKT_NSS_MUST_VERIFY_TRUST, CKT_NSS_TRUSTED_DELEGATOR,
    };
    /// Synthetic 16-byte remote pairing identifier encoded as 32 hex characters.
    const SAMPLE_REMOTE_PAIR_ID_HEX: &str = "42424242424242424242424242424242";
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
