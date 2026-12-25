// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::read_test_cert;
use super::{
    CKR_DEVICE_ERROR, CKR_PIN_LOCKED, DER_LONG_FORM_ONE_OCTET, DER_TAG_INTEGER,
    DER_TAG_OCTET_STRING, OBJ_CERTIFICATE, OBJ_PRIVATE_KEY, OBJ_PROFILE, OBJ_PUBLIC_KEY,
    ObjectKind, OwnedCert, PinRetries, PinStatus, StatusWord, der_integer, der_octet_string,
    pin1_verify_guard,
};

const INTERMEDIATE_G4E_CERT: &str = "fineid-intermediate-01-citizen-g4e.der";
const INTERMEDIATE_G4R_CERT: &str = "fineid-intermediate-02-citizen-g4r.der";
const ROOT_G3_ECC_CERT: &str = "dvv-gov-root-ca-g3-ecc.der";
const ROOT_G3_RSA_CERT: &str = "dvv-gov-root-ca-g3-rsa.der";

#[test]
fn pin1_verify_guard_refuses_the_last_try_and_an_unreadable_counter() {
    const RETRIES_FIVE: u8 = 5;
    const RETRIES_FOUR: u8 = 4;
    const RETRIES_THREE: u8 = 3;
    const RETRIES_TWO: u8 = 2;
    const SW_UNSPECIFIED_SW1: u8 = 0x6F;
    const SW_UNSPECIFIED_SW2: u8 = 0x00;

    let retries = |count| {
        PinRetries::from_nibble(count).expect("test retry count fits the status-word nibble")
    };
    let citizen = refineid_auth::PinReferenceScheme::Citizen;
    let estonian = refineid_auth::PinReferenceScheme::Estonian;

    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(RETRIES_FIVE)), citizen),
        Ok(())
    );
    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(RETRIES_FOUR)), citizen),
        Ok(())
    );
    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(RETRIES_THREE)), citizen),
        Ok(())
    );
    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(RETRIES_TWO)), citizen),
        Ok(())
    );
    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(RETRIES_THREE)), estonian),
        Ok(())
    );
    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(RETRIES_TWO)), estonian),
        Ok(())
    );
    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(RETRIES_FOUR)), estonian),
        Err(CKR_DEVICE_ERROR)
    );
    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(1)), citizen),
        Err(CKR_PIN_LOCKED)
    );
    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(1)), estonian),
        Err(CKR_PIN_LOCKED)
    );
    // At no tries left or blocked the VERIFY goes to the card, which
    // answers blocked and spends nothing.
    assert_eq!(
        pin1_verify_guard(PinStatus::Remaining(retries(0)), citizen),
        Ok(())
    );
    assert_eq!(pin1_verify_guard(PinStatus::Locked, citizen), Ok(()));
    assert_eq!(pin1_verify_guard(PinStatus::Verified, citizen), Ok(()));
    assert_eq!(
        pin1_verify_guard(PinStatus::NoInfo, citizen),
        Err(CKR_DEVICE_ERROR)
    );
    assert_eq!(
        pin1_verify_guard(
            PinStatus::Other(StatusWord::from_bytes(
                SW_UNSPECIFIED_SW1,
                SW_UNSPECIFIED_SW2,
            )),
            citizen
        ),
        Err(CKR_DEVICE_ERROR)
    );
}

#[test]
fn object_kind_handle_round_trip() {
    assert_eq!(
        ObjectKind::from_handle(OBJ_CERTIFICATE),
        Some(ObjectKind::Certificate)
    );
    assert_eq!(
        ObjectKind::from_handle(OBJ_PRIVATE_KEY),
        Some(ObjectKind::PrivateKey)
    );
    assert_eq!(
        ObjectKind::from_handle(OBJ_PUBLIC_KEY),
        Some(ObjectKind::PublicKey)
    );
    assert_eq!(
        ObjectKind::from_handle(OBJ_PROFILE),
        Some(ObjectKind::Profile)
    );
    assert_eq!(ObjectKind::from_handle(0), None);
    assert_eq!(ObjectKind::Certificate.handle(), OBJ_CERTIFICATE);
    assert_eq!(ObjectKind::PrivateKey.handle(), OBJ_PRIVATE_KEY);
    assert_eq!(ObjectKind::PublicKey.handle(), OBJ_PUBLIC_KEY);
    assert_eq!(ObjectKind::Profile.handle(), OBJ_PROFILE);
}

/// Optional key attributes are answered explicitly, including the
/// operations this token does not perform and the key pair's on-card
/// generation.
#[test]
fn key_locality_and_unused_usages_are_answered() {
    use crate::ck::{CK_FALSE, CK_TRUE, CKA_DECRYPT, CKA_LOCAL, CKA_VERIFY_RECOVER};

    let test_cert_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let objects = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&test_cert_der).expect("fixture"),
        super::super::KeyGate::Login,
    )
    .expect("token objects from cert der");
    let value = |kind, attr| {
        objects
            .attribute(kind, attr)
            .and_then(|value| value.as_bytes().map(<[u8]>::to_vec))
            .expect("attribute present")
    };

    assert_eq!(
        value(ObjectKind::PublicKey, CKA_VERIFY_RECOVER),
        vec![CK_FALSE]
    );
    assert_eq!(value(ObjectKind::PublicKey, CKA_LOCAL), vec![CK_TRUE]);
    assert_eq!(value(ObjectKind::PrivateKey, CKA_DECRYPT), vec![CK_FALSE]);
    assert_eq!(value(ObjectKind::PrivateKey, CKA_LOCAL), vec![CK_TRUE]);
}

/// The profile object is a constant of the module: a public,
/// unmodifiable token object claiming the public-certificates
/// profile and no other, on a login-gated token with no CA
/// certificate as much as on one with them.
#[test]
fn the_profile_object_claims_public_certificates_only() {
    use crate::ck::{
        CK_FALSE, CK_TRUE, CKA_CLASS, CKA_LABEL, CKA_MODIFIABLE, CKA_PRIVATE, CKA_PROFILE_ID,
        CKA_TOKEN, CKO_PROFILE, CKP_AUTHENTICATION_TOKEN, CKP_PUBLIC_CERTIFICATES_TOKEN,
    };

    let test_ca_1_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let mut objects = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&test_ca_1_der).expect("fixture"),
        super::super::KeyGate::Login,
    )
    .expect("token objects from cert der");

    let ulong = |value: crate::ck::CkUlong| value.to_ne_bytes().to_vec();
    use crate::api::FindAttribute;
    let profile_class = [FindAttribute::fixture(CKA_CLASS, &ulong(CKO_PROFILE))];
    let profiles = |objects: &super::super::TokenObjects| {
        objects
            .all_object_kinds()
            .into_iter()
            .filter(|kind| objects.matches(*kind, &profile_class))
            .collect::<Vec<_>>()
    };
    assert_eq!(profiles(&objects), vec![ObjectKind::Profile]);
    objects.push_ca_cert(OwnedCert::from_der(&test_ca_1_der).expect("valid cert"));
    assert_eq!(profiles(&objects), vec![ObjectKind::Profile]);

    let read = |attr| {
        objects
            .attribute(ObjectKind::Profile, attr)
            .and_then(|value| value.as_bytes().map(<[u8]>::to_vec))
    };
    assert_eq!(read(CKA_CLASS), Some(ulong(CKO_PROFILE)));
    assert_eq!(
        read(CKA_PROFILE_ID),
        Some(ulong(CKP_PUBLIC_CERTIFICATES_TOKEN))
    );
    assert_eq!(read(CKA_TOKEN), Some(vec![CK_TRUE]));
    assert_eq!(read(CKA_PRIVATE), Some(vec![CK_FALSE]));
    assert_eq!(read(CKA_MODIFIABLE), Some(vec![CK_FALSE]));
    assert_eq!(read(CKA_LABEL), None);

    // NSS's own search template, then the one profile this token
    // must never claim.
    let nss_template = [
        FindAttribute::fixture(CKA_TOKEN, &[CK_TRUE]),
        FindAttribute::fixture(CKA_CLASS, &ulong(CKO_PROFILE)),
    ];
    assert!(objects.matches(ObjectKind::Profile, &nss_template));
    let authentication_token = [FindAttribute::fixture(
        CKA_PROFILE_ID,
        &ulong(CKP_AUTHENTICATION_TOKEN),
    )];
    assert!(
        objects
            .all_object_kinds()
            .into_iter()
            .all(|kind| !objects.matches(kind, &authentication_token))
    );
}

#[test]
fn der_integer_short_form() {
    const TEST_SERIAL_BYTES: &[u8] = &[1, 2, 3];
    const SHORT_DER_HEADER_LEN: usize = 2;
    let tlv = der_integer(TEST_SERIAL_BYTES);
    let mut expected =
        Vec::with_capacity(TEST_SERIAL_BYTES.len().saturating_add(SHORT_DER_HEADER_LEN));
    expected.push(DER_TAG_INTEGER);
    expected.push(u8::try_from(TEST_SERIAL_BYTES.len()).expect("test serial len fits in u8"));
    expected.extend_from_slice(TEST_SERIAL_BYTES);
    assert_eq!(tlv, expected);
}

#[test]
fn der_octet_string_short_form() {
    const TEST_OCTETS: &[u8] = b"sample-point-bytes";
    const SHORT_DER_HEADER_LEN: usize = 2;
    let tlv = der_octet_string(TEST_OCTETS);
    let mut expected = Vec::with_capacity(TEST_OCTETS.len().saturating_add(SHORT_DER_HEADER_LEN));
    expected.push(DER_TAG_OCTET_STRING);
    expected.push(u8::try_from(TEST_OCTETS.len()).expect("test octet len fits in u8"));
    expected.extend_from_slice(TEST_OCTETS);
    assert_eq!(tlv, expected);
}

#[test]
fn der_length_long_form_one_octet() {
    const TEST_PAYLOAD_LEN: usize = 200;
    const ZERO_BYTE: u8 = 0;
    const TAG_OVERHEAD_BYTES: usize = 1;
    const LENGTH_FLAG_BYTES: usize = 1;
    const LENGTH_VALUE_BYTES: usize = 1;
    const LENGTH_VALUE_INDEX: usize = TAG_OVERHEAD_BYTES + LENGTH_FLAG_BYTES;
    const TOTAL_HEADER_BYTES: usize = TAG_OVERHEAD_BYTES + LENGTH_FLAG_BYTES + LENGTH_VALUE_BYTES;

    let body = vec![ZERO_BYTE; TEST_PAYLOAD_LEN];
    let tlv = der_octet_string(&body);
    assert_eq!(tlv[0], DER_TAG_OCTET_STRING);
    assert_eq!(tlv[1], DER_LONG_FORM_ONE_OCTET);
    assert_eq!(
        tlv[LENGTH_VALUE_INDEX],
        u8::try_from(TEST_PAYLOAD_LEN).expect("200 fits in u8")
    );
    assert_eq!(tlv.len(), TEST_PAYLOAD_LEN + TOTAL_HEADER_BYTES);
}

#[test]
fn refined_trust_store_invariants() {
    const INITIAL_COUNT: usize = 2;
    const OUT_OF_BOUNDS_INDEX: usize = 99;

    let test_ca_1_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let test_ca_2_der = read_test_cert(INTERMEDIATE_G4R_CERT);

    let cert1 = OwnedCert::from_der(&test_ca_1_der).expect("valid cert1");
    let cert2 = OwnedCert::from_der(&test_ca_2_der).expect("valid cert2");

    let mut store = super::super::RefinedTrustStore::default();
    assert!(store.is_empty());
    assert_eq!(store.len(), 0);

    store.push_anchor(super::super::CaObject::new(cert1.clone()));
    store.push_anchor(super::super::CaObject::new(cert2.clone()));
    assert_eq!(store.len(), INITIAL_COUNT);
    assert!(!store.is_empty());

    // Invariant 1: Zero duplicate certificates on push or prepend
    store.push_anchor(super::super::CaObject::new(cert1.clone()));
    assert_eq!(store.len(), INITIAL_COUNT);
    store.prepend_anchor(super::super::CaObject::new(cert2.clone()));
    assert_eq!(store.len(), INITIAL_COUNT);

    // Invariant 2: Total lookup without panicking
    assert!(store.get(0).is_some());
    assert!(store.get(1).is_some());
    assert!(store.get(OUT_OF_BOUNDS_INDEX).is_none());

    // Invariant 3: Iteration
    let count = store.iter().count();
    assert_eq!(count, INITIAL_COUNT);
}

#[test]
fn ca_object_and_trust_object_kinds_are_paired() {
    let test_ca_1_der = read_test_cert(INTERMEDIATE_G4E_CERT);

    let cert1 = OwnedCert::from_der(&test_ca_1_der).expect("valid cert1");
    let mut objects = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&test_ca_1_der).expect("fixture"),
        super::super::KeyGate::Login,
    )
    .expect("token objects from cert der");
    assert!(!objects.object_exists(ObjectKind::Ca(0)));

    objects.push_ca_cert(cert1);
    assert!(objects.object_exists(ObjectKind::Ca(0)));
    assert!(!objects.object_exists(ObjectKind::Ca(1)));
    assert_eq!(
        objects.all_object_kinds(),
        vec![
            ObjectKind::Certificate,
            ObjectKind::PublicKey,
            ObjectKind::PrivateKey,
            ObjectKind::Profile,
            ObjectKind::Ca(0),
            ObjectKind::Trust(0),
        ]
    );
}

#[test]
fn leaf_and_expired_certs_fail_ca_and_validity_checks() {
    use spki::der::Encode as _;
    use spki::der::asn1::UtcTime;

    const BASIC_CONSTRAINTS_OID_DER: &[u8] = b"\x06\x03\x55\x1d\x13";
    const NON_CA_EXTENSION_OID_DER: &[u8] = b"\x06\x03\x55\x1d\x14";
    const EXPIRED_YEAR: u16 = 2020;
    const EXPIRED_MONTH: u8 = 1;
    const EXPIRED_DAY: u8 = 1;

    let ca_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let mut leaf_der = ca_der.clone();
    let pos = leaf_der
        .windows(BASIC_CONSTRAINTS_OID_DER.len())
        .position(|w| w == BASIC_CONSTRAINTS_OID_DER)
        .expect("BasicConstraints found");
    leaf_der[pos..pos + BASIC_CONSTRAINTS_OID_DER.len()].copy_from_slice(NON_CA_EXTENSION_OID_DER);
    let leaf = OwnedCert::from_der(&leaf_der).expect("valid leaf cert DER");
    assert!(!leaf.declares_ca());

    let parsed_fixture = OwnedCert::from_der(&ca_der).expect("valid fixture DER");
    let original_not_after_tlv = UtcTime::from_date_time(parsed_fixture.view().not_after)
        .expect("valid fixture notAfter in UTCTime window")
        .to_der()
        .expect("UTCTime encodes");
    let expired_dt = spki::der::DateTime::new(EXPIRED_YEAR, EXPIRED_MONTH, EXPIRED_DAY, 0, 0, 0)
        .expect("valid expired DateTime");
    let expired_not_after_tlv = UtcTime::from_date_time(expired_dt)
        .expect("valid expired notAfter in UTCTime window")
        .to_der()
        .expect("UTCTime encodes");
    assert_eq!(original_not_after_tlv.len(), expired_not_after_tlv.len());
    let mut expired_der = ca_der;
    let tlv_len = original_not_after_tlv.len();
    let pos = expired_der
        .windows(tlv_len)
        .position(|w| w == original_not_after_tlv)
        .expect("notAfter TLV found in CA");
    expired_der[pos..pos + tlv_len].copy_from_slice(&expired_not_after_tlv);
    let expired_cert = OwnedCert::from_der(&expired_der).expect("valid DER structure");
    assert!(expired_cert.declares_ca());
    assert!(!super::super::is_cert_valid(&expired_cert));
}

#[test]
fn empty_or_corrupt_trusted_lists_dir_yields_no_eu_cas() {
    const TEST_YEAR: u16 = 2026;
    const TEST_MONTH: u8 = 6;
    const TEST_DAY: u8 = 20;
    const TEST_NOON_HOUR: u8 = 12;
    let unique_name = format!("refineid-test-eu-tl-empty-{}", std::process::id());
    let temp_dir = std::env::temp_dir().join(unique_name);
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    std::fs::write(temp_dir.join("forged.list"), b"not a signed EU list")
        .expect("write forged file");
    let now =
        refineid_cms::x509::DateTime::new(TEST_YEAR, TEST_MONTH, TEST_DAY, TEST_NOON_HOUR, 0, 0)
            .expect("valid date");
    let loaded = super::super::load_eu_trusted_list_cas_from(
        &mut Default::default(),
        &refineid_doc_sign::verification::trusted_list::cache::ListCache::at(temp_dir.clone()),
        now,
    );
    assert!(loaded.is_empty());
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn remote_token_attaches_only_eu_trusted_ca_and_grants_delegator_trust() {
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

    let mut verified =
        super::super::remote_token_objects(&pair_id, &session_cert).expect("phone leaf");
    let handle = verified.handle(ObjectKind::Certificate);
    assert!(verified.pending_phone());
    assert!(!verified.object_exists(ObjectKind::Ca(0)));
    let mut unverified = verified.clone();
    unverified.resolve_phone(&[]);
    assert!(unverified.pending_phone());
    assert!(!unverified.object_exists(ObjectKind::Ca(0)));

    unverified.resolve_phone(core::slice::from_ref(&root));
    assert!(unverified.object_exists(ObjectKind::Ca(0)));
    verified.resolve_phone(core::slice::from_ref(&root));
    assert!(!verified.pending_phone());
    assert_eq!(verified.handle(ObjectKind::Certificate), handle);
    verified.resolve_phone(&[]);
    assert!(verified.object_exists(ObjectKind::Ca(0)));
    assert_eq!(
        verified.attribute(ObjectKind::Trust(0), CKA_NSS_TRUST_CLIENT_AUTH),
        Some(super::super::ulong_attr(CKT_NSS_TRUSTED_DELEGATOR))
    );
    assert_eq!(
        verified.attribute(ObjectKind::Trust(0), CKA_NSS_TRUST_EMAIL_PROTECTION),
        Some(super::super::ulong_attr(CKT_NSS_TRUSTED_DELEGATOR))
    );
    assert_eq!(
        verified.attribute(ObjectKind::Trust(0), CKA_NSS_TRUST_SERVER_AUTH),
        Some(super::super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
    assert_eq!(
        verified.attribute(ObjectKind::Trust(0), CKA_NSS_TRUST_CODE_SIGNING),
        Some(super::super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
    let ca = verified.handle(ObjectKind::Ca(0));
    verified.refresh_grants(&[]);
    assert!(!verified.delegates_trust(0));
    assert_eq!(verified.handle(ObjectKind::Ca(0)), ca);
    verified.refresh_grants(&[root]);
    assert!(verified.delegates_trust(0));
}

#[test]
fn only_the_leafs_issuing_chain_is_selected() {
    let leaf_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let root_der = read_test_cert(ROOT_G3_ECC_CERT);
    let unrelated_der = read_test_cert(ROOT_G3_RSA_CERT);
    let leaf = OwnedCert::from_der(&leaf_der).expect("valid leaf");
    let root = OwnedCert::from_der(&root_der).expect("valid root");
    let unrelated = OwnedCert::from_der(&unrelated_der).expect("valid unrelated CA");

    let chain = super::super::ca_chain_for_leaf(&leaf, &[unrelated, root.clone()]);
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0].to_der(), root.to_der());
}

#[test]
fn serial_with_sign_padding_is_identical_on_leaf_ca_and_trust_handles() {
    use crate::ck::CKA_SERIAL_NUMBER;
    use refineid_cms::testkit::{CertificateSpec, TestCurve, TestKey, certificate, day};
    const HIGH_BIT: u8 = 0x80;
    const LAST_DAY: u8 = 28;
    const POSITIVE_INTEGER: &[u8] = &[0x02, 0x02, 0x00, HIGH_BIT];
    let key = TestKey::derive(TestCurve::P384, b"serial-fixture");
    let der = certificate(
        &CertificateSpec {
            serial: HIGH_BIT,
            subject: "Test",
            issuer: "Test",
            not_before: day(1),
            not_after: day(LAST_DAY),
            extensions: Vec::new(),
        },
        &key,
        &key,
    );
    let leaf = OwnedCert::from_der(&der).expect("fixture");
    let mut objects =
        super::super::TokenObjects::from_cert(leaf.clone(), super::super::KeyGate::Login)
            .expect("token");
    objects.push_ca_cert(leaf);
    for kind in [
        ObjectKind::Certificate,
        ObjectKind::Ca(0),
        ObjectKind::Trust(0),
    ] {
        let serial = objects.attribute(kind, CKA_SERIAL_NUMBER).expect("serial");
        assert_eq!(serial.as_bytes(), Some(POSITIVE_INTEGER));
    }
}
