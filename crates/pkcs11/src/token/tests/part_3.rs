// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{context, impersonating_local_kind, pair_id, read_test_cert, sha384_digest};
use super::{AnsweringSource, ObjectKind, OwnedCert};

const INTERMEDIATE_G4E_CERT: &str = "fineid-intermediate-01-citizen-g4e.der";
const ROOT_G3_ECC_CERT: &str = "dvv-gov-root-ca-g3-ecc.der";

#[test]
fn reencoded_semantically_equal_dn_links_to_signing_ca() {
    use refineid_cms::oid::known;
    use refineid_cms::testkit::{self, TestCurve, TestKey};

    const FIRST_DAY: u8 = 1;
    const LAST_DAY: u8 = 28;
    const SERIAL_CA: u8 = 20;
    const SERIAL_LEAF: u8 = 21;

    let ca_key = TestKey::derive(TestCurve::P256, b"issue-388-dn-ca");
    let leaf_key = TestKey::derive(TestCurve::P256, b"issue-388-dn-leaf");

    let ca_subject_utf8 = testkit::name_of(&[
        (known::COUNTRY_NAME, testkit::PRINTABLE_STRING, "FI"),
        (known::COMMON_NAME, testkit::UTF8_STRING, "Reencoded   CA"),
    ]);
    let leaf_issuer_printable = testkit::name_of(&[
        (known::COUNTRY_NAME, testkit::PRINTABLE_STRING, "fi"),
        (
            known::COMMON_NAME,
            testkit::PRINTABLE_STRING,
            " reencoded ca ",
        ),
    ]);
    assert!(ca_subject_utf8 != leaf_issuer_printable);

    let ca_tbs = {
        let mut tbs = testkit::tlv(
            testkit::CONTEXT_0,
            &testkit::tlv(testkit::INTEGER, &[testkit::X509_VERSION_3]),
        );
        tbs.extend_from_slice(&testkit::positive_integer(&[SERIAL_CA]));
        tbs.extend_from_slice(&ca_key.algorithm_identifier());
        tbs.extend_from_slice(&ca_subject_utf8);
        let mut validity = testkit::utc_time(testkit::day(FIRST_DAY));
        validity.extend_from_slice(&testkit::utc_time(testkit::day(LAST_DAY)));
        tbs.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, &validity));
        tbs.extend_from_slice(&ca_subject_utf8);
        tbs.extend_from_slice(&ca_key.spki());
        tbs.extend_from_slice(&testkit::tlv(
            testkit::CONTEXT_3,
            &testkit::tlv(testkit::SEQUENCE, &testkit::ca_extensions().concat()),
        ));
        testkit::tlv(testkit::SEQUENCE, &tbs)
    };
    let ca = OwnedCert::from_der(&testkit::signed(&ca_tbs, &ca_key)).expect("valid CA");

    let leaf_tbs = {
        let mut tbs = testkit::tlv(
            testkit::CONTEXT_0,
            &testkit::tlv(testkit::INTEGER, &[testkit::X509_VERSION_3]),
        );
        tbs.extend_from_slice(&testkit::positive_integer(&[SERIAL_LEAF]));
        tbs.extend_from_slice(&ca_key.algorithm_identifier());
        tbs.extend_from_slice(&leaf_issuer_printable);
        let mut validity = testkit::utc_time(testkit::day(FIRST_DAY));
        validity.extend_from_slice(&testkit::utc_time(testkit::day(LAST_DAY)));
        tbs.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, &validity));
        tbs.extend_from_slice(&testkit::name("Leaf Subject"));
        tbs.extend_from_slice(&leaf_key.spki());
        testkit::tlv(testkit::SEQUENCE, &tbs)
    };
    let leaf = OwnedCert::from_der(&testkit::signed(&leaf_tbs, &ca_key)).expect("valid leaf");

    let chain = super::super::ca_chain_for_leaf(&leaf, std::slice::from_ref(&ca));
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0].to_der(), ca.to_der());
}

#[test]
fn all_published_ca_fixtures_assert_ca_basic_constraints() {
    const FIXTURE_NAMES: &[&str] = &[
        "fineid-intermediate-01-citizen-g4e.der",
        "fineid-intermediate-02-citizen-g4r.der",
        "fineid-intermediate-00-citizen-g3.der",
        "fineid-intermediate-03-organisation-g4r.der",
        "dvv-gov-root-ca-g3-ecc.der",
        "dvv-gov-root-ca-g3-rsa.der",
    ];

    for name in FIXTURE_NAMES {
        let der = read_test_cert(name);
        let cert = OwnedCert::from_der(&der).expect("valid cert");
        assert!(cert.declares_ca());
    }
}

#[test]
fn ca_handle_round_trip_and_bounds() {
    assert_eq!(
        ObjectKind::from_handle(super::super::OBJ_CA_BASE),
        Some(ObjectKind::Ca(0))
    );
    assert_eq!(
        ObjectKind::from_handle(super::super::OBJ_CA_BASE + 1),
        Some(ObjectKind::Ca(1))
    );
    assert_eq!(ObjectKind::from_handle(crate::ck::CK_INVALID_HANDLE), None);
    assert_eq!(ObjectKind::Ca(0).handle(), super::super::OBJ_CA_BASE);
    assert_eq!(ObjectKind::Ca(1).handle(), super::super::OBJ_CA_BASE + 1);

    let test_ca_1_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let objects = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&test_ca_1_der).expect("fixture"),
        super::super::KeyGate::Login,
    )
    .expect("token objects from cert der");
    assert!(!objects.object_exists(ObjectKind::Ca(0)));
    const HIGH_OUT_OF_BOUNDS_INDEX: usize = 9999;
    assert!(!objects.object_exists(ObjectKind::Ca(HIGH_OUT_OF_BOUNDS_INDEX)));
}

/// NSS finds a certificate's trust record by class, issuer and
/// serial number, the template of
/// `nssToken_FindTrustForCertificate`. The record exists exactly
/// while its certificate object does, answers the certificate's
/// label and subject, and matches no other certificate's template.
#[test]
fn each_ca_certificate_has_one_trust_record_found_by_issuer_and_serial() {
    let ca_1_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let ca_2_der = read_test_cert(ROOT_G3_ECC_CERT);
    let mut objects = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&ca_1_der).expect("fixture"),
        super::super::KeyGate::Login,
    )
    .expect("token objects from cert der");
    assert!(!objects.object_exists(ObjectKind::Trust(0)));
    objects.push_ca_cert(OwnedCert::from_der(&ca_1_der).expect("valid CA 1"));
    objects.push_ca_cert(OwnedCert::from_der(&ca_2_der).expect("valid CA 2"));
    assert_eq!(
        objects.all_object_kinds(),
        vec![
            ObjectKind::Certificate,
            ObjectKind::PublicKey,
            ObjectKind::PrivateKey,
            ObjectKind::Profile,
            ObjectKind::Ca(0),
            ObjectKind::Ca(1),
            ObjectKind::Trust(0),
            ObjectKind::Trust(1),
        ]
    );
    assert!(!objects.object_exists(ObjectKind::Trust(objects.ca_store.len())));
    let bytes = |kind, attr| {
        objects
            .attribute(kind, attr)
            .and_then(|value| value.as_bytes().map(<[u8]>::to_vec))
            .expect("attribute present")
    };
    for (ca, trust) in [
        (ObjectKind::Ca(0), ObjectKind::Trust(0)),
        (ObjectKind::Ca(1), ObjectKind::Trust(1)),
    ] {
        let template = [
            (trust, crate::ck::CKA_CLASS),
            (ca, crate::ck::CKA_ISSUER),
            (ca, crate::ck::CKA_SERIAL_NUMBER),
        ]
        .map(|(kind, attr)| crate::api::FindAttribute::fixture(attr, &bytes(kind, attr)));
        let found: Vec<ObjectKind> = objects
            .all_object_kinds()
            .into_iter()
            .filter(|kind| objects.matches(*kind, &template))
            .collect();
        assert_eq!(found, vec![trust]);
        assert_eq!(
            bytes(trust, crate::ck::CKA_LABEL),
            bytes(ca, crate::ck::CKA_LABEL)
        );
        assert_eq!(
            bytes(trust, crate::ck::CKA_SUBJECT),
            bytes(ca, crate::ck::CKA_SUBJECT)
        );
    }
}

/// A trust record is a public, unmodifiable token object of the
/// NSS trust class carrying the digests of its certificate's DER
/// and the card's trust: an anchor for client authentication and
/// email, nothing asserted for server authentication and code
/// signing, no step-up. It carries no certificate value or key id
/// of its own.
#[test]
fn a_trust_record_marks_the_ca_for_client_auth_and_email_only() {
    use crate::ck::{
        CK_FALSE, CK_TRUE, CKA_CLASS, CKA_ID, CKA_MODIFIABLE, CKA_NSS_CERT_MD5_HASH,
        CKA_NSS_CERT_SHA1_HASH, CKA_NSS_TRUST_CLIENT_AUTH, CKA_NSS_TRUST_CODE_SIGNING,
        CKA_NSS_TRUST_EMAIL_PROTECTION, CKA_NSS_TRUST_SERVER_AUTH, CKA_NSS_TRUST_STEP_UP_APPROVED,
        CKA_PRIVATE, CKA_TOKEN, CKA_VALUE, CKO_NSS_TRUST, CKT_NSS_MUST_VERIFY_TRUST,
        CKT_NSS_TRUSTED_DELEGATOR,
    };
    let leaf_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let root_der = read_test_cert(ROOT_G3_ECC_CERT);
    let mut objects = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&leaf_der).expect("fixture"),
        super::super::KeyGate::Login,
    )
    .expect("token objects from cert der");
    objects.push_ca_cert(OwnedCert::from_der(&root_der).expect("valid root"));
    objects.push_eu_trusted_ca_cert(OwnedCert::from_der(&leaf_der).expect("valid eu ca"));

    // Unverified CA (index 0): MustVerifyTrust on all four purposes.
    let unverified = ObjectKind::Trust(0);
    let attr = |attr| objects.attribute(unverified, attr);
    assert_eq!(
        attr(CKA_CLASS),
        Some(super::super::ulong_attr(CKO_NSS_TRUST))
    );
    assert_eq!(attr(CKA_TOKEN), Some(super::super::bool_attr(CK_TRUE)));
    assert_eq!(attr(CKA_PRIVATE), Some(super::super::bool_attr(CK_FALSE)));
    assert_eq!(
        attr(CKA_MODIFIABLE),
        Some(super::super::bool_attr(CK_FALSE))
    );
    assert_eq!(
        attr(CKA_NSS_TRUST_STEP_UP_APPROVED),
        Some(super::super::bool_attr(CK_FALSE))
    );
    assert_eq!(
        attr(CKA_NSS_CERT_SHA1_HASH),
        Some(super::super::AttrValue::Borrowed(
            refineid_digest::Sha1::of(&root_der).as_bytes()
        ))
    );
    assert_eq!(
        attr(CKA_NSS_CERT_MD5_HASH),
        Some(super::super::AttrValue::Borrowed(
            refineid_digest::Md5::of(&root_der).as_bytes()
        ))
    );
    assert_eq!(
        attr(CKA_NSS_TRUST_CLIENT_AUTH),
        Some(super::super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
    assert_eq!(
        attr(CKA_NSS_TRUST_EMAIL_PROTECTION),
        Some(super::super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
    assert_eq!(
        attr(CKA_NSS_TRUST_SERVER_AUTH),
        Some(super::super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
    assert_eq!(
        attr(CKA_NSS_TRUST_CODE_SIGNING),
        Some(super::super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
    assert_eq!(attr(CKA_VALUE), None);
    assert_eq!(attr(CKA_ID), None);

    // EU Trusted List verified CA (index 1): TrustedDelegator for
    // client_auth and email_protection only.
    let trusted = ObjectKind::Trust(1);
    let tattr = |attr| objects.attribute(trusted, attr);
    assert_eq!(
        tattr(CKA_NSS_TRUST_CLIENT_AUTH),
        Some(super::super::ulong_attr(CKT_NSS_TRUSTED_DELEGATOR))
    );
    assert_eq!(
        tattr(CKA_NSS_TRUST_EMAIL_PROTECTION),
        Some(super::super::ulong_attr(CKT_NSS_TRUSTED_DELEGATOR))
    );
    assert_eq!(
        tattr(CKA_NSS_TRUST_SERVER_AUTH),
        Some(super::super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
    assert_eq!(
        tattr(CKA_NSS_TRUST_CODE_SIGNING),
        Some(super::super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
    );
}

/// Trust handles follow the certificate handles by index; both
/// ranges are [`super::super::MAX_CA_OBJECTS`] wide and end.
#[test]
fn trust_handle_round_trip_and_bounds() {
    let last = super::super::MAX_CA_OBJECTS - 1;
    assert_eq!(
        ObjectKind::Trust(0).handle(),
        super::super::OBJ_CA_BASE + super::super::handle_offset(super::super::MAX_CA_OBJECTS)
    );
    for kind in [
        ObjectKind::Ca(0),
        ObjectKind::Ca(last),
        ObjectKind::Trust(0),
        ObjectKind::Trust(1),
        ObjectKind::Trust(last),
    ] {
        assert_eq!(ObjectKind::from_handle(kind.handle()), Some(kind));
    }
    assert_eq!(
        ObjectKind::from_handle(ObjectKind::Trust(super::super::MAX_CA_OBJECTS).handle()),
        None
    );
    assert_eq!(
        ObjectKind::from_handle(
            super::super::OBJ_CA_BASE
                + super::super::handle_offset(super::super::CA_AND_TRUST_HANDLE_OFFSETS)
        ),
        None
    );
}

/// The store admits no more certificates than its handle range
/// carries, so the last admitted certificate and its trust record
/// are both reachable by handle and nothing beyond them exists.
#[test]
fn the_store_admits_no_more_than_its_handle_range() {
    let ca_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let mut store = super::super::RefinedTrustStore::default();
    // Distinct DER per variant: the last byte of the signature value
    // differs, which parsing does not check.
    for variant in 0..=super::super::MAX_CA_OBJECTS {
        let mut der = ca_der.clone();
        *der.last_mut().expect("non-empty DER") =
            u8::try_from(variant).expect("variant count fits a byte");
        store.push_anchor(super::super::CaObject::new(
            OwnedCert::from_der(&der).expect("variant parses"),
        ));
    }
    assert_eq!(store.len(), super::super::MAX_CA_OBJECTS);

    let mut objects = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&ca_der).expect("fixture"),
        super::super::KeyGate::Login,
    )
    .expect("token objects from cert der");
    objects.ca_store = store;
    let last = super::super::MAX_CA_OBJECTS - 1;
    assert_eq!(
        objects.kind_of(objects.handle(ObjectKind::Trust(last))),
        Some(ObjectKind::Trust(last))
    );
    assert_eq!(
        objects.kind_of(objects.handle(ObjectKind::Ca(last))),
        Some(ObjectKind::Ca(last))
    );
    assert!(!objects.object_exists(ObjectKind::Trust(super::super::MAX_CA_OBJECTS)));
    assert!(!objects.object_exists(ObjectKind::Ca(super::super::MAX_CA_OBJECTS)));
}

#[test]
fn not_after_boundary_inclusivity() {
    let test_ca_1_der = read_test_cert(INTERMEDIATE_G4E_CERT);
    let cert = OwnedCert::from_der(&test_ca_1_der).expect("valid cert");
    let view = cert.view();
    let not_before = view.not_before.unix_duration();
    let not_after = view.not_after.unix_duration();

    // Boundary assertions per RFC 5280 §4.1.2.5:
    // "The validity period for a certificate is the period of time
    // from notBefore through notAfter, inclusive."
    assert!(super::super::is_cert_valid_at(&cert, not_before));
    assert!(super::super::is_cert_valid_at(&cert, not_after));

    let before_not_before = not_before
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("before notBefore");
    assert!(!super::super::is_cert_valid_at(&cert, before_not_before));

    let past_not_after = not_after + std::time::Duration::from_secs(1);
    assert!(!super::super::is_cert_valid_at(&cert, past_not_after));
}

/// A local reader that cannot be opened fails on the card, never
/// on a phone.
#[test]
fn a_local_reader_naming_itself_a_pairing_never_takes_the_remote_path() {
    let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(
        super::super::PinSafetyCache::new().expect("pin safety cache"),
    ));
    let digest = refineid_digest::Sha256::of(b"a signature the card is asked for");
    let res = super::super::card_sign(
        &impersonating_local_kind(),
        &pin_cache,
        crate::sign::UnvalidatedPkcs11Input::for_mechanism(
            crate::sign::Mechanism::Ecdsa,
            digest.as_bytes(),
        ),
    );
    assert_eq!(res, Err(crate::ck::CKR_DEVICE_ERROR));
}

/// PIN1 state for a local reader is whatever the card says; only a
/// host-admitted pairing reports a state this computer did not read.
#[test]
fn a_local_reader_naming_itself_a_pairing_has_no_remote_pin_state() {
    let res = super::super::card_pin1_status(&impersonating_local_kind());
    assert!(res != Ok(super::super::PinStatus::Verified));
}

/// `C_Login` succeeds without a card only for a host-admitted
/// pairing, whose PIN1 the device verified itself.
#[test]
fn a_local_reader_naming_itself_a_pairing_does_not_skip_login() {
    let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(
        super::super::PinSafetyCache::new().expect("pin safety cache"),
    ));
    const SAMPLE_LOCAL_PIN1_DIGITS: [u8; crate::pin::PinBytes::MIN_LENGTH] = *b"1234";
    let pin = crate::pin::PinBytes::try_from(SAMPLE_LOCAL_PIN1_DIGITS).expect("valid PIN1");
    let res = super::super::card_login(&impersonating_local_kind(), &pin_cache, pin);
    assert_eq!(res, Err(crate::ck::CKR_DEVICE_ERROR));
}

#[test]
fn an_ecdsa_digest_carries_its_length_without_naming_a_hash_or_key() {
    const SAMPLE_SIGNATURE_BYTE: u8 = 7;
    let signature = vec![SAMPLE_SIGNATURE_BYTE; super::super::ECDSA_P384_SIGNATURE_BYTES];
    let source = AnsweringSource::answering(Ok(signature.clone()));
    let res = super::super::remote_card_sign(
        &source,
        &pair_id(),
        super::super::RemoteKey::EcdsaP384,
        &context(),
        crate::sign::UnvalidatedPkcs11Input::for_mechanism(
            crate::sign::Mechanism::Ecdsa,
            &sha384_digest(),
        ),
    );
    assert_eq!(res.expect("signature").as_bytes(), signature);
    let (request, shown) = source.seen().expect("the source was asked");
    assert_eq!(
        request.scheme(),
        refineid_remote::SignatureScheme::EcdsaRaw(refineid_remote::DigestLength::Bytes48)
    );
    assert_eq!(request.hash(), None);
    assert_eq!(
        request.digest_length(),
        refineid_remote::DigestLength::Bytes48
    );
    assert_eq!(request.digest(), sha384_digest().as_slice());
    assert_eq!(shown, "alpha-desk");
}

#[test]
fn public_and_private_handles_expose_the_same_refined_key() {
    use crate::ck::{
        CKA_EC_PARAMS, CKA_EC_POINT, CKA_MODULUS, CKA_MODULUS_BITS, CKA_PUBLIC_EXPONENT,
        CKA_SERIAL_NUMBER, CkUlong,
    };
    use refineid_cms::oid::known;
    use refineid_cms::testkit::{INTEGER, OBJECT_IDENTIFIER, OCTET_STRING, tlv};
    for name in [
        INTERMEDIATE_G4E_CERT,
        "fineid-intermediate-02-citizen-g4r.der",
    ] {
        let leaf = OwnedCert::from_der(&read_test_cert(name)).expect("fixture");
        let token =
            super::super::TokenObjects::from_cert(leaf.clone(), super::super::KeyGate::Login)
                .expect("token");
        let view = leaf.view();
        let serial = tlv(INTEGER, view.serial_der.as_bytes());
        let value = token
            .attribute(ObjectKind::Certificate, CKA_SERIAL_NUMBER)
            .expect("serial");
        assert_eq!(value.as_bytes(), Some(serial.as_slice()));
        for kind in [ObjectKind::PublicKey, ObjectKind::PrivateKey] {
            let check = |attribute, expected: &[u8]| {
                let value = token.attribute(kind, attribute).expect("component");
                assert_eq!(value.as_bytes(), Some(expected));
            };
            if name == "fineid-intermediate-02-citizen-g4r.der" {
                let key =
                    refineid_cms::x509::extract_rsa_public_key(&view.spki.to_der()).expect("RSA");
                check(CKA_MODULUS, key.modulus.as_bytes());
                check(
                    CKA_MODULUS_BITS,
                    &CkUlong::try_from(key.modulus.bit_length())
                        .expect("bits")
                        .to_ne_bytes(),
                );
                check(CKA_PUBLIC_EXPONENT, key.exponent.as_bytes());
                assert!(token.attribute(kind, CKA_EC_POINT).is_none());
            } else {
                check(
                    CKA_EC_PARAMS,
                    &tlv(OBJECT_IDENTIFIER, known::SECP384R1.as_bytes()),
                );
                check(
                    CKA_EC_POINT,
                    &tlv(OCTET_STRING, view.spki.subject_public_key_bits()),
                );
                assert!(token.attribute(kind, CKA_MODULUS).is_none());
            }
        }
    }
}
