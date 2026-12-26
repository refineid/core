// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

mod file_card;
use super::helpers::apdu_response;
use super::{ObjectKind, OwnedCert, StatusWord};
pub(crate) use file_card::admitted_token;

#[test]
fn reissued_ca_with_same_dn_and_new_key_prefers_on_card_ca_over_cached_and_keeps_cka_trusted_false()
{
    use refineid_cms::oid::known;
    use refineid_cms::testkit::{self, CertificateSpec, TestCurve, TestKey};
    use refineid_cms::x509::DateTime;

    const VALID_FROM_YEAR: u16 = 2020;
    const VALID_UNTIL_YEAR: u16 = 2049;
    const JAN: u8 = 1;
    const DEC: u8 = 12;
    const LAST_DEC_DAY: u8 = 31;
    const SERIAL_ROOT: u8 = 1;
    const SERIAL_OLD_CA: u8 = 2;
    const SERIAL_NEW_CA: u8 = 3;
    const SERIAL_LEAF: u8 = 4;
    const OLD_CA_SKI: &[u8] = &[0x11; 20];
    const NEW_CA_SKI: &[u8] = &[0x22; 20];
    const ROOT_SKI: &[u8] = &[0x33; 20];

    let not_before = DateTime::new(VALID_FROM_YEAR, JAN, JAN, 0, 0, 0).expect("valid date");
    let not_after =
        DateTime::new(VALID_UNTIL_YEAR, DEC, LAST_DEC_DAY, 0, 0, 0).expect("valid date");

    let root_key = TestKey::derive(TestCurve::P384, b"issue-388-root");
    let old_ca_key = TestKey::derive(TestCurve::P384, b"issue-388-old-ca");
    let new_ca_key = TestKey::derive(TestCurve::P384, b"issue-388-new-ca");
    let leaf_key = TestKey::derive(TestCurve::P384, b"issue-388-leaf");

    let ski_ext = |id: &[u8]| {
        testkit::extension(
            known::SUBJECT_KEY_IDENTIFIER,
            false,
            &testkit::tlv(testkit::OCTET_STRING, id),
        )
    };
    let aki_ext = |id: &[u8]| {
        testkit::extension(
            known::AUTHORITY_KEY_IDENTIFIER,
            false,
            &testkit::tlv(
                testkit::SEQUENCE,
                &testkit::tlv(testkit::CONTEXT_0_PRIMITIVE, id),
            ),
        )
    };

    let mut root_exts = testkit::ca_extensions();
    root_exts.push(ski_ext(ROOT_SKI));
    let root_der = testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_ROOT,
            subject: "Synthetic Root CA",
            issuer: "Synthetic Root CA",
            not_before,
            not_after,
            extensions: root_exts,
        },
        &root_key,
        &root_key,
    );

    let mut old_ca_exts = testkit::ca_extensions();
    old_ca_exts.push(ski_ext(OLD_CA_SKI));
    old_ca_exts.push(aki_ext(ROOT_SKI));
    let old_ca_der = testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_OLD_CA,
            subject: "Synthetic Issuing CA",
            issuer: "Synthetic Root CA",
            not_before,
            not_after,
            extensions: old_ca_exts,
        },
        &old_ca_key,
        &root_key,
    );

    let mut new_ca_exts = testkit::ca_extensions();
    new_ca_exts.push(ski_ext(NEW_CA_SKI));
    new_ca_exts.push(aki_ext(ROOT_SKI));
    let new_ca_der = testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_NEW_CA,
            subject: "Synthetic Issuing CA",
            issuer: "Synthetic Root CA",
            not_before,
            not_after,
            extensions: new_ca_exts,
        },
        &new_ca_key,
        &root_key,
    );

    let leaf_der = testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_LEAF,
            subject: "Synthetic Cardholder",
            issuer: "Synthetic Issuing CA",
            not_before,
            not_after,
            extensions: vec![aki_ext(NEW_CA_SKI)],
        },
        &leaf_key,
        &new_ca_key,
    );

    let old_ca = OwnedCert::from_der(&old_ca_der).expect("valid old CA");
    let new_ca = OwnedCert::from_der(&new_ca_der).expect("valid new CA");
    let root_ca = OwnedCert::from_der(&root_der).expect("valid root CA");

    // EU TL list holds only the superseded CA (same DN, old key).
    // The card carries the reissued CA (new key) and the root.
    let mut card = file_card::FileCard {
        info: super::helpers::token_info_der_fixture(),
        directory: true,
        auth_cert: leaf_der.clone(),
        issuing_ca: new_ca_der.clone(),
        root_ca: root_der.clone(),
        selected_fid: None,
        ca_slot_reads: 0,
        leaf_selections: 0,
        changed: false,
    };
    let mut loaded = false;
    let mut profile = None;
    let refused = super::super::build_token_objects_from_card(
        &mut card,
        || {
            loaded = true;
            Vec::new()
        },
        &mut profile,
    );
    let profile = profile.expect("setup profile retained");
    assert_eq!(
        profile.recheck(&mut card),
        Some(refineid_card_ops::document::AuthenticationReadiness::AwaitingActivation)
    );
    assert!(matches!(refused, Err(crate::ck::CKR_DEVICE_ERROR)));
    assert!(!loaded);
    assert_eq!(card.ca_slot_reads, 0);
    card.changed = true;
    let mut objects = super::super::build_token_objects_from_card(
        &mut card,
        || {
            loaded = true;
            Vec::new()
        },
        &mut None,
    )
    .expect("token discovery succeeds");
    assert!(objects.awaits_issuers());
    crate::state::check_suspended_offer(objects.clone());
    let leaf_selections = card.leaf_selections;
    assert_eq!(card.ca_slot_reads, 0);
    assert!(objects.object_exists(ObjectKind::Profile));
    let original = core::mem::replace(
        &mut card.info,
        super::helpers::token_info_for_serial("replacement"),
    );
    assert_eq!(
        objects.resume_issuers(&mut card, profile, Vec::new),
        Err(crate::ck::CKR_DEVICE_REMOVED)
    );
    card.info = original;
    card.changed = false;
    assert_eq!(
        objects.resume_issuers(&mut card, profile, Vec::new),
        Err(crate::ck::CKR_DEVICE_ERROR)
    );
    assert_eq!(card.ca_slot_reads, 0);
    card.changed = true;
    objects
        .resume_issuers(&mut card, profile, || vec![old_ca])
        .expect("same ready chip");
    assert!(!objects.awaits_issuers());
    assert!(objects.chip().is_some());
    crate::state::check_suspended_offer(objects.clone());
    let reads = card.ca_slot_reads;
    objects.resolve_issuers(&mut card, || {
        loaded = true;
        Vec::new()
    });
    assert_eq!(card.ca_slot_reads, reads);
    assert_eq!(card.leaf_selections, leaf_selections);
    assert!(!loaded);

    const ON_CARD_CA_COUNT: usize = 2;

    assert!(
        card.ca_slot_reads >= ON_CARD_CA_COUNT,
        "on-card CAs are read in memory for chain building"
    );
    assert!(objects.object_exists(ObjectKind::Ca(0)));
    assert!(objects.object_exists(ObjectKind::Ca(1)));
    assert!(!objects.object_exists(ObjectKind::Ca(ON_CARD_CA_COUNT)));
    assert_eq!(
        objects
            .ca_attribute(ObjectKind::Ca(0), crate::ck::CKA_VALUE)
            .and_then(|attr| attr.as_bytes().map(<[u8]>::to_vec)),
        Some(new_ca.to_der().to_vec())
    );
    assert_eq!(
        objects
            .ca_attribute(ObjectKind::Ca(1), crate::ck::CKA_VALUE)
            .and_then(|attr| attr.as_bytes().map(<[u8]>::to_vec)),
        Some(root_ca.to_der().to_vec())
    );

    // Neither on-card CA is in the EU TL set, so both stay MustVerifyTrust
    // on every NSS purpose (an inserted card never creates a trust anchor).
    for index in 0..ON_CARD_CA_COUNT {
        assert_eq!(
            objects
                .ca_attribute(ObjectKind::Ca(index), crate::ck::CKA_TRUSTED)
                .and_then(|attr| attr.as_bytes().map(<[u8]>::to_vec)),
            Some(vec![crate::ck::CK_FALSE]),
            "CA object {index} must never assert CKA_TRUSTED"
        );
        for purpose in [
            crate::ck::CKA_NSS_TRUST_CLIENT_AUTH,
            crate::ck::CKA_NSS_TRUST_EMAIL_PROTECTION,
            crate::ck::CKA_NSS_TRUST_SERVER_AUTH,
            crate::ck::CKA_NSS_TRUST_CODE_SIGNING,
        ] {
            assert_eq!(
                objects.attribute(ObjectKind::Trust(index), purpose),
                Some(super::super::ulong_attr(
                    crate::ck::CKT_NSS_MUST_VERIFY_TRUST
                )),
                "unverified card CA {index} must not gain delegator trust"
            );
        }
    }

    // When `new_ca` is present in the verified EU Trusted List, `new_ca`
    // receives client_auth + email_protection delegator trust while the
    // on-card root above it stays MustVerifyTrust.
    let mut eu_card = file_card::FileCard {
        info: super::helpers::token_info_der_fixture(),
        directory: false,
        auth_cert: leaf_der,
        issuing_ca: new_ca_der,
        root_ca: root_der,
        selected_fid: None,
        ca_slot_reads: 0,
        leaf_selections: 0,
        changed: true,
    };
    let mut eu_objects = super::super::build_token_objects_from_card(
        &mut eu_card,
        || {
            loaded = true;
            Vec::new()
        },
        &mut None,
    )
    .expect("EU-TL-backed token discovery succeeds");
    assert!(!loaded);
    eu_objects.resolve_issuers(&mut eu_card, || vec![new_ca.clone()]);
    assert_eq!(
        eu_objects.attribute(ObjectKind::Trust(0), crate::ck::CKA_NSS_TRUST_CLIENT_AUTH),
        Some(super::super::ulong_attr(
            crate::ck::CKT_NSS_TRUSTED_DELEGATOR
        ))
    );
    assert_eq!(
        eu_objects.attribute(
            ObjectKind::Trust(0),
            crate::ck::CKA_NSS_TRUST_EMAIL_PROTECTION
        ),
        Some(super::super::ulong_attr(
            crate::ck::CKT_NSS_TRUSTED_DELEGATOR
        ))
    );
    assert_eq!(
        eu_objects.attribute(ObjectKind::Trust(0), crate::ck::CKA_NSS_TRUST_SERVER_AUTH),
        Some(super::super::ulong_attr(
            crate::ck::CKT_NSS_MUST_VERIFY_TRUST
        ))
    );
    assert_eq!(
        eu_objects.attribute(ObjectKind::Trust(0), crate::ck::CKA_NSS_TRUST_CODE_SIGNING),
        Some(super::super::ulong_attr(
            crate::ck::CKT_NSS_MUST_VERIFY_TRUST
        ))
    );
    assert_eq!(
        eu_objects.attribute(ObjectKind::Trust(1), crate::ck::CKA_NSS_TRUST_CLIENT_AUTH),
        Some(super::super::ulong_attr(
            crate::ck::CKT_NSS_MUST_VERIFY_TRUST
        ))
    );
    assert_eq!(
        eu_objects.attribute(
            ObjectKind::Trust(1),
            crate::ck::CKA_NSS_TRUST_EMAIL_PROTECTION
        ),
        Some(super::super::ulong_attr(
            crate::ck::CKT_NSS_MUST_VERIFY_TRUST
        ))
    );
}

#[test]
fn cross_signed_ca_pair_selects_the_ca_that_signed_the_leaf() {
    use refineid_cms::testkit::{self, CertificateSpec, TestCurve, TestKey};

    const FIRST_DAY: u8 = 1;
    const LAST_DAY: u8 = 28;
    const SERIAL_ROOT_A: u8 = 10;
    const SERIAL_ROOT_B: u8 = 11;
    const SERIAL_CA_A: u8 = 12;
    const SERIAL_CA_B: u8 = 13;
    const SERIAL_LEAF: u8 = 14;

    let root_a_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-root-a");
    let root_b_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-root-b");
    let ca_a_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-ca-a");
    let ca_b_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-ca-b");
    let leaf_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-leaf");

    let root_a = OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_ROOT_A,
            subject: "Cross Root A",
            issuer: "Cross Root A",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: testkit::ca_extensions(),
        },
        &root_a_key,
        &root_a_key,
    ))
    .expect("valid root A");
    let root_b = OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_ROOT_B,
            subject: "Cross Root B",
            issuer: "Cross Root B",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: testkit::ca_extensions(),
        },
        &root_b_key,
        &root_b_key,
    ))
    .expect("valid root B");
    let ca_a = OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_CA_A,
            subject: "Shared Intermediate CA",
            issuer: "Cross Root A",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: testkit::ca_extensions(),
        },
        &ca_a_key,
        &root_a_key,
    ))
    .expect("valid CA A");
    let ca_b = OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_CA_B,
            subject: "Shared Intermediate CA",
            issuer: "Cross Root B",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: testkit::ca_extensions(),
        },
        &ca_b_key,
        &root_b_key,
    ))
    .expect("valid CA B");
    let leaf = OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_LEAF,
            subject: "Cross Leaf",
            issuer: "Shared Intermediate CA",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: Vec::new(),
        },
        &leaf_key,
        &ca_b_key,
    ))
    .expect("valid leaf");

    // Even with CA A placed first, signature verification selects CA B -> Root B.
    const EXPECTED_CHAIN_LEN: usize = 2;
    let chain =
        super::super::ca_chain_for_leaf(&leaf, &[ca_a, root_a, ca_b.clone(), root_b.clone()]);
    assert_eq!(chain.len(), EXPECTED_CHAIN_LEN);
    assert_eq!(chain[0].to_der(), ca_b.to_der());
    assert_eq!(chain[1].to_der(), root_b.to_der());
}

#[test]
fn rsa_citizen_discovery_advertises_pin_change_only_for_accepted_issuance() {
    use crate::ck::{CKF_LOGIN_REQUIRED, CKF_WRITE_PROTECTED};
    use refineid_card_ops::document::DocumentKind;
    use refineid_cms::testkit::{self, CertificateSpec, TestKey};
    use refineid_cms::x509::DateTime;
    // FINEID S4-1 sections 4.6.1 and 4.6.2. The issuance boundary is 13 January 2026.
    const YEAR: u16 = 2026;
    const JANUARY: u8 = 1;
    const LAST_PUK_DAY: u8 = 12;
    const FIRST_PRESET_DAY: u8 = 13;
    const EXPIRY_YEAR: u16 = 2036;
    const SERIAL: u8 = 1;
    const LAST_HOUR: u8 = 23;
    const LAST_MINUTE: u8 = 59;
    const LAST_SECOND: u8 = 59;
    let before = DateTime::new(
        YEAR,
        JANUARY,
        LAST_PUK_DAY,
        LAST_HOUR,
        LAST_MINUTE,
        LAST_SECOND,
    )
    .expect("before cutoff");
    let cutoff = DateTime::new(YEAR, JANUARY, FIRST_PRESET_DAY, 0, 0, 0).expect("cutoff");
    let expiry = DateTime::new(EXPIRY_YEAR, JANUARY, FIRST_PRESET_DAY, 0, 0, 0).expect("expiry");
    let rsa = TestKey::rsa_2048();
    for not_before in [before, cutoff] {
        let auth_cert = testkit::certificate(
            &CertificateSpec {
                serial: SERIAL,
                subject: "Synthetic citizen",
                issuer: "Synthetic citizen",
                not_before,
                not_after: expiry,
                extensions: Vec::new(),
            },
            &rsa,
            &rsa,
        );
        let mut card = file_card::FileCard {
            info: super::helpers::token_info_der_fixture(),
            directory: true,
            auth_cert,
            issuing_ca: Vec::new(),
            root_ca: Vec::new(),
            selected_fid: None,
            ca_slot_reads: 0,
            leaf_selections: 0,
            changed: true,
        };
        let mut objects =
            super::super::build_token_objects_from_card(&mut card, Vec::new, &mut None)
                .expect("activated RSA card");
        assert_only_local_offers_can_bind(objects.auth_cert());
        objects.bind_fineid_kind(DocumentKind::FinnishCitizenV31);
        let mut missing = objects.clone();
        assert!(objects.chip().is_some());
        if let super::super::objects::TokenLeaf::Local { offer, .. } = &objects.leaf {
            missing.leaf = super::super::objects::TokenLeaf::Eager(offer.clone());
        }
        assert!(!missing.permits_pin_change());
        let token = crate::api::token_info_value(
            "TEST",
            super::PinStatus::Verified,
            objects.key_gate(),
            objects.session_profile(),
        );
        assert!(token.flags & CKF_LOGIN_REQUIRED != 0);
        #[cfg(not(feature = "pin-change"))]
        assert_eq!(token.flags & CKF_WRITE_PROTECTED == 0, not_before == before);
        #[cfg(feature = "pin-change")]
        assert_eq!(token.flags & CKF_WRITE_PROTECTED, 0);
    }
}

fn assert_only_local_offers_can_bind(cert: &OwnedCert) {
    use super::super::{KeyGate, TokenObjects, objects::TokenLeaf};
    use refineid_card_ops::document::{AuthenticationLeaf, DocumentKind};
    let mut resolved = TokenObjects::from_cert(cert.clone(), KeyGate::Login).expect("resolved");
    let mut phone = TokenObjects::from_leaf(
        TokenLeaf::Phone(AuthenticationLeaf::from_certificate(cert.clone())),
        KeyGate::Device,
    )
    .expect("phone");
    let mut discovered = resolved.clone();
    discovered.set_directory_profile(super::directory_fixture::parameters());
    for token in [&mut resolved, &mut phone, &mut discovered] {
        let prior = token.session_profile().clone();
        token.bind_fineid_kind(DocumentKind::FinnishCitizenV31);
        assert_eq!(token.session_profile(), &prior);
    }
}
