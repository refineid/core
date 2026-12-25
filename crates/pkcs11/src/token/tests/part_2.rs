// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::apdu_response;
use super::{ObjectKind, OwnedCert, StatusWord};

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

    struct FileCard {
        auth_cert: Vec<u8>,
        issuing_ca: Vec<u8>,
        root_ca: Vec<u8>,
        selected_fid: Option<u16>,
        ca_slot_reads: usize,
        changed: bool,
    }

    impl refineid_apdu::CardTransport for FileCard {
        type Error = String;

        fn transmit(
            &mut self,
            command: &refineid_apdu::CommandApdu,
        ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
            const INS_SELECT: u8 = 0xA4;
            const INS_READ_BINARY: u8 = 0xB0;
            const P1_SELECT_BY_NAME: u8 = 0x04;
            const FID_MF: u16 = 0x3F00;
            const FID_PKCS15_DF: u16 = 0x5015;
            const FID_AUTH: u16 = 0x4331;
            const FID_ISSUING_CA: u16 = 0x4336;
            const FID_ROOT_CA: u16 = 0x4334;
            const CHUNK_LIMIT: usize = 256;
            const SW_INS_NOT_SUPPORTED: u16 = 0x6D00;
            const APDU_P1_INDEX: usize = 2;
            const APDU_P2_INDEX: usize = 3;
            const APDU_LC_OR_LE_INDEX: usize = 4;
            const APDU_DATA_START: usize = 5;
            const FID_BYTE_LEN: usize = 2;

            let raw = command.as_bytes();
            let ins = raw.get(1).copied().unwrap_or(0);
            let p1 = raw.get(APDU_P1_INDEX).copied().unwrap_or(0);
            let p2 = raw.get(APDU_P2_INDEX).copied().unwrap_or(0);

            const INS_VERIFY: u8 = 0x20;
            const GET_DATA: u8 = 0xCB;
            const CHANGED_FLAG: &[u8] = &[0xDF, 0x2F, 0x01];
            if ins == GET_DATA {
                let mut record = CHANGED_FLAG.to_vec();
                record.push(u8::from(self.changed));
                return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                    &record,
                    StatusWord::Success,
                )));
            }
            if ins == INS_VERIFY {
                assert!(raw.len() <= APDU_DATA_START);
                return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                    &[],
                    StatusWord::Success,
                )));
            }
            if ins == INS_SELECT {
                if p1 == P1_SELECT_BY_NAME {
                    self.selected_fid = None;
                    return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                        &[],
                        StatusWord::Success,
                    )));
                }
                let lc = usize::from(raw.get(APDU_LC_OR_LE_INDEX).copied().unwrap_or(0));
                let data = raw
                    .get(APDU_DATA_START..APDU_DATA_START + lc)
                    .unwrap_or(&[]);
                if data.len() == FID_BYTE_LEN {
                    let fid = u16::from_be_bytes([data[0], data[1]]);
                    if fid == FID_ISSUING_CA || fid == FID_ROOT_CA {
                        self.ca_slot_reads = self.ca_slot_reads.saturating_add(1);
                    }
                    if matches!(fid, FID_MF | FID_PKCS15_DF) {
                        self.selected_fid = None;
                        return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                            &[],
                            StatusWord::Success,
                        )));
                    }
                    if matches!(fid, FID_AUTH | FID_ISSUING_CA | FID_ROOT_CA) {
                        self.selected_fid = Some(fid);
                        return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                            &[],
                            StatusWord::Success,
                        )));
                    }
                }
                self.selected_fid = None;
                return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                    &[],
                    StatusWord::FileNotFound,
                )));
            }
            if ins == INS_READ_BINARY {
                let file: &[u8] = match self.selected_fid {
                    Some(FID_AUTH) => &self.auth_cert,
                    Some(FID_ISSUING_CA) => &self.issuing_ca,
                    Some(FID_ROOT_CA) => &self.root_ca,
                    _ => {
                        return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                            &[],
                            StatusWord::FileNotFound,
                        )));
                    }
                };
                let offset = usize::from(u16::from_be_bytes([p1, p2]));
                if offset >= file.len() {
                    return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                        &[],
                        StatusWord::EndOfFile,
                    )));
                }
                let le_byte = raw.get(APDU_LC_OR_LE_INDEX).copied().unwrap_or(0);
                let wanted = if le_byte == 0 {
                    CHUNK_LIMIT
                } else {
                    usize::from(le_byte)
                };
                let end = offset.saturating_add(wanted).min(file.len());
                let sw = if end == file.len() {
                    StatusWord::EndOfFile
                } else {
                    StatusWord::Success
                };
                return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                    &file[offset..end],
                    sw,
                )));
            }
            Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                &[],
                StatusWord::Other(SW_INS_NOT_SUPPORTED),
            )))
        }

        fn transmit_credential(
            &mut self,
            _command: refineid_apdu::CredentialCommand,
        ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
            Err("credentials not used in token discovery test".to_owned())
        }
    }

    let old_ca = OwnedCert::from_der(&old_ca_der).expect("valid old CA");
    let new_ca = OwnedCert::from_der(&new_ca_der).expect("valid new CA");
    let root_ca = OwnedCert::from_der(&root_der).expect("valid root CA");

    // EU TL list holds only the superseded CA (same DN, old key).
    // The card carries the reissued CA (new key) and the root.
    let mut card = FileCard {
        auth_cert: leaf_der.clone(),
        issuing_ca: new_ca_der.clone(),
        root_ca: root_der.clone(),
        selected_fid: None,
        ca_slot_reads: 0,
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
    let objects =
        super::super::build_token_objects_from_card(&mut card, || vec![old_ca], &mut None)
            .expect("token discovery succeeds");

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
        Some(new_ca.as_der().to_vec())
    );
    assert_eq!(
        objects
            .ca_attribute(ObjectKind::Ca(1), crate::ck::CKA_VALUE)
            .and_then(|attr| attr.as_bytes().map(<[u8]>::to_vec)),
        Some(root_ca.as_der().to_vec())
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
    let mut eu_card = FileCard {
        auth_cert: leaf_der,
        issuing_ca: new_ca_der,
        root_ca: root_der,
        selected_fid: None,
        ca_slot_reads: 0,
        changed: true,
    };
    let eu_objects = super::super::build_token_objects_from_card(
        &mut eu_card,
        || vec![new_ca.clone()],
        &mut None,
    )
    .expect("EU-TL-backed token discovery succeeds");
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
    assert_eq!(chain[0].as_der(), ca_b.as_der());
    assert_eq!(chain[1].as_der(), root_b.as_der());
}
