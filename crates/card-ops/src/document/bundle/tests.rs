// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{IssuerPath, MAX_CA_CHAIN_SEARCH_STEPS};
use refineid_cms::testkit::{
    self, CertificateSpec, TestCurve, TestKey, ca_extensions, certificate, day,
};
use refineid_cms::x509::OwnedCert;

fn key(seed: &[u8]) -> TestKey {
    TestKey::derive(TestCurve::P256, seed)
}

fn issued(
    subject: &str,
    issuer: &str,
    subject_key: &TestKey,
    issuer_key: &TestKey,
    extensions: Vec<Vec<u8>>,
) -> OwnedCert {
    const LAST_DAY: u8 = 28;
    let der = certificate(
        &CertificateSpec {
            serial: 1,
            subject,
            issuer,
            not_before: day(1),
            not_after: day(LAST_DAY),
            extensions,
        },
        subject_key,
        issuer_key,
    );
    OwnedCert::from_der(&der).expect("synthetic certificate")
}

#[test]
fn rollover_is_self_issued_but_a_subordinate_ca_spends_the_path_limit() {
    use refineid_cms::oid::known;
    use testkit::{BOOLEAN, DER_TRUE, INTEGER, SEQUENCE, tlv};
    let old = key(b"old");
    let new = key(b"new");
    let constraints = testkit::extension(
        known::BASIC_CONSTRAINTS,
        true,
        &tlv(
            SEQUENCE,
            &[tlv(BOOLEAN, &[DER_TRUE]), tlv(INTEGER, &[0])].concat(),
        ),
    );
    let root = issued("A", "A", &old, &old, vec![constraints]);
    for name in ["A", "B"] {
        let rollover = issued(name, "A", &new, &old, ca_extensions());
        let leaf = issued("Holder", name, &key(b"holder"), &new, vec![]);
        let path = IssuerPath::select(&leaf, &[rollover, root.clone()]);
        assert_eq!(path.complete().is_some(), name == "A");
    }
}

#[test]
fn duplicate_dead_ends_cannot_starve_a_complete_path() {
    let signer = key(b"signer");
    let root_key = key(b"root");
    let root = issued("Root", "Root", &root_key, &root_key, ca_extensions());
    let dead = issued("CA", "Absent", &signer, &key(b"absent"), ca_extensions());
    let linked = issued("CA", "Root", &signer, &root_key, ca_extensions());
    let leaf = issued("Holder", "CA", &key(b"holder"), &signer, vec![]);
    let mut candidates = vec![dead; MAX_CA_CHAIN_SEARCH_STEPS];
    candidates.extend([linked.clone(), root.clone()]);
    let path = IssuerPath::select(&leaf, &candidates);
    assert_eq!(path.certificates(), &[linked, root]);
}
