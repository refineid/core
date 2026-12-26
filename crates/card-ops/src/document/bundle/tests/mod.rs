// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{IssuerPath, MAX_CA_CHAIN_SEARCH_STEPS};
use refineid_cms::testkit::{
    self, CertificateSpec, TestCurve, TestKey, ca_extensions, certificate, day,
};
use refineid_cms::x509::OwnedCert;

mod discover;

pub(super) fn key(seed: &[u8]) -> TestKey {
    TestKey::derive(TestCurve::P256, seed)
}

pub(super) fn issued(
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

#[test]
fn an_independently_listed_path_wins_over_a_longer_directory_path() {
    let signer = key(b"issuer");
    let listed = key(b"listed");
    let alternate = key(b"directory");
    let middle = key(b"extra");
    let root = issued("Listed", "Listed", &listed, &listed, ca_extensions());
    let other = issued("Other", "Other", &alternate, &alternate, ca_extensions());
    let extra = issued("Extra", "Other", &middle, &alternate, ca_extensions());
    let leaf = issued("Holder", "CA", &key(b"holder"), &signer, vec![]);
    let fixed = issued("CA", "Listed", &signer, &listed, ca_extensions());
    for directory in [
        issued("CA", "Other", &signer, &alternate, ca_extensions()),
        issued("CA", "Extra", &signer, &middle, ca_extensions()),
    ] {
        let candidates = [
            root.clone(),
            directory,
            extra.clone(),
            other.clone(),
            fixed.clone(),
        ];
        let path = IssuerPath::prefer(&leaf, &candidates, core::slice::from_ref(&root));
        assert_eq!(path.certificates(), &[fixed.clone(), root.clone()]);
    }
}

#[test]
fn fallback_budget_cannot_displace_a_complete_directory_chain() {
    let signer = key(b"issuer");
    let root_key = key(b"root");
    let root = issued("Root", "Root", &root_key, &root_key, ca_extensions());
    let linked = issued("CA", "Root", &signer, &root_key, ca_extensions());
    let leaf = issued("Holder", "CA", &key(b"holder"), &signer, vec![]);
    let unrelated = key(b"other");
    let listed = [issued(
        "Other",
        "Other",
        &unrelated,
        &unrelated,
        ca_extensions(),
    )];
    let candidates = [linked, root];
    let directory = IssuerPath::prefer(&leaf, &candidates, &listed);
    let mut dense: Vec<_> = (0..MAX_CA_CHAIN_SEARCH_STEPS)
        .map(|i| {
            issued(
                "CA",
                &format!("Absent{i}"),
                &signer,
                &unrelated,
                ca_extensions(),
            )
        })
        .collect();
    dense.extend(candidates.iter().cloned());
    let fallback = IssuerPath::prefer(&leaf, &dense, &listed);
    assert!(fallback.complete().is_none());
    assert_eq!(
        directory.better_of(fallback, &listed).certificates(),
        &candidates
    );
}
