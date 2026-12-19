// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Tests covering list signature verification, signer entitlement,
//! XAdES structure checks, and signer certificate validity.

use super::fixture::{
    DIRECTIVE_YEAR, FETCHED, NATIONAL_LOCATION, NATIONAL_SERIAL, NEXT_UPDATE, REGULATION_YEAR,
    World, edited_national, listed_anchors_at, new_year,
};
use super::xml::{lotl_xml, national_xml, sign_list, status_uri};
use super::{ListFailure, ServiceStatus, TrustedList, TrustedListError, TrustedLists};
use crate::testkit::{CertificateSpec, TestCurve, TestKey, certificate, day};
use crate::xades::{
    CANONICALIZATION_EXCLUSIVE, SIGNATURE_METHOD_ECDSA_SHA256, SIGNATURE_METHOD_RSA_SHA256,
};
use refineid_cms::x509::OwnedCert;

#[test]
fn a_list_signed_by_an_unlisted_key_is_refused() {
    let world = World::new();
    let lotl_signed_by_the_national_key = sign_list(
        &lotl_xml(&world.national, Some(NEXT_UPDATE)),
        &world.national_key,
        &world.national,
        SIGNATURE_METHOD_ECDSA_SHA256,
    );
    assert_eq!(
        TrustedList::read(lotl_signed_by_the_national_key, &[world.lotl_cert()]).err(),
        Some(TrustedListError::SignerNotEntitled)
    );

    // The pointer carries the national signer; a list signed by the
    // LOTL key is not what the pointer entitles.
    let national_signed_by_the_lotl_key = sign_list(
        &national_xml(&world.services()),
        &world.lotl_key,
        &world.lotl,
        SIGNATURE_METHOD_RSA_SHA256,
    );
    let (lists, cache) = TrustedLists::read(
        world.signed_lotl(Some(NEXT_UPDATE)),
        &[world.lotl_cert()],
        |location| {
            (location.to_string() == NATIONAL_LOCATION)
                .then(|| national_signed_by_the_lotl_key.clone())
        },
        day(FETCHED),
    )
    .expect("the list of the lists reads");
    assert_eq!(
        lists.national()[0].outcome(),
        Err(ListFailure::Unreadable(TrustedListError::SignerNotEntitled))
    );
    assert_eq!(cache.len(), 1, "an unreadable list is not cached");
    assert!(
        listed_anchors_at(&lists, day(FETCHED)).anchors().is_empty(),
        "no anchor comes from a list that did not read"
    );
}

#[test]
fn a_changed_list_fails_its_signature() {
    let world = World::new();
    let signed = String::from_utf8(world.signed_national(&world.services())).expect("UTF-8");
    let withdrawn = status_uri(ServiceStatus::Withdrawn);
    let granted = status_uri(ServiceStatus::Granted);
    let tampered = signed.replacen(&granted, &withdrawn, 1);
    assert!(tampered != signed);
    let national = OwnedCert::from_der(&world.national).expect("parses");
    assert_eq!(
        TrustedList::read(tampered.into_bytes(), core::slice::from_ref(&national)).err(),
        Some(TrustedListError::SignatureInvalid)
    );
    let without_signature = national_xml(&world.services());
    assert_eq!(
        TrustedList::read(without_signature.into_bytes(), &[national]).err(),
        Some(TrustedListError::NoSignature)
    );
}

#[test]
fn a_signature_with_other_than_two_references_is_refused_before_anything_is_computed() {
    let world = World::new();
    let national = OwnedCert::from_der(&world.national).expect("parses");
    let with_a_third_reference = edited_national(&world, |signed| {
        let start = signed
            .find("<ds:Reference Type=")
            .expect("the properties reference");
        let end = start
            + signed[start..]
                .find("</ds:Reference>")
                .expect("the reference closes")
            + "</ds:Reference>".len();
        let mut edited = signed.to_owned();
        edited.insert_str(end, &signed[start..end]);
        edited
    });
    let refused = Some(TrustedListError::Malformed(
        "SignedInfo does not carry exactly two references",
    ));
    assert_eq!(
        TrustedList::read(
            with_a_third_reference.clone(),
            core::slice::from_ref(&national)
        )
        .err(),
        refused
    );
    assert_eq!(
        TrustedList::read(with_a_third_reference, &[world.lotl_cert()]).err(),
        refused,
        "the count is refused before the signer is even looked at"
    );
}

#[test]
fn the_signed_info_signature_is_verified_before_any_reference() {
    let world = World::new();
    let national = OwnedCert::from_der(&world.national).expect("parses");
    let exclusive_transform = format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/>");
    let forged = edited_national(&world, |signed| {
        signed.replacen(
            &exclusive_transform,
            &format!("{exclusive_transform}{exclusive_transform}"),
            1,
        )
    });
    assert_eq!(
        TrustedList::read(forged, &[national]).err(),
        Some(TrustedListError::SignatureInvalid),
        "a forged SignedInfo fails its signature before its list reference is recomputed"
    );
}

#[test]
fn list_signed_outside_signer_certificate_validity_is_rejected() {
    let world = World::new();
    let expired_key = TestKey::derive(TestCurve::P256, b"expired tl signer");
    let expired_cert = certificate(
        &CertificateSpec {
            serial: NATIONAL_SERIAL,
            subject: "Expired National Signer",
            issuer: "Expired National Signer",
            not_before: new_year(DIRECTIVE_YEAR),
            not_after: new_year(REGULATION_YEAR),
            extensions: Vec::new(),
        },
        &expired_key,
        &expired_key,
    );
    let expired_owned = OwnedCert::from_der(&expired_cert).expect("parses");
    let xml = national_xml(&world.services());
    let signed = sign_list(
        &xml,
        &expired_key,
        &expired_cert,
        SIGNATURE_METHOD_ECDSA_SHA256,
    );
    assert_eq!(
        TrustedList::read(signed, &[expired_owned]).err(),
        Some(TrustedListError::SignatureInvalid)
    );
}
