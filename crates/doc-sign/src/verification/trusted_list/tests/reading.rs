// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Tests covering list parsing, pointer resolution, bounds, staleness, and caching.

use super::fixture::{
    ANCHORED_SERVICE_COUNT, CA, CACHED_LIST_COUNT, ENDS, EU, FETCHED, GRANTED, ISSUED,
    LOTL_OPERATOR, LOTL_POINTER_COUNT, NATIONAL_LIST_POINTER_COUNT, NATIONAL_LOCATION,
    NATIONAL_OPERATOR, NATIONAL_SERVICE_COUNT, NEXT_UPDATE, NO_LOCATION_NATIONAL_INDEX,
    OTHER_SERVICE_INDEX, OTHER_TYPE, PROVIDER, SUPERVISED, TERRITORY, UNSERVED_TERRITORY, World,
    listed_anchors_at,
};
use super::xml::{national_xml, service, sign_list};
use super::{
    CachedList, LOTL_LOCATION, ListBound, ListFailure, ListType, MAX_HISTORY, SERVICE_TYPE_CA_QC,
    ServiceStatus, ServiceType, TrustedList, TrustedListError, TrustedLists, lotl_signers,
};
use crate::testkit::day;
use crate::uri::Uri;
use crate::xades::SIGNATURE_METHOD_ECDSA_SHA256;
use refineid_cms::x509::OwnedCert;

#[test]
fn a_synthetic_list_of_the_lists_reads_with_its_national_list() {
    let world = World::new();
    let (lists, cache) = world.lists();
    let lotl = lists.list_of_the_lists();
    assert_eq!(lotl.list_type(), ListType::EuListOfTheLists);
    assert_eq!(lotl.territory(), EU);
    assert_eq!(lotl.operator(), LOTL_OPERATOR);
    assert_eq!(lotl.issued_at(), day(ISSUED));
    assert_eq!(lotl.next_update(), Some(day(NEXT_UPDATE)));
    assert_eq!(lotl.signer().to_der(), world.lotl.as_slice());
    assert_eq!(lotl.pointers().len(), LOTL_POINTER_COUNT);
    assert_eq!(
        lotl.pointers()
            .iter()
            .filter(|pointer| pointer.names_national_list())
            .count(),
        NATIONAL_LIST_POINTER_COUNT,
        "the pointers to the list itself and to the PDF are not followed"
    );

    let national = lists.national();
    assert_eq!(national.len(), NATIONAL_LIST_POINTER_COUNT);
    let list = national[0].outcome().expect("the national list reads");
    assert_eq!(national[0].territory(), TERRITORY);
    assert_eq!(list.list_type(), ListType::EuGeneric);
    assert_eq!(list.operator(), NATIONAL_OPERATOR);
    assert_eq!(list.services().len(), NATIONAL_SERVICE_COUNT);
    let ca = &list.services()[0];
    assert_eq!(ca.provider(), PROVIDER);
    assert_eq!(ca.name(), CA);
    assert_eq!(*ca.service_type(), ServiceType::QualifiedCertificates);
    assert_eq!(ca.current().status(), ServiceStatus::Granted);
    assert_eq!(ca.current().since(), day(GRANTED));
    assert_eq!(ca.history().len(), 1);
    assert_eq!(ca.history()[0].status(), ServiceStatus::UnderSupervision);
    assert_eq!(ca.certificates()[0].to_der(), world.ca.as_slice());
    assert_eq!(
        *list.services()[OTHER_SERVICE_INDEX].service_type(),
        ServiceType::Other(OTHER_TYPE.to_owned())
    );
    assert_eq!(national[1].outcome(), Err(ListFailure::NotFetched));
    assert_eq!(national[1].territory(), UNSERVED_TERRITORY);
    assert_eq!(
        national[NO_LOCATION_NATIONAL_INDEX].outcome(),
        Err(ListFailure::NoLocation)
    );
    assert!(national[NO_LOCATION_NATIONAL_INDEX].location().is_none());

    assert_eq!(lists.fetched_at(), day(FETCHED));
    assert_eq!(lists.valid_until(), Some(day(NEXT_UPDATE)));
    assert!(!lists.is_stale(day(FETCHED)));

    assert_eq!(
        cache.len(),
        CACHED_LIST_COUNT,
        "one record per list that read"
    );
    assert_eq!(cache[0].location().to_string(), LOTL_LOCATION);
    assert_eq!(cache[0].next_update(), Some(day(NEXT_UPDATE)));
    assert_eq!(cache[1].location().to_string(), NATIONAL_LOCATION);
    assert_eq!(cache[1].fetched_at(), day(FETCHED));
    let reread = TrustedLists::from_cache(&cache, &[world.lotl_cert()]).expect("the cache reads");
    assert_eq!(reread, lists);
}

#[test]
fn a_stale_list_withholds_anchors_and_reports_next_update() {
    let world = World::new();
    let (lists, _cache) = world.lists();
    let after_next_update = day(ENDS);
    assert!(lists.is_stale(after_next_update));
    assert!(lists.list_of_the_lists().is_stale(after_next_update));
    let anchors = listed_anchors_at(&lists, after_next_update);
    assert!(
        anchors.anchors().is_empty(),
        "anchors from a stale list must be withheld"
    );
    assert_eq!(anchors.lists_valid_until(), Some(day(NEXT_UPDATE)));

    let fresh_anchors = listed_anchors_at(&lists, day(FETCHED));
    assert_eq!(fresh_anchors.anchors().len(), ANCHORED_SERVICE_COUNT);
    assert_eq!(fresh_anchors.lists_valid_until(), Some(day(NEXT_UPDATE)));

    let national = world.signed_national(&world.services());
    let (closed, _cache) = TrustedLists::read(
        world.signed_lotl(None),
        &[world.lotl_cert()],
        |location| (location.to_string() == NATIONAL_LOCATION).then(|| national.clone()),
        day(FETCHED),
    )
    .expect("reads");
    assert_eq!(closed.list_of_the_lists().next_update(), None);
    assert_eq!(
        closed.valid_until(),
        Some(day(NEXT_UPDATE)),
        "a closed list of the lists leaves the national list's next update"
    );
}

#[test]
fn a_national_list_read_as_the_list_of_the_lists_is_refused() {
    let world = World::new();
    let national = world.signed_national(&world.services());
    let national_cert = OwnedCert::from_der(&world.national).expect("parses");
    assert_eq!(
        TrustedLists::read(national, &[national_cert], |_location| None, day(FETCHED)).err(),
        Some(TrustedListError::NotListOfTheLists)
    );
    assert_eq!(
        TrustedLists::from_cache(&[], &[world.lotl_cert()]).err(),
        Some(TrustedListError::NotFetched)
    );
}

#[test]
fn a_service_with_too_long_a_history_is_refused() {
    let world = World::new();
    let history: Vec<(ServiceStatus, u8)> = (0..=MAX_HISTORY)
        .map(|_entry| (ServiceStatus::Accredited, SUPERVISED))
        .collect();
    let services = service(
        SERVICE_TYPE_CA_QC,
        CA,
        &world.ca,
        (ServiceStatus::Granted, GRANTED),
        &history,
    );
    let national = OwnedCert::from_der(&world.national).expect("parses");
    assert_eq!(
        TrustedList::read(world.signed_national(&services), &[national]).err(),
        Some(TrustedListError::Bound(ListBound::History))
    );
}

#[test]
fn the_pinned_commission_certificates_are_the_lotl_signers() {
    let signers = lotl_signers();
    assert_eq!(signers.len(), crate::trust::LOTL_SIGNER_DER.len());
    assert!(Uri::parse(LOTL_LOCATION.to_owned()).is_ok());
}

#[test]
fn sequence_number_is_parsed_and_zero_or_missing_is_refused() {
    const EXPECTED_SEQ: u64 = 1;
    let world = World::new();
    let national = OwnedCert::from_der(&world.national).expect("parses");
    let valid_xml = national_xml(&world.services());
    let valid_signed = sign_list(
        &valid_xml,
        &world.national_key,
        &world.national,
        SIGNATURE_METHOD_ECDSA_SHA256,
    );
    let parsed = TrustedList::read(valid_signed, core::slice::from_ref(&national)).expect("reads");
    assert_eq!(parsed.sequence_number(), EXPECTED_SEQ);

    let zero_xml = valid_xml.replace(
        "<TSLSequenceNumber>1</TSLSequenceNumber>",
        "<TSLSequenceNumber>0</TSLSequenceNumber>",
    );
    let zero_signed = sign_list(
        &zero_xml,
        &world.national_key,
        &world.national,
        SIGNATURE_METHOD_ECDSA_SHA256,
    );
    assert_eq!(
        TrustedList::read(zero_signed, core::slice::from_ref(&national)).err(),
        Some(TrustedListError::Malformed(
            "TSLSequenceNumber is not a positive integer"
        ))
    );

    let missing_xml = valid_xml.replace("<TSLSequenceNumber>1</TSLSequenceNumber>", "");
    let missing_signed = sign_list(
        &missing_xml,
        &world.national_key,
        &world.national,
        SIGNATURE_METHOD_ECDSA_SHA256,
    );
    assert_eq!(
        TrustedList::read(missing_signed, &[national]).err(),
        Some(TrustedListError::Malformed("TSLSequenceNumber"))
    );
}

#[test]
fn duplicate_cached_location_prefers_newest_fetched_record() {
    let world = World::new();
    let (_lists, base_cache) = world.lists();
    let lotl_record = base_cache[0].clone();
    let newer_national = base_cache[1].clone();
    let older_national = CachedList::new(
        newer_national.location().clone(),
        day(GRANTED),
        newer_national.next_update(),
        world.signed_national(""),
    );

    // Older duplicate appears first; newer record must still win.
    let records = vec![lotl_record, older_national, newer_national];
    let lists = TrustedLists::from_cache(&records, &[world.lotl_cert()]).expect("reads");
    let national_list = lists.national()[0].outcome().expect("national list loaded");
    assert!(
        !national_list.services().is_empty(),
        "newer cached list must not be shadowed by an older duplicate"
    );
}

#[test]
fn next_update_with_unexpected_child_is_refused() {
    let world = World::new();
    let national = OwnedCert::from_der(&world.national).expect("national cert");
    let valid_xml = national_xml(&world.services());
    let malformed_xml = valid_xml.replace(
        "<NextUpdate>",
        "<NextUpdate><UnexpectedElement>bad</UnexpectedElement>",
    );
    assert!(
        malformed_xml != valid_xml,
        "fixture must contain NextUpdate"
    );
    let malformed_signed = sign_list(
        &malformed_xml,
        &world.national_key,
        &world.national,
        SIGNATURE_METHOD_ECDSA_SHA256,
    );
    assert!(
        TrustedList::read(malformed_signed, &[national]).is_err(),
        "NextUpdate with unexpected child must fail closed instead of never expiring"
    );
}

#[test]
fn signed_lists_require_one_supported_template_version() {
    use super::super::TslVersion;
    const FIELD: &str = "<TSLVersionIdentifier>6</TSLVersionIdentifier>";
    let world = World::new();
    let signer = OwnedCert::from_der(&world.national).expect("signer");
    let xml = national_xml(&world.services());
    let read = |field: &str| {
        let signed = sign_list(
            &xml.replace(FIELD, field),
            &world.national_key,
            &world.national,
            SIGNATURE_METHOD_ECDSA_SHA256,
        );
        TrustedList::read(signed, core::slice::from_ref(&signer))
            .map(|list| list.version_identifier())
    };
    assert_eq!(read(FIELD), Ok(TslVersion::V6));
    assert_eq!(
        read("<TSLVersionIdentifier>5</TSLVersionIdentifier>"),
        Ok(TslVersion::V5)
    );
    assert_eq!(
        read("<TSLVersionIdentifier>7</TSLVersionIdentifier>"),
        Err(TrustedListError::UnknownVersion)
    );
    for field in [
        "",
        "<TSLVersionIdentifier/>",
        "<TSLVersionIdentifier>abc</TSLVersionIdentifier>",
        "<TSLVersionIdentifier>-6</TSLVersionIdentifier>",
        "<TSLVersionIdentifier>18446744073709551616</TSLVersionIdentifier>",
        "<TSLVersionIdentifier><nested/>6</TSLVersionIdentifier>",
        &format!("{FIELD}{FIELD}"),
    ] {
        assert_eq!(
            read(field),
            Err(TrustedListError::Malformed("TSLVersionIdentifier")),
            "{field}"
        );
    }
}

#[test]
fn the_template_version_must_be_authenticated_and_unambiguous() {
    let world = World::new();
    let signer = OwnedCert::from_der(&world.national).expect("signer");
    let sign = |xml: &str| {
        sign_list(
            xml,
            &world.national_key,
            &world.national,
            SIGNATURE_METHOD_ECDSA_SHA256,
        )
    };
    let xml = national_xml(&world.services());
    let tampered = String::from_utf8(sign(&xml))
        .expect("fixture XML")
        .replace("<TSLVersionIdentifier>6", "<TSLVersionIdentifier>7");
    assert_eq!(
        TrustedList::read(tampered.into_bytes(), core::slice::from_ref(&signer)).err(),
        Some(TrustedListError::SignatureInvalid)
    );
    let ambiguous = xml.replace(
        "</SchemeInformation>",
        "</SchemeInformation><SchemeInformation/>",
    );
    assert_eq!(
        TrustedList::read(sign(&ambiguous), &[signer]).err(),
        Some(TrustedListError::Malformed("SchemeInformation"))
    );
}

#[test]
fn tlv6_service_types_read_as_other_and_anchor_nothing() {
    // A recognized template does not make every listed service an anchor.
    const TLV6_TYPES: &[&str] = &[
        "http://uri.etsi.org/TrstSvc/Svctype/RemoteQSigCDManagement/Q",
        "http://uri.etsi.org/TrstSvc/Svctype/RemoteQSealCDManagement/Q",
        "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q",
        "http://uri.etsi.org/TrstSvc/Svctype/ElectronicArchiving/Q",
        "http://uri.etsi.org/TrstSvc/Svctype/QESValidation/Q",
        "http://uri.etsi.org/TrstSvc/Svctype/PSES/Q",
    ];
    let world = World::new();
    let services: String = TLV6_TYPES
        .iter()
        .map(|service_type| {
            service(
                service_type,
                "Synthetic TLv6 Service",
                &world.tsu,
                (ServiceStatus::Granted, GRANTED),
                &[],
            )
        })
        .collect();
    let national = OwnedCert::from_der(&world.national).expect("parses");
    let list = TrustedList::read(world.signed_national(&services), &[national]).expect("reads");
    assert_eq!(list.services().len(), TLV6_TYPES.len());
    for (listed, &service_type) in list.services().iter().zip(TLV6_TYPES) {
        assert_eq!(
            listed.service_type(),
            &ServiceType::Other(service_type.to_owned())
        );
        assert!(listed.anchors().is_empty());
    }
}
