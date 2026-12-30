// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Atr, CITIZEN_WINDOW, Can, CardPinError, ContactlessBackend, FineidCardModel, INITIAL_EVENTS,
    REMOVE_INSERT, Rc, ReaderId, TEST_CAN_STR, UnvalidatedCan, check_inspection, encode_token_info,
};

#[test]
fn citizen_inspection_checks_readiness_after_a_short_serial_read() {
    let atr = FineidCardModel::ThalesMultiAppV5_0
        .contact_atrs()
        .into_iter()
        .next()
        .expect("citizen profile");
    let mut prefix = encode_token_info();
    assert!(prefix.len() > CITIZEN_WINDOW);
    prefix.truncate(CITIZEN_WINDOW);
    check_inspection(atr, prefix);
}

#[test]
fn citizen_publication_requires_opt_in_and_the_selected_insertion() {
    use crate::document::{DocumentRegistry, LocalDocumentReader};
    use refineid_atr::fineid::CitizenNfc;
    let profile = CitizenNfc::Gemalto;
    let backend = ContactlessBackend {
        atr: Atr::new(profile.pcsc_atr()).expect("NFC"),
        connection: std::cell::Cell::new(0),
        events: std::cell::Cell::new(REMOVE_INSERT),
        reader: "NFC".into(),
        answers: vec![],
        resets: Rc::default(),
    };
    let reader = ReaderId::new(backend.reader.clone());
    let can = Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN_STR.to_owned()))
        .expect("fixture");
    for expired in [INITIAL_EVENTS, REMOVE_INSERT + REMOVE_INSERT] {
        assert!(matches!(
            DocumentRegistry::inspect_citizen_at(&backend, &reader, expired, &can),
            Err(CardPinError::CardSessionRevoked { .. })
        ));
    }
    let mut discovery = LocalDocumentReader::new(backend);
    let mut lookup = None;
    let registry = discovery
        .refresh_bundles_with_can(
            |_| true,
            |_, _| true,
            |requested| {
                lookup = Some(requested);
                None
            },
        )
        .expect("inventory");
    assert_eq!(lookup, Some(profile));
    assert!(registry.documents().is_empty());
    assert_eq!(registry.unresolved().len(), 1);
}
