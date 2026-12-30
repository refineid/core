// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CARD_A, FIRST, Inventory, SWAPPED, occupied, ready};
use crate::CardSessionTransport;
use crate::document::{
    Discovery, DocumentKind, LocalDocumentReader, TravelAccess, UnsealCredentialKind,
};
use refineid_apdu::{CardTransport, CommandApdu, CredentialCommand, TransportOutcome};
use refineid_atr::{Atr, AtrError, MINIMAL_DIRECT_ATR, fineid::FineidCardModel};
use refineid_emrtd::ParsedMrz;
use refineid_pcsc::DocumentSession;
use std::cell::{Cell, RefCell};

#[test]
fn only_the_first_unprotected_master_file_refusal_can_repeat() {
    use crate::document::citizen::select_for_discovery;
    use refineid_apdu::StatusWord::SecurityNotSatisfied;
    use refineid_pkcs15::Pkcs15Error;
    let refused = || Err::<(), Pkcs15Error<&str>>(Pkcs15Error::Status(SecurityNotSatisfied));
    let mut replies = [refused(), Ok(())].into_iter();
    assert!(select_for_discovery(|| replies.next().expect("two selections")).is_ok());
    let mut replies = [refused(), refused()].into_iter();
    assert!(select_for_discovery(|| replies.next().expect("no third selection")).is_err());
    let mut replies = [Err(Pkcs15Error::Transport("interrupted"))].into_iter();
    assert!(select_for_discovery(|| replies.next().expect("no transport retry")).is_err());
    let mut replies = [Ok::<_, Pkcs15Error<&str>>(())].into_iter();
    assert!(select_for_discovery(|| replies.next().expect("one selection")).is_ok());
}

#[test]
fn known_eids_have_distinct_contactless_routes() {
    for (model, expected) in [
        (
            FineidCardModel::ThalesMultiAppV5_0,
            DocumentKind::FinnishCitizenV40,
        ),
        (
            FineidCardModel::GemaltoMultiAppV4_2,
            DocumentKind::FinnishCitizenV31,
        ),
        (
            FineidCardModel::IdemiaCosmoX,
            DocumentKind::FinnishOrganizationV50,
        ),
    ] {
        let atrs = model.contact_atrs();
        assert!(!atrs.is_empty());
        for atr in atrs {
            assert_eq!(DocumentKind::from_atr(&atr), expected);
        }
    }
    for kind in [
        DocumentKind::FinnishCitizenV31,
        DocumentKind::FinnishCitizenV40,
        DocumentKind::FinnishOrganizationV50,
        DocumentKind::EstonianId2018,
        DocumentKind::EstonianId2025,
    ] {
        let caps = kind.capabilities();
        assert!(caps.can_authenticate() && caps.can_sign_documents() && caps.can_manage_pins());
        assert!(caps.authentication_key().is_none());
        let credential = if kind == DocumentKind::FinnishOrganizationV50 {
            UnsealCredentialKind::Organizational
        } else {
            UnsealCredentialKind::PersonalCan
        };
        assert_eq!(caps.unseal_credential(), Some(credential));
        let citizen = matches!(
            kind,
            DocumentKind::FinnishCitizenV31 | DocumentKind::FinnishCitizenV40
        );
        assert_eq!(
            caps.travel_access(),
            citizen.then_some(TravelAccess::NfcWithCan)
        );
    }
}

#[test]
fn unknown_and_travel_profiles_never_advertise_eid() {
    let atr = Atr::new(MINIMAL_DIRECT_ATR).expect("minimal ATR");
    let unknown = DocumentKind::from_atr(&atr);
    assert_eq!(unknown, DocumentKind::Unrecognized);
    assert_eq!(unknown.capabilities().travel_access(), None);
    assert_eq!(unknown.capabilities().unseal_credential(), None);
    for kind in [
        unknown,
        DocumentKind::IcaoPassport,
        DocumentKind::FinnishPassport,
    ] {
        let caps = kind.capabilities();
        assert!(!caps.can_authenticate());
        assert!(!caps.can_sign_documents());
        assert!(!caps.can_manage_pins());
        assert!(caps.authentication_key().is_none());
    }
}

#[test]
fn generic_passport_does_not_imply_can_or_include_td1_identity_cards() {
    // ICAO Doc 9303 Part 4 Appendix A, fictional issuing state UTO.
    const PASSPORT_LINE: &str = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
    const NUMBER_AND_NATIONALITY: &str = "L898902C36UTO";
    const PASSPORT_DOB_WITH_CHECK: &str = "7408122";
    const SEX: &str = "F";
    const EXPIRY_AND_OPTIONAL: &str = "1204159ZE184226B<<<<<10";
    let example = format!(
        "{PASSPORT_LINE}{NUMBER_AND_NATIONALITY}{PASSPORT_DOB_WITH_CHECK}{SEX}{EXPIRY_AND_OPTIONAL}"
    );
    let passport = ParsedMrz::parse_dg1_mrz(&example).expect("ICAO example");
    let kind = DocumentKind::from_mrz(&passport);
    assert_eq!(kind, DocumentKind::IcaoPassport);
    assert_eq!(
        kind.capabilities().travel_access(),
        Some(TravelAccess::NfcWithMrz)
    );
    assert_eq!(
        kind.capabilities().unseal_credential(),
        Some(UnsealCredentialKind::Mrz)
    );
    const ID_LINE: &str = "IDFIN1234567897<<<<<<<<<<<<<<<";
    const ID_DOB_WITH_CHECK: &str = "8507147";
    const ID_TRAILER: &str = "<3102282FIN<<<<<<<<<<<8MAEKI<<MATTI<JOHANNES<<<<<<<<<";
    let td1 = format!("{ID_LINE}{ID_DOB_WITH_CHECK}{ID_TRAILER}");
    let non_passport = example.replacen("P<", "I<", 1);
    let parsed = ParsedMrz::parse_dg1_mrz(&non_passport).expect("TD3 layout");
    assert_eq!(DocumentKind::from_mrz(&parsed), DocumentKind::Unrecognized);
    let identity = ParsedMrz::parse_dg1_mrz(&td1).expect("TD1");
    assert_eq!(
        DocumentKind::from_mrz(&identity),
        DocumentKind::Unrecognized
    );
}

struct Passport<'a>(&'a Cell<bool>);

impl CardTransport for Passport<'_> {
    type Error = &'static str;
    fn transmit(&mut self, _: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.0.set(true);
        Err("unexpected probe")
    }
    fn transmit_credential(
        &mut self,
        _: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.0.set(true);
        Err("unexpected credential")
    }
}

impl CardSessionTransport for Passport<'_> {
    fn atr(&self) -> Result<Atr, AtrError> {
        Ok(FineidCardModel::FinnishPassport
            .contactless_atrs()
            .pop()
            .expect("passport ATR"))
    }
    fn reset(&mut self) -> Result<(), Self::Error> {
        self.0.set(true);
        Err("unexpected reset")
    }
}

impl DocumentSession for Passport<'_> {
    type Channel<'a> = Passport<'a>;
    fn read_document<R>(self, _: impl FnOnce(Self::Channel<'_>) -> R) -> Result<R, Self::Error> {
        self.0.set(true);
        Err("unexpected transaction")
    }
}

#[test]
fn passport_discovery_never_probes_eid_or_survives_replacement() {
    let touched = Cell::new(false);
    assert!(
        Discovery::publication(Passport(&touched), |_| panic!(
            "passport must not request a card CAN"
        ))
        .is_none()
    );
    let mut reader =
        LocalDocumentReader::new(Inventory(RefCell::new(Some(vec![occupied("NFC", FIRST)]))));
    let registry = reader
        .refresh_observations(
            |_, _| Discovery::read(&mut Passport(&touched)),
            |_, _, _| None,
        )
        .expect("read");
    assert!(!touched.get());
    assert!(registry.documents().is_empty() && registry.unresolved().is_empty());
    assert_eq!(registry.passports().len(), 1);
    let source = &registry.passports()[0];
    let caps = source.capabilities();
    assert_eq!(caps.kind(), DocumentKind::FinnishPassport);
    assert_eq!(caps.travel_access(), Some(TravelAccess::NfcWithCan));
    assert_eq!(
        caps.unseal_credential(),
        Some(UnsealCredentialKind::PersonalCan)
    );
    let insertion = source.insertion().clone();
    assert!(registry.eligible_authentication(&insertion).is_none());
    assert!(registry.eligible_bundle(&insertion).is_none());
    *reader.backend.0.borrow_mut() = Some(vec![occupied("NFC", SWAPPED)]);
    let registry = reader
        .refresh_with(|_, _| Some(ready(CARD_A)))
        .expect("replacement");
    assert!(registry.passports().is_empty());
    assert!(registry.resolve(&insertion).is_none());
    assert_eq!(registry.documents().len(), 1);
}

#[test]
fn conflicting_profiles_cannot_share_a_leafs_capabilities() {
    let mut reader = LocalDocumentReader::new(Inventory(RefCell::new(Some(vec![
        occupied("A", FIRST),
        occupied("B", FIRST),
    ]))));
    let registry = reader
        .refresh_observations(
            |_, source| {
                let kind = if source.reader().as_str() == "A" {
                    DocumentKind::FinnishOrganizationV50
                } else {
                    DocumentKind::FinnishCitizenV40
                };
                Some(Discovery::Fineid(kind, ready(CARD_A)))
            },
            |_, _, _| None,
        )
        .expect("read");
    assert_eq!(registry.documents().len(), super::TWO);
    assert!(
        registry
            .documents()
            .iter()
            .all(|doc| doc.sources().len() == 1)
    );
}

#[test]
fn passport_read_that_races_a_swap_cannot_claim_the_new_insertion() {
    let mut reader =
        LocalDocumentReader::new(Inventory(RefCell::new(Some(vec![occupied("NFC", FIRST)]))));
    let registry = reader
        .refresh_observations(
            |backend, _| {
                *backend.0.borrow_mut() = Some(vec![occupied("NFC", SWAPPED)]);
                Some(Discovery::Passport)
            },
            |_, _, _| None,
        )
        .expect("inventory");
    assert!(registry.passports().is_empty());
    assert_eq!(registry.unresolved().len(), 1);
    let registry = reader
        .refresh_observations(|_, _| Some(Discovery::Passport), |_, _, _| None)
        .expect("second read");
    let slot = registry.passports()[0].insertion().reader().clone();
    reader.retire_slot(&slot);
    let registry = reader.refresh_with(|_, _| None).expect("retired");
    assert!(registry.passports().is_empty());
    assert_eq!(registry.unresolved().len(), 1);
}
