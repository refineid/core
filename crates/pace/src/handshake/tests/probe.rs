// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{access, counter, expected_mse_wire, p256_only_access, response};
use super::{
    CardAccess, CardTransport, CommandApdu, CredentialCommand, PACE_ECDH_GM_AES_256_OID,
    PACE_INFO_VERSION, PaceDomain, PaceError, PaceInfo, PinRetries, PinStatus, StatusWord,
    TransportOutcome, card_access_file, citizen_card_access, organizational_card_access, pace_info,
};
use crate::can::{Can, CanCardType, UnvalidatedCan};
use crate::card_access::PACE_ECDH_IM_AES_256_OID;
use crate::handshake::{
    OrganizationalPasswordSlot, classify_contactless_card, probe_organizational_password_status,
};

/// Test-local expected CAN reference (BSI TR-03110-3 section B.14.1).
const EXPECTED_REF_CAN: u8 = 0x02;
/// Test-local expected organizational PIN 1 reference (FINEID S4-2 v4.0 section 4.2).
const EXPECTED_REF_ORG_PIN1: u8 = 0x03;
/// Test-local expected organizational PIN 2 reference (FINEID S4-2 v4.0 section 4.2).
const EXPECTED_REF_ORG_PIN2: u8 = 0x04;
/// Test-local expected organizational PUK reference (FINEID S4-2 v4.0 section 4.3).
const EXPECTED_REF_ORG_PUK: u8 = 0x12;

/// Expected initial tries reported for `9000` (FINEID S4-2 v4.0 section 4.3).
const EXPECTED_INITIAL_TRIES: u8 = 5;
/// First retry count above FINEID S4-2's initial allowance (must be rejected).
const TRIES_ABOVE_INITIAL: u8 = 6;
/// Maximum four-bit `63Cx` nibble (15, above FINEID S4-2's initial allowance).
const TRIES_MAX_NIBBLE: u8 = 15;
/// Lowered retry count fixture (BSI TR-03110-3 section B.14.1).
const TRIES_REMAINING_FOUR: u8 = 4;
/// Suspended / last-try count fixture (BSI TR-03110-3 section B.14.1).
const TRIES_REMAINING_ONE: u8 = 1;
/// Exhausted counter fixture (`63C0`).
const TRIES_EXHAUSTED: u8 = 0;

/// Password deactivated (`6283`, BSI TR-03110-3 section B.14.1).
const SW_DEACTIVATED: StatusWord = StatusWord::Other(0x6283);
/// Conditions of use not satisfied (`6985`, ISO/IEC 7816-4 table 6).
const SW_CONDITIONS_NOT_SATISFIED: StatusWord = StatusWord::Other(0x6985);
/// Unexpected non-empty body byte for `MSE:Set AT` body-rejection tests.
const UNEXPECTED_BODY_BYTE: u8 = 0x5A;
/// Synthetic six-digit CAN fixture for custody-type integration tests.
const SYNTHETIC_CAN: &str = "123456";

struct ProbeCard {
    suite: PaceInfo,
    can_status: StatusWord,
    pin1_status: StatusWord,
    pin2_status: StatusWord,
    puk_status: StatusWord,
    body: Vec<u8>,
    probed_refs: Vec<u8>,
}

impl ProbeCard {
    fn new(
        suite: PaceInfo,
        can_status: StatusWord,
        pin1_status: StatusWord,
        puk_status: StatusWord,
    ) -> Self {
        Self {
            suite,
            can_status,
            pin1_status,
            pin2_status: StatusWord::Success,
            puk_status,
            body: Vec::new(),
            probed_refs: Vec::new(),
        }
    }
}

impl CardTransport for ProbeCard {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let candidates = [
            (EXPECTED_REF_CAN, self.can_status),
            (EXPECTED_REF_ORG_PIN1, self.pin1_status),
            (EXPECTED_REF_ORG_PIN2, self.pin2_status),
            (EXPECTED_REF_ORG_PUK, self.puk_status),
        ];
        for (reference, status) in candidates {
            if command.as_bytes() == expected_mse_wire(self.suite, reference).as_slice() {
                self.probed_refs.push(reference);
                return Ok(TransportOutcome::Response(response(
                    self.body.clone(),
                    status,
                )));
            }
        }
        Err("unexpected command sent to ProbeCard".to_owned())
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("counter-safe probes must never transmit credentials".to_owned())
    }
}

fn nist_p384_access() -> CardAccess {
    access(organizational_card_access())
}

fn mixed_access() -> CardAccess {
    access(card_access_file(&[
        pace_info(
            &PACE_ECDH_GM_AES_256_OID,
            PACE_INFO_VERSION,
            Some(PaceDomain::NistP384.parameter_id()),
        ),
        pace_info(
            &PACE_ECDH_GM_AES_256_OID,
            PACE_INFO_VERSION,
            Some(PaceDomain::BrainpoolP384r1.parameter_id()),
        ),
    ]))
}

fn integrated_only_access() -> CardAccess {
    access(card_access_file(&[pace_info(
        &PACE_ECDH_IM_AES_256_OID,
        PACE_INFO_VERSION,
        Some(PaceDomain::NistP384.parameter_id()),
    )]))
}

#[test]
fn brainpool_only_card_classifies_as_personal_without_probes() {
    let card_access = access(citizen_card_access());
    let suite = card_access.generic_mapping_suite().expect("suite");
    let mut card = ProbeCard::new(
        suite,
        StatusWord::ReferenceDataNotFound,
        StatusWord::ReferenceDataNotFound,
        StatusWord::ReferenceDataNotFound,
    );
    let kind = classify_contactless_card(&mut card, &card_access).expect("classifies");
    assert_eq!(kind, Some(CanCardType::Personal));
    assert!(card.probed_refs.is_empty());

    let can = Can::reconstruct(UnvalidatedCan::from_owned_text(SYNTHETIC_CAN.to_owned()))
        .expect("valid CAN");
    assert!(
        can.classify_for_storage(kind.expect("kind")).is_some(),
        "Personal card CAN is storable"
    );
}

#[test]
fn cosmo_x_accepting_can_still_classifies_as_organisation_without_probing_can() {
    let card_access = nist_p384_access();
    let suite = card_access.generic_mapping_suite().expect("suite");
    let mut card = ProbeCard::new(
        suite,
        StatusWord::Success,
        StatusWord::Success,
        StatusWord::Success,
    );
    let kind = classify_contactless_card(&mut card, &card_access).expect("classifies");
    assert_eq!(kind, Some(CanCardType::Organisation));
    assert_eq!(
        card.probed_refs,
        vec![EXPECTED_REF_ORG_PIN1, EXPECTED_REF_ORG_PUK]
    );

    let can = Can::reconstruct(UnvalidatedCan::from_owned_text(SYNTHETIC_CAN.to_owned()))
        .expect("valid CAN");
    assert!(
        can.classify_for_storage(kind.expect("kind")).is_none(),
        "Organisation card password is never storable as a CAN"
    );
}

#[test]
fn recognized_org_pin1_and_puk_states_classify_as_organisation() {
    let card_access = nist_p384_access();
    let suite = card_access.generic_mapping_suite().expect("suite");
    for pin1_status in [
        StatusWord::Success,
        counter(EXPECTED_INITIAL_TRIES),
        counter(TRIES_REMAINING_ONE),
        counter(TRIES_EXHAUSTED),
        SW_DEACTIVATED,
        StatusWord::AuthenticationBlocked,
        StatusWord::ReferenceDataInvalidated,
    ] {
        for puk_status in [
            StatusWord::Success,
            counter(EXPECTED_INITIAL_TRIES),
            counter(TRIES_REMAINING_FOUR),
            counter(TRIES_EXHAUSTED),
            StatusWord::AuthenticationBlocked,
        ] {
            let mut card = ProbeCard::new(suite, StatusWord::Success, pin1_status, puk_status);
            assert_eq!(
                classify_contactless_card(&mut card, &card_access).expect("classifies"),
                Some(CanCardType::Organisation)
            );
            assert_eq!(
                card.probed_refs,
                vec![EXPECTED_REF_ORG_PIN1, EXPECTED_REF_ORG_PUK]
            );
        }
    }
}

#[test]
fn nist_only_personal_can_card_falls_through_after_6a88() {
    for card_access in [nist_p384_access(), p256_only_access()] {
        let suite = card_access.generic_mapping_suite().expect("suite");
        let mut no_org_pin1 = ProbeCard::new(
            suite,
            StatusWord::Success,
            StatusWord::ReferenceDataNotFound,
            StatusWord::ReferenceDataNotFound,
        );
        assert_eq!(
            classify_contactless_card(&mut no_org_pin1, &card_access).expect("classifies"),
            Some(CanCardType::Personal)
        );
        assert_eq!(
            no_org_pin1.probed_refs,
            vec![EXPECTED_REF_ORG_PIN1, EXPECTED_REF_CAN]
        );

        let mut generic_tr03110_with_can = ProbeCard::new(
            suite,
            StatusWord::Success,
            StatusWord::Success,
            StatusWord::ReferenceDataNotFound,
        );
        assert_eq!(
            classify_contactless_card(&mut generic_tr03110_with_can, &card_access)
                .expect("classifies"),
            Some(CanCardType::Personal)
        );
        assert_eq!(
            generic_tr03110_with_can.probed_refs,
            vec![
                EXPECTED_REF_ORG_PIN1,
                EXPECTED_REF_ORG_PUK,
                EXPECTED_REF_CAN,
            ]
        );
    }
}

#[test]
fn non_6a88_org_refusal_stops_before_can_probe() {
    let card_access = nist_p384_access();
    let suite = card_access.generic_mapping_suite().expect("suite");
    for refusal in [
        StatusWord::SecurityNotSatisfied,
        SW_CONDITIONS_NOT_SATISFIED,
        StatusWord::SmDataObjectsIncorrect,
    ] {
        let mut card = ProbeCard::new(suite, StatusWord::Success, refusal, StatusWord::Success);
        assert_eq!(
            classify_contactless_card(&mut card, &card_access).expect("classifies"),
            None
        );
        assert_eq!(card.probed_refs, vec![EXPECTED_REF_ORG_PIN1]);
    }
    for puk_refusal in [StatusWord::ReferenceDataInvalidated, SW_DEACTIVATED] {
        let mut card = ProbeCard::new(suite, StatusWord::Success, StatusWord::Success, puk_refusal);
        assert_eq!(
            classify_contactless_card(&mut card, &card_access).expect("classifies"),
            None
        );
        assert_eq!(
            card.probed_refs,
            vec![EXPECTED_REF_ORG_PIN1, EXPECTED_REF_ORG_PUK]
        );
    }
}

#[test]
fn impossible_organizational_retry_counts_are_rejected() {
    let card_access = nist_p384_access();
    let suite = card_access.generic_mapping_suite().expect("suite");
    for impossible in [counter(TRIES_ABOVE_INITIAL), counter(TRIES_MAX_NIBBLE)] {
        let mut bad_pin1 =
            ProbeCard::new(suite, StatusWord::Success, impossible, StatusWord::Success);
        assert_eq!(
            classify_contactless_card(&mut bad_pin1, &card_access).expect("classifies"),
            None
        );
        assert_eq!(
            bad_pin1.probed_refs,
            vec![EXPECTED_REF_ORG_PIN1],
            "out-of-range PIN 1 count must not fall through to PUK or CAN"
        );

        let mut bad_puk =
            ProbeCard::new(suite, StatusWord::Success, StatusWord::Success, impossible);
        assert_eq!(
            classify_contactless_card(&mut bad_puk, &card_access).expect("classifies"),
            None
        );
        assert_eq!(
            bad_puk.probed_refs,
            vec![EXPECTED_REF_ORG_PIN1, EXPECTED_REF_ORG_PUK],
            "out-of-range PUK count must not fall through to CAN"
        );

        for slot in [
            OrganizationalPasswordSlot::Pin1,
            OrganizationalPasswordSlot::Pin2,
            OrganizationalPasswordSlot::Puk,
        ] {
            let mut probe = ProbeCard::new(
                suite,
                StatusWord::ReferenceDataNotFound,
                impossible,
                impossible,
            );
            probe.pin2_status = impossible;
            assert!(matches!(
                probe_organizational_password_status(&mut probe, &card_access, slot),
                Err(PaceError::UnexpectedResponse("MSE:Set AT"))
            ));
        }
    }
}

#[test]
fn mixed_and_unsupported_card_access_files_classify_strictly() {
    let mixed = mixed_access();
    let suite = mixed.generic_mapping_suite().expect("suite");
    // A mixed Brainpool + NIST card that answers organizational PIN 1 + PUK
    // classifies as Organisation even when it also answers 9000 to CAN.
    let mut mixed_org = ProbeCard::new(
        suite,
        StatusWord::Success,
        StatusWord::Success,
        StatusWord::Success,
    );
    assert_eq!(
        classify_contactless_card(&mut mixed_org, &mixed).expect("classifies"),
        Some(CanCardType::Organisation)
    );
    assert_eq!(
        mixed_org.probed_refs,
        vec![EXPECTED_REF_ORG_PIN1, EXPECTED_REF_ORG_PUK]
    );

    // A mixed Brainpool + NIST personal card rejects organizational PIN 1 with
    // ReferenceDataNotFound and falls through to CAN.
    let mut mixed_personal = ProbeCard::new(
        suite,
        StatusWord::Success,
        StatusWord::ReferenceDataNotFound,
        StatusWord::ReferenceDataNotFound,
    );
    assert_eq!(
        classify_contactless_card(&mut mixed_personal, &mixed).expect("classifies"),
        Some(CanCardType::Personal)
    );
    assert_eq!(
        mixed_personal.probed_refs,
        vec![EXPECTED_REF_ORG_PIN1, EXPECTED_REF_CAN]
    );

    let mut mixed_rejected = ProbeCard::new(
        suite,
        StatusWord::ReferenceDataNotFound,
        StatusWord::ReferenceDataNotFound,
        StatusWord::ReferenceDataNotFound,
    );
    assert_eq!(
        classify_contactless_card(&mut mixed_rejected, &mixed).expect("classifies"),
        None
    );
    assert_eq!(
        mixed_rejected.probed_refs,
        vec![EXPECTED_REF_ORG_PIN1, EXPECTED_REF_CAN]
    );

    let integrated = integrated_only_access();
    let mut unused = ProbeCard::new(
        suite,
        StatusWord::Success,
        StatusWord::Success,
        StatusWord::Success,
    );
    assert_eq!(
        classify_contactless_card(&mut unused, &integrated).expect("classifies"),
        None
    );
    assert!(unused.probed_refs.is_empty());
}

#[test]
fn non_empty_mse_response_body_is_rejected() {
    let card_access = nist_p384_access();
    let suite = card_access.generic_mapping_suite().expect("suite");
    let mut card = ProbeCard::new(
        suite,
        StatusWord::Success,
        StatusWord::Success,
        StatusWord::Success,
    );
    card.body = vec![UNEXPECTED_BODY_BYTE];
    assert!(matches!(
        classify_contactless_card(&mut card, &card_access),
        Err(PaceError::UnexpectedResponse("MSE:Set AT"))
    ));
    assert!(matches!(
        probe_organizational_password_status(
            &mut card,
            &card_access,
            OrganizationalPasswordSlot::Pin1
        ),
        Err(PaceError::UnexpectedResponse("MSE:Set AT"))
    ));
}

#[test]
fn probe_organizational_password_status_maps_all_slots_and_states() {
    let card_access = nist_p384_access();
    let suite = card_access.generic_mapping_suite().expect("suite");
    let full = PinStatus::Remaining(
        PinRetries::from_nibble(EXPECTED_INITIAL_TRIES).expect("initial retry count"),
    );
    let four = PinStatus::Remaining(
        PinRetries::from_nibble(TRIES_REMAINING_FOUR).expect("lowered retry count"),
    );

    for (slot, expected_ref) in [
        (OrganizationalPasswordSlot::Pin1, EXPECTED_REF_ORG_PIN1),
        (OrganizationalPasswordSlot::Pin2, EXPECTED_REF_ORG_PIN2),
        (OrganizationalPasswordSlot::Puk, EXPECTED_REF_ORG_PUK),
    ] {
        for (sw, expected) in [
            (StatusWord::Success, full),
            (counter(TRIES_REMAINING_FOUR), four),
            (counter(TRIES_EXHAUSTED), PinStatus::Locked),
            (StatusWord::AuthenticationBlocked, PinStatus::Locked),
            (StatusWord::ReferenceDataInvalidated, PinStatus::Locked),
            (SW_DEACTIVATED, PinStatus::Other(SW_DEACTIVATED)),
        ] {
            let mut card = ProbeCard::new(suite, StatusWord::ReferenceDataNotFound, sw, sw);
            card.pin2_status = sw;
            let status = probe_organizational_password_status(&mut card, &card_access, slot)
                .expect("probes");
            assert_eq!(status, expected);
            assert_eq!(card.probed_refs, vec![expected_ref]);
        }
    }

    let integrated = integrated_only_access();
    let mut card = ProbeCard::new(
        suite,
        StatusWord::Success,
        StatusWord::Success,
        StatusWord::Success,
    );
    assert!(matches!(
        probe_organizational_password_status(
            &mut card,
            &integrated,
            OrganizationalPasswordSlot::Pin1
        ),
        Err(PaceError::NoSupportedSuite)
    ));
    assert!(card.probed_refs.is_empty());
}
