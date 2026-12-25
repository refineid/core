// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Arc, CKF_RW_SESSION, CKF_SERIAL_SESSION, CKS_RO_PUBLIC_SESSION, CKS_RO_USER_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS, CkSlotId, CountingProber, EmptyProber, FineidCardObservation,
    ModuleState, PAIR_ID_SIZE, PinBytes, ScriptedProber, ScriptedSource, SlotKind, SlotRecord,
    offer, offered_cert_der, remote_slot, replacement_cert_der, session_state, state_with_slots,
};

const SECOND_SLOT_ID: CkSlotId = 2;

#[test]
fn slot_ids_are_stable_and_ordered() {
    let state = state_with_slots(&["Reader A", "Reader B"]);
    assert_eq!(state.slot_ids(), vec![1, SECOND_SLOT_ID]);
    assert_eq!(
        state.slot(1).map(SlotRecord::display_name).as_deref(),
        Some("Reader A")
    );
    assert_eq!(
        state
            .slot(SECOND_SLOT_ID)
            .map(SlotRecord::display_name)
            .as_deref(),
        Some("Reader B")
    );
}

/// A reader name is a claim, not a proof: the USB device's driver
/// chose the string. Naming a reader after a pairing must not buy
/// the credential answers that only a host-admitted pairing may
/// give.
#[test]
fn a_local_reader_naming_itself_a_pairing_is_still_local() {
    let state = state_with_slots(&["rapp:0123456789abcdef"]);
    let kind = state.slot_kind(1).expect("slot 1 exists");
    assert!(!kind.is_remote());
    assert!(kind.local_reader().is_some());
    // Not logged in until a real C_Login VERIFYs PIN1 on the card.
    assert!(!state.is_logged_in(1));
}

/// A remote slot is logged in from `C_Login` until `C_Logout` or
/// the token's withdrawal, and only while its token is present.
#[test]
fn a_remote_slot_is_logged_in_only_between_login_and_logout() {
    let mut state = ModuleState::from_parts_for_test(
        vec![remote_slot(&"a5".repeat(PAIR_ID_SIZE))],
        SECOND_SLOT_ID,
    );
    assert!(state.slot_kind(1).is_some_and(SlotKind::is_remote));
    assert!(!state.is_logged_in(1));
    state.set_remote_logged_in(1, true);
    assert!(state.is_logged_in(1));
    state.logout(1);
    assert!(!state.is_logged_in(1));
    state.set_remote_logged_in(1, true);
    state.withdraw_token(1);
    assert!(!state.is_logged_in(1));
}

/// A remote slot's objects come from its offer alone; with none
/// cached there is no token, and no local reader path is tried.
#[test]
fn an_uncached_remote_slot_has_no_token() {
    let state = ModuleState::from_parts_for_test(
        vec![remote_slot(&"a5".repeat(PAIR_ID_SIZE))],
        SECOND_SLOT_ID,
    );
    assert!(matches!(
        state.ensure_token(1),
        Err(crate::ck::CKR_TOKEN_NOT_PRESENT)
    ));
}

#[test]
fn the_remote_slot_appears_with_the_offer_and_keeps_its_id_without_it() {
    let pair_hex = "a5".repeat(PAIR_ID_SIZE);
    let cert_der = offered_cert_der();
    let source = ScriptedSource::offering(Some(offer(&pair_hex, Some(&cert_der))));
    let mut state = ModuleState::from_parts_for_test(Vec::new(), 1);
    state.refresh_remote_slots_with(&source);
    assert_eq!(state.slot_ids(), vec![1]);
    assert!(state.slot(1).is_some_and(SlotRecord::card_present));
    assert_eq!(
        state.slot(1).map(SlotRecord::display_name).as_deref(),
        Some("RefineID Remote Alpha Phone")
    );
    assert_eq!(state.take_slot_event(), Some(1));

    source.set(None);
    state.refresh_remote_slots_with(&source);
    assert_eq!(state.slot_ids(), vec![1]);
    assert!(!state.slot(1).is_some_and(SlotRecord::card_present));
    assert_eq!(state.take_slot_event(), Some(1));
    assert!(matches!(
        state.ensure_token(1),
        Err(crate::ck::CKR_TOKEN_NOT_PRESENT)
    ));

    source.set(Some(offer(&pair_hex, Some(&cert_der))));
    state.refresh_remote_slots_with(&source);
    assert_eq!(state.slot_ids(), vec![1]);
    assert!(state.slot(1).is_some_and(SlotRecord::card_present));
}

#[test]
fn the_token_follows_the_certificate_the_offer_carries() {
    let pair_hex = "a5".repeat(PAIR_ID_SIZE);
    let offered_der = offered_cert_der();
    let replacement_der = replacement_cert_der();
    let source = ScriptedSource::offering(Some(offer(&pair_hex, None)));
    let mut state = ModuleState::from_parts_for_test(Vec::new(), 1);
    state.refresh_remote_slots_with(&source);
    assert_eq!(state.slot_ids(), vec![1]);
    assert!(!state.slot(1).is_some_and(SlotRecord::card_present));

    source.set(Some(offer(&pair_hex, Some(&offered_der))));
    state.refresh_remote_slots_with(&source);
    assert!(state.slot(1).is_some_and(SlotRecord::card_present));
    let objects = state.ensure_token(1).expect("token objects");
    assert_eq!(objects.auth_cert_der(), offered_der.as_slice());
    assert_eq!(objects.token_serial(), "REMOTE-a5a5a5a5");

    let first_handle = objects.handle(crate::token::ObjectKind::Certificate);
    assert_eq!(
        objects.kind_of(first_handle),
        Some(crate::token::ObjectKind::Certificate)
    );
    assert_eq!(state.take_slot_event(), Some(1));
    assert_eq!(state.take_slot_event(), None);
    state.set_remote_logged_in(1, true);

    source.set(Some(offer(&pair_hex, Some(&replacement_der))));
    state.refresh_remote_slots_with(&source);
    assert_eq!(state.slot_ids(), vec![1]);
    // The replacement is a withdrawal and a new token: the caller
    // is told once, and the login of the old token is over.
    assert_eq!(state.take_slot_event(), Some(1));
    assert_eq!(state.take_slot_event(), None);
    assert!(!state.is_logged_in(1));
    let objects = state.ensure_token(1).expect("token objects");
    assert_eq!(objects.auth_cert_der(), replacement_der.as_slice());
    assert_eq!(objects.token_serial(), "REMOTE-a5a5a5a5");
    // The replaced token's handles name nothing on the new one.
    assert_eq!(objects.kind_of(first_handle), None);
    assert!(objects.handle(crate::token::ObjectKind::Certificate) != first_handle);

    source.set(Some(offer(&pair_hex, None)));
    state.refresh_remote_slots_with(&source);
    assert!(!state.slot(1).is_some_and(SlotRecord::card_present));
}

/// A token raised again after it was withdrawn is a new token:
/// its objects take new handles and the old handles name nothing.
#[test]
fn a_token_raised_again_takes_new_handles() {
    let pair_hex = "a5".repeat(PAIR_ID_SIZE);
    let cert_der = offered_cert_der();
    let source = ScriptedSource::offering(Some(offer(&pair_hex, Some(&cert_der))));
    let mut state = ModuleState::from_parts_for_test(Vec::new(), 1);
    state.refresh_remote_slots_with(&source);
    let first = state.ensure_token(1).expect("token objects");
    let old_handle = first.handle(crate::token::ObjectKind::PrivateKey);

    source.set(None);
    state.refresh_remote_slots_with(&source);
    source.set(Some(offer(&pair_hex, Some(&cert_der))));
    state.refresh_remote_slots_with(&source);
    let second = state.ensure_token(1).expect("token objects");
    assert_eq!(second.kind_of(old_handle), None);
    assert!(second.handle(crate::token::ObjectKind::PrivateKey) != old_handle);
    assert_eq!(
        second.kind_of(second.handle(crate::token::ObjectKind::PrivateKey)),
        Some(crate::token::ObjectKind::PrivateKey)
    );
}

#[test]
fn a_second_pairing_gets_its_own_slot_and_the_first_loses_its_token() {
    let first = "a5".repeat(PAIR_ID_SIZE);
    let second = "5a".repeat(PAIR_ID_SIZE);
    let cert_der = offered_cert_der();
    let source = ScriptedSource::offering(Some(offer(&first, Some(&cert_der))));
    let mut state = ModuleState::from_parts_for_test(Vec::new(), 1);
    state.refresh_remote_slots_with(&source);
    source.set(Some(offer(&second, Some(&cert_der))));
    state.refresh_remote_slots_with(&source);
    assert_eq!(state.slot_ids(), vec![1, SECOND_SLOT_ID]);
    assert!(!state.slot(1).is_some_and(SlotRecord::card_present));
    assert!(
        state
            .slot(SECOND_SLOT_ID)
            .is_some_and(SlotRecord::card_present)
    );
}

/// Reading the token's objects and attributes is served from the
/// cache the refresh filled; the source is not consulted again
/// and never asked to sign.
#[test]
fn attribute_reads_never_call_the_source() {
    let pair_hex = "a5".repeat(PAIR_ID_SIZE);
    let cert_der = offered_cert_der();
    let source = ScriptedSource::offering(Some(offer(&pair_hex, Some(&cert_der))));
    let mut state = ModuleState::from_parts_for_test(Vec::new(), 1);
    state.refresh_remote_slots_with(&source);
    assert_eq!(source.offered_calls(), 1);
    let objects = state.ensure_token(1).expect("token objects");
    for kind in [
        crate::token::ObjectKind::Certificate,
        crate::token::ObjectKind::PublicKey,
        crate::token::ObjectKind::PrivateKey,
    ] {
        assert!(objects.attribute(kind, crate::ck::CKA_ID).is_some());
        assert!(objects.attribute(kind, crate::ck::CKA_LABEL).is_some());
    }
    assert!(
        objects
            .attribute(crate::token::ObjectKind::Certificate, crate::ck::CKA_VALUE)
            .is_some()
    );
    let _ = state.ensure_token(1).expect("token objects again");
    state.set_remote_logged_in(1, true);
    assert!(state.is_logged_in(1));
    assert_eq!(source.offered_calls(), 1);
    assert_eq!(source.sign_calls(), 0);
}

/// A local reader and a paired phone must never share
/// process-lifetime PIN-rejection memory, or a rejected PIN on one
/// device would throttle the other.
#[test]
fn local_and_remote_slots_get_separate_pin_caches() {
    const PAIR_ID_HEX: &str = "0123456789abcdef0123456789abcdef";
    let mut local = state_with_slots(&[PAIR_ID_HEX]);
    let local_cache = local.pin_cache(1).expect("local cache");
    let mut remote =
        ModuleState::from_parts_for_test(vec![remote_slot(PAIR_ID_HEX)], SECOND_SLOT_ID);
    let remote_cache = remote.pin_cache(1).expect("remote cache");
    assert!(!Arc::ptr_eq(&local_cache, &remote_cache));
}

#[test]
fn sessions_open_and_close() {
    let mut state = state_with_slots(&["Reader A"]);
    let handle = state.open_session(1, CKF_SERIAL_SESSION);
    assert_eq!(state.session_count(), 1);
    assert!(state.session(handle).is_some());
    assert!(state.close_session(handle));
    assert_eq!(state.session_count(), 0);
    assert!(!state.close_session(handle));
}

#[test]
fn session_state_mapping() {
    assert_eq!(
        session_state(CKF_SERIAL_SESSION, false),
        CKS_RO_PUBLIC_SESSION
    );
    assert_eq!(
        session_state(CKF_SERIAL_SESSION, true),
        CKS_RO_USER_FUNCTIONS
    );
    assert_eq!(
        session_state(CKF_SERIAL_SESSION | CKF_RW_SESSION, true),
        CKS_RW_USER_FUNCTIONS
    );
}

#[test]
fn temporary_reader_contention_is_not_a_card_state_change() {
    assert!(FineidCardObservation::TemporarilyUnavailable.preserves_last_known_state());
    assert!(!FineidCardObservation::Absent.preserves_last_known_state());
    assert!(!FineidCardObservation::Present.preserves_last_known_state());
}

/// A card that left the reader and came back between two refreshes
/// takes the held PIN1 with it, as a removal does; a reader whose
/// count stands still keeps it.
#[test]
fn a_card_that_left_between_refreshes_takes_the_held_pin1() {
    const READER: &str = "Returning Card Reader";
    /// The count when the PIN1 was entered.
    const EVENTS_AT_LOGIN: u32 = 4;
    /// One removal and one insertion later.
    const EVENTS_AFTER_RETURN: u32 = 6;
    const DECIMAL_DIGIT_RADIX: u8 = 10;
    let mut digits = vec![0_u8; PinBytes::MAX_LENGTH];
    getrandom::fill(&mut digits).expect("operating system random source is available");
    for digit in &mut digits {
        *digit = b'0' + (*digit % DECIMAL_DIGIT_RADIX);
    }
    let pin = PinBytes::new(digits).expect("random digits satisfy the PIN policy");
    let at_login = CountingProber {
        reader: READER,
        card_events: EVENTS_AT_LOGIN,
        observation: FineidCardObservation::Present,
        certificate: None,
    };
    let mut state = state_with_slots(&[READER]);
    state
        .refresh_slots_with(&at_login)
        .expect("refresh succeeds");
    state
        .pin_cache(1)
        .expect("cache created")
        .lock()
        .expect("cache lock")
        .store_pin1(
            refineid_pkcs15::ChipSerial::new("CARD-RETURNING".to_owned()),
            EVENTS_AT_LOGIN,
            refineid_auth::PinReferenceScheme::Citizen,
            pin,
        )
        .expect("a fresh PIN1 is not a rejected one");
    state
        .refresh_slots_with(&at_login)
        .expect("refresh succeeds");
    assert!(state.is_logged_in(1));
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    let mut busy = CountingProber {
        observation: FineidCardObservation::TemporarilyUnavailable,
        ..at_login
    };
    assert_eq!(state.take_slot_event(), Some(1));
    state
        .refresh_slots_with(&busy)
        .expect("busy, same insertion");
    assert!(state.session(session).is_some());
    assert!(state.is_logged_in(1));
    assert_eq!(state.take_slot_event(), None);
    busy.card_events = EVENTS_AFTER_RETURN;
    state.refresh_slots_with(&busy).expect("busy replacement");
    assert!(state.session(session).is_none());
    assert_eq!(state.take_slot_event(), Some(1));
    assert_eq!(state.take_slot_event(), None);
    assert!(!state.is_logged_in(1));
    assert!(!state.slot(1).is_some_and(SlotRecord::card_present));
    busy.observation = FineidCardObservation::Present;
    state
        .refresh_slots_with(&busy)
        .expect("unproven replacement");
    assert!(!state.slot(1).is_some_and(SlotRecord::card_present));
}

#[test]
fn proven_swap_reuses_the_slot_but_never_sessions_or_object_handles() {
    const AFTER_SWAP: u32 = 2;
    let mut prober = CountingProber {
        reader: "Occupied Reader",
        card_events: 0,
        observation: FineidCardObservation::Present,
        certificate: Some(offered_cert_der()),
    };
    let mut state = state_with_slots(&[]);
    state.refresh_slots_with(&prober).expect("first admission");
    assert_eq!(state.take_slot_event(), Some(1));
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    let handle = state
        .ensure_token(1)
        .expect("first token")
        .handle(crate::token::ObjectKind::Certificate);
    prober.card_events = AFTER_SWAP;
    let replacement = replacement_cert_der();
    prober.certificate = Some(replacement.clone());
    state.refresh_slots_with(&prober).expect("replacement");
    assert_eq!(state.slot_ids(), vec![1]);
    assert!(state.session(session).is_none());
    assert_eq!(state.take_slot_event(), Some(1));
    let objects = state.ensure_token(1).expect("replacement token");
    assert_eq!(objects.auth_cert_der(), replacement);
    assert_eq!(objects.kind_of(handle), None);
    state.refresh_slots_with(&prober).expect("same insertion");
    assert_eq!(state.take_slot_event(), None);
}

#[test]
fn losing_the_inventory_ends_local_sessions_without_reusing_their_selection() {
    let mut state = state_with_slots(&["Lost Reader"]);
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    let failure = EmptyProber(Err(crate::ck::CKR_DEVICE_ERROR));
    assert!(state.refresh_slots_with(&failure).is_err());
    assert!(state.session(session).is_none());
    assert!(!state.slot(1).is_some_and(SlotRecord::card_present));
}

#[test]
fn a_vanished_reader_withdraws_its_slot_and_clears_pin1() {
    const READER: &str = "Unplugged Reader";
    const EVENTS_AT_LOGIN: u32 = 2;
    const DECIMAL_DIGIT_RADIX: u8 = 10;

    let mut digits = vec![0_u8; PinBytes::MAX_LENGTH];
    getrandom::fill(&mut digits).expect("operating system random source is available");
    for digit in &mut digits {
        *digit = b'0' + (*digit % DECIMAL_DIGIT_RADIX);
    }
    let pin = PinBytes::new(digits).expect("random digits satisfy the PIN policy");
    let prober = CountingProber {
        reader: READER,
        card_events: EVENTS_AT_LOGIN,
        observation: FineidCardObservation::Present,
        certificate: None,
    };
    let mut state = state_with_slots(&[READER]);
    state
        .refresh_slots_with(&prober)
        .expect("initial refresh succeeds");
    state
        .pin_cache(1)
        .expect("cache created")
        .lock()
        .expect("cache lock")
        .store_pin1(
            refineid_pkcs15::ChipSerial::new("CARD-UNPLUGGED".to_owned()),
            EVENTS_AT_LOGIN,
            refineid_auth::PinReferenceScheme::Citizen,
            pin,
        )
        .expect("store pin1");
    assert!(state.is_logged_in(1));
    assert!(state.slot(1).is_some_and(SlotRecord::card_present));

    state
        .refresh_slots_with(&EmptyProber(Ok(())))
        .expect("refresh after unplug succeeds");
    assert!(!state.is_logged_in(1));
    assert!(!state.slot(1).is_some_and(SlotRecord::card_present));
    assert_eq!(
        state.ensure_token(1).err(),
        Some(crate::ck::CKR_TOKEN_NOT_PRESENT)
    );
}

/// A card that refuses the PKCS#15 AID SELECT (a `YubiKey` in
/// CCID mode, any non-FINEID smartcard) must never surface as
/// a slot to NSS.
#[test]
fn select_refusing_card_yields_no_slot() {
    let mut state = ModuleState::from_parts_for_test(Vec::new(), 1);
    state
        .refresh_slots_with(&ScriptedProber {
            observation: FineidCardObservation::Absent,
            objects_ok: false,
        })
        .expect("refresh succeeds");
    assert!(state.slot_ids().is_empty());
}

/// A card that answers the AID SELECT but cannot yield a
/// parseable FINEID authentication certificate must not
/// surface as a slot either -- answering the SELECT is not
/// proof of FINEID.
#[test]
fn aid_answering_cert_failing_card_yields_no_slot() {
    let mut state = ModuleState::from_parts_for_test(Vec::new(), 1);
    state
        .refresh_slots_with(&ScriptedProber {
            observation: FineidCardObservation::Present,
            objects_ok: false,
        })
        .expect("refresh succeeds");
    assert!(state.slot_ids().is_empty());
}

/// Slot events are reported exactly once per presence change:
/// first sighting counts, a steady state does not, a removal
/// (card stops answering the AID probe) does.
#[test]
fn slot_events_report_each_presence_change_once() {
    let mut state = state_with_slots(&["Scripted Reader"]);
    // First sighting of the pre-existing present slot.
    assert_eq!(state.take_slot_event(), Some(1));
    // Steady state: no further event.
    assert_eq!(state.take_slot_event(), None);
    // The card stops answering the AID probe -> removal event.
    state
        .refresh_slots_with(&ScriptedProber {
            observation: FineidCardObservation::Absent,
            objects_ok: false,
        })
        .expect("refresh succeeds");
    assert_eq!(state.take_slot_event(), Some(1));
    assert_eq!(state.take_slot_event(), None);
}

#[test]
fn an_uncached_local_slot_cannot_bypass_insertion_admission() {
    let state = ModuleState::from_parts_for_test(
        vec![SlotRecord::local_for_test(1, "Reader A")],
        SECOND_SLOT_ID,
    );
    assert!(matches!(
        state.ensure_token(1),
        Err(crate::ck::CKR_TOKEN_NOT_PRESENT)
    ));
}
