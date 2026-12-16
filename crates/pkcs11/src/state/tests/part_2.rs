// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CKF_SERIAL_SESSION, FineidCardObservation, PinBytes, STEADY_READER_EVENTS,
    ScriptedProbeTransport, ScriptedProber, SlotRecord, probe_reply, state_with_slots,
};

/// Reader contention while a slot's card was present must
/// preserve the slot's last known state, not evict it.
#[test]
fn contention_preserves_existing_slot_presence() {
    let mut state = state_with_slots(&["Scripted Reader"]);
    state
        .refresh_slots_with(&ScriptedProber {
            observation: FineidCardObservation::TemporarilyUnavailable,
            objects_ok: false,
        })
        .expect("refresh succeeds");
    assert!(state.slot(1).is_some_and(SlotRecord::card_present));
}

#[test]
fn rejected_pin_survives_logout_and_session_close() {
    let mut state = state_with_slots(&["Reader A"]);
    let handle = state.open_session(1, CKF_SERIAL_SESSION);
    const REJECTED_PIN1_DIGITS: [u8; PinBytes::MIN_LENGTH] = *b"1234";
    let stored = PinBytes::try_from(REJECTED_PIN1_DIGITS).expect("valid PIN1");
    let pin = PinBytes::try_from(REJECTED_PIN1_DIGITS).expect("valid PIN1");
    let serial = refineid_pkcs15::ChipSerial::new("CARD-A".to_owned());
    let cache = state.pin_cache(1).expect("cache created");
    {
        let mut cache = cache.lock().expect("cache lock");
        cache
            .store_pin1(
                serial.clone(),
                STEADY_READER_EVENTS,
                refineid_auth::PinReferenceScheme::Citizen,
                stored,
            )
            .expect("a fresh PIN1 is not a rejected one");
        cache.record_rejected(&serial, &pin);
    }
    state.logout(1);
    assert!(state.close_session(handle));
    assert!(cache.lock().expect("cache lock").is_rejected(&serial, &pin));
}

/// A PIN1 out on an in-flight signature is the slot's login, and a
/// logout reaches it: the card's answer to that signature cannot
/// bring it back.
#[test]
fn logout_destroys_a_pin1_out_on_a_checkout() {
    /// Retry count of a pristine FINEID PIN.
    const RETRIES_PRISTINE: u8 = 5;
    const DECIMAL_DIGIT_RADIX: u8 = 10;
    let mut digits = vec![0_u8; PinBytes::MAX_LENGTH];
    getrandom::fill(&mut digits).expect("operating system random source is available");
    for digit in &mut digits {
        *digit = b'0' + (*digit % DECIMAL_DIGIT_RADIX);
    }
    let pin = PinBytes::new(digits).expect("random digits satisfy the PIN policy");
    let pristine = refineid_auth::PinStatus::Remaining(
        refineid_apdu::PinRetries::from_nibble(RETRIES_PRISTINE)
            .expect("test retry count fits the status-word nibble"),
    );
    let serial = refineid_pkcs15::ChipSerial::new("CARD-LOGOUT".to_owned());
    let mut state = state_with_slots(&["Logout During Checkout Reader"]);
    let cache = state.pin_cache(1).expect("cache created");
    let checkout = {
        let mut cache = cache.lock().expect("cache lock");
        cache
            .store_pin1(
                serial.clone(),
                STEADY_READER_EVENTS,
                refineid_auth::PinReferenceScheme::Citizen,
                pin,
            )
            .expect("a fresh PIN1 is not a rejected one");
        cache
            .checkout_pin1(
                &serial,
                STEADY_READER_EVENTS,
                refineid_auth::PinReferenceScheme::Citizen,
                pristine,
            )
            .expect("the held value is checked out")
    };
    assert!(state.is_logged_in(1));
    state.logout(1);
    assert!(!state.is_logged_in(1));
    let accepted: Result<refineid_auth::VerifyOutcome, refineid_auth::AuthError<String>> =
        Ok(refineid_auth::VerifyOutcome::Ok);
    let accepted = checkout
        .settle_verify(&mut cache.lock().expect("cache lock"), &accepted)
        .expect("an accepted VERIFY leads to the operation");
    accepted.settle_operation::<String>(&mut cache.lock().expect("cache lock"), None);
    assert!(!state.is_logged_in(1));
}

#[test]
fn rejected_pin_survives_module_state_recreation() {
    let reader = "Process Lifetime Negative Cache Reader";
    const PROCESS_CACHED_REJECTED_PIN1_DIGITS: [u8; PinBytes::MIN_LENGTH] = *b"2468";
    let pin = PinBytes::try_from(PROCESS_CACHED_REJECTED_PIN1_DIGITS).expect("valid PIN1");
    let serial = refineid_pkcs15::ChipSerial::new("CARD-PROCESS".to_owned());
    {
        let mut state = state_with_slots(&[reader]);
        let cache = state.pin_cache(1).expect("cache created");
        cache
            .lock()
            .expect("cache lock")
            .record_rejected(&serial, &pin);
        state.clear_all_positive_pins();
    }
    let mut recreated = state_with_slots(&[reader]);
    let cache = recreated.pin_cache(1).expect("process cache reused");
    assert!(cache.lock().expect("cache lock").is_rejected(&serial, &pin));
}

#[test]
fn probe_card_transport_admits_custom_aid_estonian_card_and_rejects_unrelated_tokens() {
    use refineid_apdu::iso7816::{
        DirectOffset15, ReadBinary, ReadBinaryOffset, SelectByAidNoFci, SelectEfNoFci, SelectFile,
        SelectFileResponseMode, SelectFileTarget,
    };
    use refineid_apdu::{Aid, ApduClass, FileId, StatusWord};

    const CUSTOM_AID: &[u8] = &[0xD2, 0x33, 0x00, 0x00, 0x00, 0x45, 0x45, 0x31];
    const READ_CHUNK: u8 = 0xDF;
    const EF_DIR_TEMPLATE_PREFIX: &[u8] = &[0x61, 24, 0x4F, 8];
    const EF_DIR_LABEL_PREFIX: &[u8] = &[0x50, 12];

    let select_aid = |bytes: &[u8]| {
        SelectByAidNoFci {
            aid: Aid::from_slice(bytes).expect("valid AID"),
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    };
    let select_mf = SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AnyByFileId(Some(FileId::MF)),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu()
    .as_bytes()
    .to_vec();
    let select_ef = |fid: FileId| SelectEfNoFci { fid }.into_apdu().as_bytes().to_vec();
    let select_any_fid = |fid: FileId| {
        SelectFile {
            class: ApduClass::Plain,
            target: SelectFileTarget::AnyByFileId(Some(fid)),
            response_mode: SelectFileResponseMode::None,
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    };
    let read_bin = |offset: u16| {
        ReadBinary {
            class: ApduClass::Plain,
            offset: ReadBinaryOffset::Direct(
                DirectOffset15::try_new(offset).expect("valid offset"),
            ),
            le: READ_CHUNK,
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    };

    // 1. Standard PKCS#15 AID succeeds on first command.
    let mut standard = ScriptedProbeTransport::new(vec![(
        select_aid(refineid_pkcs15::PKCS15_AID),
        Ok(probe_reply(&[], StatusWord::Success)),
    )]);
    assert_eq!(
        super::super::probe_card_transport(&mut standard),
        FineidCardObservation::Present
    );
    standard.assert_drained();

    // 2. Non-PKCS15-AID Estonian card discovered via EF.DIR ("Estonian eID") and selected.
    let mut ef_dir = EF_DIR_TEMPLATE_PREFIX.to_vec();
    ef_dir.extend_from_slice(CUSTOM_AID);
    ef_dir.extend_from_slice(EF_DIR_LABEL_PREFIX);
    ef_dir.extend_from_slice(b"Estonian eID");
    let mut custom = ScriptedProbeTransport::new(vec![
        (
            select_aid(refineid_pkcs15::PKCS15_AID),
            Ok(probe_reply(&[], StatusWord::FileNotFound)),
        ),
        (select_mf.clone(), Ok(probe_reply(&[], StatusWord::Success))),
        (
            select_ef(refineid_pkcs15::EF_DIR_FID),
            Ok(probe_reply(&[], StatusWord::Success)),
        ),
        (read_bin(0), Ok(probe_reply(&ef_dir, StatusWord::EndOfFile))),
        (
            select_aid(CUSTOM_AID),
            Ok(probe_reply(&[], StatusWord::Success)),
        ),
    ]);
    assert_eq!(
        super::super::probe_card_transport(&mut custom),
        FineidCardObservation::Present
    );
    custom.assert_drained();

    // 3. Unrelated token (no PKCS#15 AID, no EF.DIR) is rejected as Absent.
    let mut unrelated = ScriptedProbeTransport::new(vec![
        (
            select_aid(refineid_pkcs15::PKCS15_AID),
            Ok(probe_reply(&[], StatusWord::FileNotFound)),
        ),
        (select_mf.clone(), Ok(probe_reply(&[], StatusWord::Success))),
        (
            select_ef(refineid_pkcs15::EF_DIR_FID),
            Ok(probe_reply(&[], StatusWord::FileNotFound)),
        ),
        (
            select_any_fid(refineid_pkcs15::EF_DIR_FID),
            Ok(probe_reply(&[], StatusWord::FileNotFound)),
        ),
    ]);
    assert_eq!(
        super::super::probe_card_transport(&mut unrelated),
        FineidCardObservation::Absent
    );
    unrelated.assert_drained();

    // 4. Transport failure preserves state as TemporarilyUnavailable.
    let mut busy = ScriptedProbeTransport::new(vec![(
        select_aid(refineid_pkcs15::PKCS15_AID),
        Err("reader busy"),
    )]);
    assert_eq!(
        super::super::probe_card_transport(&mut busy),
        FineidCardObservation::TemporarilyUnavailable
    );
    busy.assert_drained();
}
