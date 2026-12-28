// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CosmoRead, PublicRead, WarmSelect, master_file_selects};
use crate::ReaderAccessCap;
use pcsc::Protocol;
use refineid_apdu::{Aid, StatusWord, iso7816::SelectByAidNoFci};
use refineid_apdu::{CommandApdu, FileId, iso7816::SelectEfNoFci};
use refineid_atr::fineid::FineidCardModel;
use refineid_pkcs15::PKCS15_AID;

#[test]
fn only_a_matching_public_contact_session_qualifies() {
    let atr = FineidCardModel::IdemiaCosmoX.contact_atrs().remove(0);
    let qualifies = |access, protocol, atr| {
        PublicRead::qualify(access, protocol, atr).is_some_and(|start| start.needs_contact_select())
    };
    assert!(!qualifies(
        ReaderAccessCap::PinSequence,
        Protocol::T1,
        Some(&atr)
    ));
    assert!(!qualifies(ReaderAccessCap::Read, Protocol::T0, Some(&atr)));
    assert!(!qualifies(ReaderAccessCap::Read, Protocol::T1, None));
    assert!(qualifies(ReaderAccessCap::Read, Protocol::T1, Some(&atr)));
}

#[test]
fn only_the_exact_initial_public_select_can_be_rebuilt() {
    let select = SelectByAidNoFci {
        aid: Aid::from_slice(PKCS15_AID).expect("standard AID"),
    }
    .into_apdu();
    let other = SelectByAidNoFci {
        aid: Aid::from_slice(refineid_pkcs15::ESIGN_AID).expect("signing AID"),
    }
    .into_apdu();
    assert!(
        CosmoRead
            .recovery(&select, StatusWord::SecurityNotSatisfied)
            .is_none()
    );
    assert!(
        CosmoRead
            .recovery(&select, StatusWord::FileNotFound)
            .is_none()
    );
    assert!(
        CosmoRead
            .recovery(&other, StatusWord::WrongParametersP1P2)
            .is_none()
    );
    let WarmSelect(command) = CosmoRead
        .recovery(&select, StatusWord::WrongParametersP1P2)
        .expect("cold contact SELECT");
    assert_eq!(command, select);
}

/// The two MF variants followed by the primary EF.CardAccess selection.
const DISCOVERY_COMMANDS: usize = 3;

fn discovery() -> [CommandApdu; DISCOVERY_COMMANDS] {
    let [id, name] = master_file_selects().expect("MF commands");
    let file = SelectEfNoFci {
        fid: FileId::CARD_ACCESS,
    }
    .into_apdu();
    [id, name, file]
}

fn step(
    state: &mut Option<PublicRead>,
    cmd: &CommandApdu,
    status: StatusWord,
) -> Option<WarmSelect> {
    state.take()?.advance(cmd, status, state)
}

#[test]
fn cold_public_discovery_can_rebuild_only_the_file_select_once() {
    assert!(PublicRead::qualify(ReaderAccessCap::PinSequence, Protocol::T1, None).is_none());
    assert!(PublicRead::qualify(ReaderAccessCap::Read, Protocol::T0, None).is_none());
    let mut state = PublicRead::qualify(ReaderAccessCap::Read, Protocol::T1, None);
    let [id, name, file] = discovery();
    let refusal = StatusWord::WrongParametersP1P2;
    assert!(step(&mut state, &id, refusal).is_none());
    assert!(step(&mut state, &name, refusal).is_none());
    let WarmSelect(rebuilt) = step(&mut state, &file, refusal).expect("cold EF.CardAccess");
    assert_eq!(rebuilt, file);
    assert!(state.is_none());
    for command in discovery() {
        assert!(step(&mut state, &command, refusal).is_none());
    }
}

#[test]
fn any_other_status_at_any_stage_ends_discovery_recovery() {
    for status in [
        StatusWord::Success,
        StatusWord::SecurityNotSatisfied,
        StatusWord::FileNotFound,
    ] {
        for stop in 0..discovery().len() {
            let mut state = PublicRead::qualify(ReaderAccessCap::Read, Protocol::T1, None);
            for (index, command) in discovery().iter().enumerate() {
                let sw = if stop == index {
                    status
                } else {
                    StatusWord::WrongParametersP1P2
                };
                assert!(step(&mut state, command, sw).is_none());
            }
            assert!(state.is_none());
        }
    }
}

#[test]
fn unrelated_commands_cannot_trigger_or_restart_discovery_recovery() {
    let other = SelectEfNoFci {
        fid: refineid_pkcs15::EF_TOKEN_INFO_FID,
    }
    .into_apdu();
    let commands = discovery();
    for stop in 0..commands.len() {
        let mut state = PublicRead::qualify(ReaderAccessCap::Read, Protocol::T1, None);
        for command in commands.iter().take(stop).chain([&other]).chain(&commands) {
            assert!(step(&mut state, command, StatusWord::WrongParametersP1P2).is_none());
        }
        assert!(state.is_none());
    }
}

#[test]
fn discovery_matches_the_public_selects_on_the_wire() {
    // ISO 7816-4 SELECT FILE command header and addressing modes.
    const PLAIN: u8 = 0x00;
    const SELECT: u8 = 0xA4;
    const BY_ID: u8 = 0x00;
    const BY_NAME: u8 = 0x04;
    const CHILD_EF: u8 = 0x02;
    const NO_FCI: u8 = 0x0C;
    const FID_SIZE: u8 = 2;
    // FINEID S4-2 v4.0 sections 4.6.1 and 4.6.2.
    const MASTER: u16 = 0x3F00;
    const ACCESS: u16 = 0x011C;
    let expected = [(BY_ID, MASTER), (BY_NAME, MASTER), (CHILD_EF, ACCESS)];
    for (command, (mode, file)) in discovery().iter().zip(expected) {
        let [high, low] = file.to_be_bytes();
        assert_eq!(
            command.as_bytes(),
            [PLAIN, SELECT, mode, NO_FCI, FID_SIZE, high, low]
        );
    }
}

#[test]
fn bounded_fuzz_of_reordered_and_repeated_selects() {
    // Enumerate the full command alphabet for two consecutive probes.
    const PROBES: u32 = 2;
    const ID: usize = 0;
    const NAME: usize = 1;
    const CHILD: usize = 2;
    let commands = discovery();
    let depth = PROBES * u32::try_from(commands.len()).expect("short probe");
    for mut stream in 0..DISCOVERY_COMMANDS.pow(depth) {
        let mut state = PublicRead::qualify(ReaderAccessCap::Read, Protocol::T1, None);
        let mut expected = [ID, NAME, CHILD].into_iter();
        let mut prefix = true;
        for _ in 0..depth {
            let index = stream % DISCOVERY_COMMANDS;
            stream /= DISCOVERY_COMMANDS;
            prefix &= expected.next() == Some(index);
            let retry = step(
                &mut state,
                &commands[index],
                StatusWord::WrongParametersP1P2,
            );
            assert_eq!(retry.is_some(), prefix && index == CHILD);
        }
    }
}

#[test]
fn identical_rejected_reader_answers_allow_continuity_but_never_classify_a_card() {
    use crate::card::ReaderAtr;
    let empty = ReaderAtr::observe(&[]);
    let short = ReaderAtr::observe(&[0]);
    assert!(short.parsed().is_err());
    assert!(short == ReaderAtr::observe(&[0]));
    assert!(empty != short);
    assert!(short != ReaderAtr::observe(&[1]));
}
