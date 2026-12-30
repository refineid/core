// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Error, Interface, Observation, ReaderControl, Setting, State};
use std::collections::VecDeque;

// Independent ACS wire fixtures. Keeping the expected frames outside the
// implementation catches wrong opcodes, modes and interface assignments.
const REPORT_SIZE: usize = 6;
type Report = [u8; REPORT_SIZE];
const GET_PRIORITY: &[u8] = b"\xe0\0\0\x2b\0";
const SHARED: &[u8] = b"\xe0\0\0\x2b\x01\0";
const EXCLUSIVE: &[u8] = b"\xe0\0\0\x2b\x01\x01";
const GET_HOST: &[u8] = b"\xe0\0\0\x93\0";
const READER: &[u8] = b"\xe0\0\0\x93\x01\x01";
const READER_AND_KEYBOARD: &[u8] = b"\xe0\0\0\x93\x01\x02";
const SHARED_REPORT: Report = *b"\xe1\0\0\0\x01\0";
const EXCLUSIVE_REPORT: Report = *b"\xe1\0\0\0\x01\x01";
const READER_REPORT: Report = *b"\xe1\0\0\0\x01\x01";
const DUAL_REPORT: Report = *b"\xe1\0\0\0\x01\x02";

struct Link {
    interface: Interface,
    script: VecDeque<(&'static [u8], Option<Report>)>,
}

impl ReaderControl for Link {
    type Error = ();

    fn exchange(
        &mut self,
        interface: Interface,
        request: &[u8],
        reply: &mut [u8],
    ) -> Result<usize, ()> {
        assert_eq!(interface, self.interface);
        let (command, response) = self.script.pop_front().expect("unexpected exchange");
        assert_eq!(request, command);
        reply.copy_from_slice(&response.ok_or(())?);
        Ok(REPORT_SIZE)
    }
}

fn initial(
    setting: Setting,
    interface: Interface,
    read: &'static [u8],
    report: Report,
) -> (Observation, Link) {
    let mut link = Link {
        interface,
        script: [(read, Some(report))].into(),
    };
    (setting.read(&mut link).expect("initial"), link)
}

#[test]
fn identify_the_two_public_interfaces_only() {
    for name in [
        "ACS ACR1581 1S Dual Reader ICC 0",
        "ACS ACR1581U (ICC) 00 00",
    ] {
        assert_eq!(Interface::from_reader(name), Some(Interface::Contact));
    }
    assert_eq!(
        Interface::from_reader("ACS ACR1581 1S Dual Reader PICC 0"),
        Some(Interface::Contactless)
    );
    for name in [
        "ACS ACR1581X ICC",
        "ACS ACR1581 SAM 0",
        "ACR1581 ICC PICC",
        "ACR1581 ICC SAM",
        "ACR1581",
        "Other ICC 0",
    ] {
        assert_eq!(Interface::from_reader(name), None);
    }
}

#[test]
fn both_controls_round_trip_and_keep_the_smart_card_interface() {
    for (setting, interface, read, off, on, enable, disable) in [
        (
            Setting::ContactPriority,
            Interface::Contact,
            GET_PRIORITY,
            SHARED_REPORT,
            EXCLUSIVE_REPORT,
            EXCLUSIVE,
            SHARED,
        ),
        (
            Setting::UsbKeyboard,
            Interface::Contactless,
            GET_HOST,
            READER_REPORT,
            DUAL_REPORT,
            READER_AND_KEYBOARD,
            READER,
        ),
    ] {
        let (before, mut link) = initial(setting, interface, read, off);
        assert_eq!(before.state(), State::Off);
        link.script.extend([
            (read, Some(off)),
            (enable, Some(on)),
            (read, Some(on)),
            (read, Some(on)),
            (read, Some(on)),
            (disable, Some(off)),
            (read, Some(off)),
        ]);
        let enabled = before.change(&mut link, State::On).expect("enable");
        assert_eq!(enabled.state(), State::On);
        assert_eq!(enabled.change(&mut link, State::On), Ok(enabled));
        assert_eq!(enabled.change(&mut link, State::Off), Ok(before));
        assert!(link.script.is_empty());
    }
}

#[test]
fn malformed_reports_and_keyboard_only_are_not_off_states() {
    for bad in [SHARED_REPORT, [0; REPORT_SIZE], [u8::MAX; REPORT_SIZE]] {
        let mut link = Link {
            interface: Interface::Contactless,
            script: [(GET_HOST, Some(bad))].into(),
        };
        assert_eq!(
            Setting::UsbKeyboard.read(&mut link),
            Err(Error::InvalidReport)
        );
    }
    let mut failed = Link {
        interface: Interface::Contact,
        script: [(GET_PRIORITY, None)].into(),
    };
    assert_eq!(
        Setting::ContactPriority.read(&mut failed),
        Err(Error::Read(()))
    );
}

#[test]
fn a_changed_mode_never_receives_a_write() {
    let (observed, mut link) = initial(
        Setting::ContactPriority,
        Interface::Contact,
        GET_PRIORITY,
        SHARED_REPORT,
    );
    link.script
        .push_back((GET_PRIORITY, Some(EXCLUSIVE_REPORT)));
    assert_eq!(observed.change(&mut link, State::On), Err(Error::Changed));
    assert!(link.script.is_empty());
}

#[test]
fn a_lost_ack_or_failed_confirmation_never_resends() {
    for ack in [None, Some(READER_REPORT), Some(DUAL_REPORT)] {
        let (observed, mut link) = initial(
            Setting::UsbKeyboard,
            Interface::Contactless,
            GET_HOST,
            READER_REPORT,
        );
        link.script
            .extend([(GET_HOST, Some(READER_REPORT)), (READER_AND_KEYBOARD, ack)]);
        if ack == Some(DUAL_REPORT) {
            link.script.push_back((GET_HOST, Some(READER_REPORT)));
        }
        assert_eq!(
            observed.change(&mut link, State::On),
            Err(Error::Unconfirmed)
        );
        assert!(link.script.is_empty());
    }
}

#[test]
fn the_whole_mode_report_is_required() {
    struct WrongLength(usize);
    impl ReaderControl for WrongLength {
        type Error = ();
        fn exchange(&mut self, _: Interface, _: &[u8], reply: &mut [u8]) -> Result<usize, ()> {
            reply.copy_from_slice(&SHARED_REPORT);
            Ok(self.0)
        }
    }
    for count in [0, REPORT_SIZE - 1, REPORT_SIZE + 1] {
        assert_eq!(
            Setting::ContactPriority.read(&mut WrongLength(count)),
            Err(Error::InvalidReport)
        );
    }
}
