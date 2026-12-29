// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DataGroupNumber, EmrtdError, LdsSecurityObject, TravelSelection, basic_inventory,
    selected_groups,
};
use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
};
use refineid_cms::signed_data::HashAlgorithm;

// ISO/IEC 7816-4 section 11.2.3. Short SFI addressing for DG1 and DG2.
const DG1: u8 = 0x81;
const DG2: u8 = 0x82;
// ICAO 9303 Part 10, EF.SOD at short identifier 1D.
const SOD: u8 = 0x9D;
const SOD_FILE: &[u8] = b"\x77\x05abcde";
const DIRECT: u8 = 0;
// ICAO Doc 9303 Part 10 DG1 and DG2 wrappers, each with a four-octet test value.
const MRZ: &[u8] = b"\x61\x04test";
const FACE: &[u8] = b"\x75\x04xxxx";
const PROBE: usize = 4;
const INVENTORY: usize = 37;
const AFTER_PROBES: usize = INVENTORY + PROBE + PROBE;
const TOTAL: usize = INVENTORY + MRZ.len() + FACE.len();
const IMAGES: TravelSelection = TravelSelection {
    portrait: true,
    signature: true,
};

#[derive(Default)]
struct Card {
    selected: Option<u8>,
    calls: usize,
    interrupt: bool,
}

impl CardTransport for Card {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let &[_, _, p1, p2, le] = command.as_bytes() else {
            return Err("unexpected command".to_owned());
        };
        self.calls += 1;
        if p1 != DIRECT {
            self.selected = Some(p1);
        }
        let bytes = match self.selected {
            Some(DG1) => MRZ,
            Some(DG2) => FACE,
            Some(SOD) => SOD_FILE,
            _ => return Err("unexpected command".to_owned()),
        };
        let offset = usize::from(p2);
        if self.interrupt && offset > 0 {
            return Ok(TransportOutcome::NoCard);
        }
        let count = if offset == 0 { PROBE } else { 1 };
        assert!(count <= usize::from(le));
        let body = bytes[offset..offset + count].to_vec();
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        Ok(TransportOutcome::Response(ResponseApdu { body, sw1, sw2 }))
    }

    fn transmit_credential(
        &mut self,
        _: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("unexpected command".to_owned())
    }
}

fn inventory() -> LdsSecurityObject<'static> {
    LdsSecurityObject {
        hash_algorithm: HashAlgorithm::Sha256,
        data_group_hashes: vec![(DataGroupNumber::Dg1, b""), (DataGroupNumber::Dg2, b"")],
    }
}

#[test]
fn short_chunks_and_repeated_values_count_distinct_offsets_once_without_dg7() {
    let mut card = Card::default();
    let mut seen = Vec::new();
    let files = selected_groups(
        &mut card,
        IMAGES,
        &inventory(),
        INVENTORY,
        None,
        |progress| {
            assert_eq!(progress.total(), TOTAL);
            seen.push(progress.accepted());
            true
        },
    )
    .expect("selected files");
    assert_eq!(seen, (AFTER_PROBES..=TOTAL).collect::<Vec<_>>());
    assert_eq!(
        files,
        vec![
            (DataGroupNumber::Dg1, MRZ.to_vec()),
            (DataGroupNumber::Dg2, FACE.to_vec())
        ]
    );
    const PROBES: usize = 2;
    assert_eq!(card.calls, PROBES + TOTAL - AFTER_PROBES);
}

#[test]
fn interruption_and_cancellation_never_complete() {
    for cancel in [false, true] {
        let mut card = Card {
            interrupt: true,
            ..Card::default()
        };
        let result = selected_groups(
            &mut card,
            IMAGES,
            &inventory(),
            INVENTORY,
            None,
            |progress| {
                assert_eq!(progress.accepted(), AFTER_PROBES);
                !cancel
            },
        );
        assert_eq!(
            result,
            Err(if cancel {
                EmrtdError::Cancelled
            } else {
                EmrtdError::NoCard
            })
        );
    }
}

#[test]
fn basic_read_tracks_inventory_and_resumes_dg1_without_repeating_probes() {
    let mut card = Card::default();
    let mut seen = Vec::new();
    const BASIC_TOTAL: usize = SOD_FILE.len() + MRZ.len();
    const HEADERS: usize = PROBE + PROBE;
    let mut update = |p: super::TravelProgress| {
        assert_eq!(p.total(), BASIC_TOTAL);
        seen.push(p.accepted());
        true
    };
    let (sod, header) = basic_inventory(&mut card, &mut update).expect("inventory");
    assert_eq!(sod, SOD_FILE);
    let basic = TravelSelection {
        portrait: false,
        signature: false,
    };
    let files = selected_groups(
        &mut card,
        basic,
        &inventory(),
        sod.len(),
        Some(header),
        update,
    )
    .expect("basic read");
    assert_eq!(files, vec![(DataGroupNumber::Dg1, MRZ.to_vec())]);
    assert_eq!(seen, (HEADERS..=BASIC_TOTAL).collect::<Vec<_>>());
    const PROBES: usize = 2;
    assert_eq!(card.calls, PROBES + BASIC_TOTAL - HEADERS);
}

#[test]
fn basic_read_can_stop_during_inventory() {
    let mut card = Card::default();
    let result = basic_inventory(&mut card, |p| p.accepted() <= PROBE + PROBE);
    assert!(matches!(result, Err(EmrtdError::Cancelled)));
    const PROBES_AND_FIRST_CHUNK: usize = 3;
    assert_eq!(card.calls, PROBES_AND_FIRST_CHUNK);
}
