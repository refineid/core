// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::rc::Rc;

use refineid_apdu::iso7816::ExtendedReadBinary;
use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
};
use refineid_ber::tlv2;
use refineid_cms::oid::known;
use refineid_digest::Sha256;

use super::ForegroundDocument::{IdentityCard, Passport};
use super::{EmrtdError, ForegroundDocument, TravelDocument, read};
use crate::travel::image::tests::{portrait_file, signature_file};

// ISO 7816-4 SFI-form addressing and ICAO 9303 Part 10 file identifiers.
const DG1: u8 = 0x81;
const DG2: u8 = 0x82;
const DG7: u8 = 0x87;
const SOD: u8 = 0x9D;
const SFI_BIT: u8 = 0x80;
const SELECT: u8 = 0xA4;
const READ_BINARY: u8 = 0xB0;
const PROBE: usize = 4;
const CHUNK: usize = 4096;
const PORTRAIT_BODY: usize = 9000;
const SIGNATURE_BODY: usize = 500;

// ISO 10918-1 baseline grayscale JPEG of a single neutral pixel. A comment
// segment sets the payload size independently of the decoded dimensions.
fn jpeg(size: usize) -> Vec<u8> {
    const SOI_COMMENT: &[u8] = b"\xff\xd8\xff\xfe";
    const COMMENT_LENGTH_BYTES: usize = 2;
    const QUANTIZATION: &[u8] = b"\xff\xdb\x00\x43\x00";
    const COEFFICIENTS: usize = 64;
    const FRAME: &[u8] = b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00";
    // Both Huffman tables contain only the zero symbol with a one-bit code.
    const HUFFMAN: &[u8] = b"\xff\xc4\x00\x26";
    const TABLES: &[u8] = b"\x00\x10";
    const ZERO_COUNTS_AND_SYMBOL: usize = 16;
    const SCAN: &[u8] = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x3f\xff\xd9";
    let mut image = SOI_COMMENT.to_vec();
    let length = u16::try_from(size + COMMENT_LENGTH_BYTES).expect("comment length");
    image.extend_from_slice(&length.to_be_bytes());
    image.extend(std::iter::repeat_n(b'X', size));
    image.extend_from_slice(QUANTIZATION);
    image.extend(std::iter::repeat_n(1, COEFFICIENTS));
    image.extend_from_slice(FRAME);
    image.extend_from_slice(HUFFMAN);
    for &table in TABLES {
        image.extend_from_slice(&[table, 1]);
        image.extend(std::iter::repeat_n(0, ZERO_COUNTS_AND_SYMBOL));
    }
    image.extend_from_slice(SCAN);
    image
}

fn object(tag: u8, value: &[u8]) -> Vec<u8> {
    refineid_ber::tlv(tag, value).expect("test object")
}

// ICAO 9303 Part 10 section 4.6.2. Bare CMS SignedData with a synthetic
// inventory, no certificate material and no signer.
fn inventory(files: &[(u8, &[u8])]) -> Vec<u8> {
    const SEQUENCE: u8 = 0x30;
    const OCTETS: u8 = 0x04;
    const INTEGER: u8 = 0x02;
    const OID: u8 = 0x06;
    const EXPLICIT: u8 = 0xA0;
    const SET: u8 = 0x31;
    const CMS_VERSION: u8 = 3;
    const LDS_OID: &[u8] = &[0x67, 0x81, 0x08, 0x01, 0x01, 0x01];
    let mut entries = Vec::new();
    for &(sfi, bytes) in files {
        let number = object(INTEGER, &[sfi & !SFI_BIT]);
        let digest = object(OCTETS, Sha256::of(bytes).as_bytes());
        entries.extend(object(SEQUENCE, &[number, digest].concat()));
    }
    let algorithm = object(SEQUENCE, &object(OID, known::SHA256.as_bytes()));
    let lds = object(
        SEQUENCE,
        &[object(INTEGER, &[0]), algorithm, object(SEQUENCE, &entries)].concat(),
    );
    let content = object(EXPLICIT, &object(OCTETS, &lds));
    let eci = object(SEQUENCE, &[object(OID, LDS_OID), content].concat());
    let version = object(INTEGER, &[CMS_VERSION]);
    object(
        SEQUENCE,
        &[version, object(SET, &[]), eci, object(SET, &[])].concat(),
    )
}

struct Card {
    mrz: Vec<u8>,
    sod: Vec<u8>,
    face: Vec<u8>,
    signature: Vec<u8>,
    selected: u8,
    probes: Vec<u8>,
    large: Vec<(u8, usize)>,
    disconnect: Option<u8>,
    cancel_at: Option<(u8, usize)>,
    live: Rc<Cell<bool>>,
    refusal: Option<(u8, usize, StatusWord)>,
}

impl Card {
    fn td3(profile: &str, with_signature: bool) -> Self {
        // ICAO 9303 Part 4 example with a selectable type and issuing state.
        const NAME: &str = "ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
        const DOC: &str = "L898902C36UTO";
        const BIRTH: &str = "7408122";
        const SEX: &str = "F";
        const REST: &str = "1204159ZE184226B<<<<<10";
        let line = format!("{profile}{NAME}{DOC}{BIRTH}{SEX}{REST}");
        Self::from_mrz(&line, with_signature)
    }

    fn td1(profile: &str, with_signature: bool) -> Self {
        // The document code and issuing state precede the checked fields.
        const NUMBER: &str = "1234567897<<<<<<<<<<<<<<<";
        const DATES: &str = "8507147<3102282FIN<<<<<<<<<<<8";
        const NAME: &str = "MAEKI<<MATTI<JOHANNES<<<<<<<<<";
        let line = format!("{profile}{NUMBER}{DATES}{NAME}");
        Self::from_mrz(&line, with_signature)
    }

    fn from_mrz(line: &str, with_signature: bool) -> Self {
        const MRZ: u16 = 0x5F1F;
        const DG1_TAG: u8 = 0x61;
        let mrz = object(DG1_TAG, &tlv2(MRZ, line.as_bytes()).expect("MRZ"));
        let face = portrait_file(&jpeg(PORTRAIT_BODY));
        let signature = signature_file(&jpeg(SIGNATURE_BODY));
        let mut files = vec![(DG1, mrz.as_slice()), (DG2, face.as_slice())];
        if with_signature {
            files.push((DG7, signature.as_slice()));
        }
        Self {
            sod: inventory(&files),
            mrz,
            face,
            signature,
            selected: 0,
            probes: Vec::new(),
            large: Vec::new(),
            disconnect: None,
            cancel_at: None,
            live: Rc::new(Cell::new(true)),
            refusal: None,
        }
    }

    fn read_at(&mut self, p1: u8, p2: u8, want: usize) -> Result<TransportOutcome, String> {
        let start = if p1 & SFI_BIT != 0 {
            self.selected = p1;
            usize::from(p2)
        } else {
            usize::from(u16::from_be_bytes([p1, p2]))
        };
        if start == 0 {
            assert_eq!(want, PROBE);
            self.probes.push(self.selected);
        } else if Some(self.selected) == self.disconnect {
            return Ok(TransportOutcome::NoCard);
        }
        if self.cancel_at == Some((self.selected, start)) {
            self.live.set(false);
            return Ok(TransportOutcome::NoCard);
        }
        if let Some((group, offset, status)) = self.refusal
            && (group, offset) == (self.selected, start)
        {
            let [sw1, sw2] = status.as_u16().to_be_bytes();
            return Ok(TransportOutcome::Response(ResponseApdu {
                body: Vec::new(),
                sw1,
                sw2,
            }));
        }
        let bytes = match self.selected {
            DG1 => &self.mrz,
            DG2 => &self.face,
            DG7 => &self.signature,
            SOD => &self.sod,
            _ => return Err("unselected file".to_owned()),
        };
        Ok(answer(bytes[start..start + want].to_vec()))
    }

    fn extended(&mut self, command: ExtendedReadBinary) -> Result<TransportOutcome, String> {
        let [_, _, high, low] = command.protected_le();
        let want = usize::from(u16::from_be_bytes([high, low]));
        let header = command.header();
        let reply = self.read_at(header.p1, header.p2, want);
        self.large.push((self.selected, want));
        reply
    }

    fn scan(&mut self, expected: ForegroundDocument) -> TravelDocument {
        read(CHUNK, self, expected, |_| true, Card::extended, || true).expect("valid basic read")
    }
}

fn answer(body: Vec<u8>) -> TransportOutcome {
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
}

impl CardTransport for Card {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        match command.as_bytes() {
            [_, SELECT, ..] => Ok(answer(Vec::new())),
            [_, READ_BINARY, p1, p2, le] => self.read_at(*p1, *p2, usize::from(*le)),
            _ => Err("unexpected command".to_owned()),
        }
    }

    fn transmit_credential(
        &mut self,
        _: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("no credential operation during the travel read".to_owned())
    }
}

#[test]
fn text_read_reports_only_the_checked_inventory_without_probing_images() {
    let basic = crate::TravelSelection {
        portrait: false,
        signature: false,
    };
    for listed in [false, true] {
        let mut card = Card::td1("IDFIN", listed);
        let document = crate::read_travel_document(&mut card, basic, |_| true).expect("details");
        assert_eq!(document.signature_listed(), listed);
        assert!(document.portrait().is_none() && document.signature().is_none());
        assert_eq!(card.probes, [DG1, SOD]);
        assert_eq!(document.verified_bytes(), card.sod.len() + card.mrz.len());
    }
}

#[test]
fn reads_each_file_once_and_accounts_for_all_retained_bytes() {
    check_complete_read(Card::td3("P<FIN", true), Passport);
    check_complete_read(Card::td3("PAFIN", true), Passport);
    check_complete_read(Card::td1("I<FIN", true), IdentityCard);
    check_complete_read(Card::td1("IDFIN", true), IdentityCard);
}

fn check_complete_read(mut card: Card, expected: ForegroundDocument) {
    let basic = card.sod.len() + card.mrz.len();
    let total = basic + card.face.len() + card.signature.len();
    let mut updates = Vec::new();
    let document = read(
        CHUNK,
        &mut card,
        expected,
        |counts| {
            updates.push(counts);
            true
        },
        Card::extended,
        || true,
    )
    .expect("complete read");
    assert!(document.portrait().is_some() && document.signature().is_some());
    assert!(document.signature_listed());
    assert_eq!(document.verified_bytes(), total);
    assert_eq!(card.probes, [DG1, SOD, DG7, DG2]);
    let tail = card.face.len() - PROBE - CHUNK - CHUNK;
    assert_eq!(
        card.large,
        [
            (DG2, CHUNK),
            (DG2, CHUNK),
            (DG2, tail),
            (DG7, card.signature.len() - PROBE)
        ]
    );
    let initial = basic + PROBE + PROBE;
    assert!(updates.iter().all(|progress| progress.total() == total));
    assert_eq!(
        updates.iter().map(|p| p.accepted()).collect::<Vec<_>>(),
        [
            initial,
            initial + CHUNK,
            initial + CHUNK + CHUNK,
            initial + CHUNK + CHUNK + tail,
            total
        ]
    );
}

#[test]
fn unqualified_or_unverified_mrz_never_probes_images() {
    for (mut card, expected) in [
        (Card::td3("P<UTO", true), Passport),
        (Card::td3("I<FIN", true), Passport),
        (Card::td1("P<FIN", true), Passport),
        (Card::td1("IDFIN", true), Passport),
        (Card::td1("IDUTO", true), IdentityCard),
        (Card::td1("P<FIN", true), IdentityCard),
        (Card::td3("IDFIN", true), IdentityCard),
        (Card::td3("P<FIN", true), IdentityCard),
    ] {
        let document = card.scan(expected);
        assert!(document.portrait().is_none() && document.signature().is_none());
        assert_eq!(card.probes, [DG1, SOD]);
    }
    for (mut card, expected) in [
        (Card::td3("P<FIN", true), Passport),
        (Card::td1("IDFIN", true), IdentityCard),
    ] {
        *card.mrz.last_mut().expect("MRZ") ^= 1;
        assert!(matches!(
            read(
                CHUNK,
                &mut card,
                expected,
                |_| true,
                Card::extended,
                || true
            ),
            Err(EmrtdError::MalformedData)
        ));
        assert_eq!(card.probes, [DG1, SOD]);
    }
}

#[test]
fn only_verified_images_contribute_to_the_result() {
    let mut card = Card::td3("P<FIN", true);
    *card.face.last_mut().expect("face") ^= 1;
    let document = card.scan(Passport);
    assert!(document.portrait().is_none() && document.signature().is_some());
    assert_eq!(
        document.verified_bytes(),
        card.sod.len() + card.mrz.len() + card.signature.len()
    );

    for (mut card, expected) in [
        (Card::td3("P<FIN", false), Passport),
        (Card::td1("IDFIN", false), IdentityCard),
    ] {
        let document = card.scan(expected);
        assert!(document.portrait().is_some() && document.signature().is_none());
        assert!(!document.signature_listed());
        assert_eq!(card.probes, [DG1, SOD, DG2]);
    }
}

#[test]
fn channel_failure_preserves_prior_checks_and_cancellation_stops_the_read() {
    let mut card = Card::td3("P<FIN", true);
    card.disconnect = Some(DG2);
    let document = card.scan(Passport);
    assert_eq!(document.verified_bytes(), card.sod.len() + card.mrz.len());
    assert_eq!(card.large, [(DG2, CHUNK)]);

    let mut card = Card::td3("P<FIN", true);
    card.disconnect = Some(DG7);
    let document = card.scan(Passport);
    assert!(document.portrait().is_some() && document.signature().is_none());
    assert!(document.signature_listed());
    assert_eq!(
        document.verified_bytes(),
        card.sod.len() + card.mrz.len() + card.face.len()
    );

    let mut card = Card::td3("P<FIN", true);
    let mut reports = 0;
    let result = read(
        CHUNK,
        &mut card,
        Passport,
        |_| {
            reports += 1;
            reports == 1
        },
        Card::extended,
        || true,
    );
    assert!(matches!(result, Err(EmrtdError::Cancelled)));
    assert_eq!(card.large, [(DG2, CHUNK)]);
}

#[test]
fn cancellation_during_an_optional_exchange_never_returns_a_partial_result() {
    for at in [(DG7, 0), (DG2, PROBE), (DG7, PROBE)] {
        let mut card = Card::td3("P<FIN", true);
        card.cancel_at = Some(at);
        let live = Rc::clone(&card.live);
        let result = read(
            CHUNK,
            &mut card,
            Passport,
            |_| true,
            Card::extended,
            || live.get(),
        );
        assert!(matches!(result, Err(EmrtdError::Cancelled)));
        assert!(!live.get());
    }
}

#[test]
fn non_success_on_probe_or_chunk_stops_all_further_optional_commands() {
    for status in [
        StatusWord::SecurityNotSatisfied,
        StatusWord::SmDataObjectsIncorrect,
        StatusWord::EndOfFile,
    ] {
        let mut card = Card::td3("P<FIN", true);
        card.refusal = Some((DG7, 0, status));
        let document = card.scan(Passport);
        assert_eq!(card.probes, [DG1, SOD, DG7]);
        assert!(card.large.is_empty());
        assert_eq!(document.verified_bytes(), card.sod.len() + card.mrz.len());

        let mut card = Card::td3("P<FIN", true);
        card.refusal = Some((DG2, PROBE, status));
        let document = card.scan(Passport);
        assert_eq!(card.large, [(DG2, CHUNK)]);
        assert_eq!(document.verified_bytes(), card.sod.len() + card.mrz.len());
    }
}

#[test]
fn matching_hash_does_not_make_a_malformed_portrait_usable() {
    let mut card = Card::td3("P<FIN", true);
    card.face = portrait_file(b"invalid image wrapper");
    card.sod = inventory(&[(DG1, &card.mrz), (DG2, &card.face), (DG7, &card.signature)]);
    let document = card.scan(Passport);
    assert!(document.portrait().is_none() && document.signature().is_some());
    assert_eq!(
        document.verified_bytes(),
        card.sod.len() + card.mrz.len() + card.signature.len()
    );
}

#[test]
fn desktop_resumes_each_image_in_a_single_bounded_exchange() {
    let mut card = Card::td1("I<FIN", true);
    let doc = read(
        crate::reader::MAX_EMRTD_FILE_BYTES,
        &mut card,
        IdentityCard,
        |_| true,
        Card::extended,
        || true,
    )
    .expect("one secure session");
    assert!(doc.portrait().is_some() && doc.signature().is_some());
    assert_eq!(card.probes, [DG1, SOD, DG7, DG2]);
    assert_eq!(
        card.large,
        [
            (DG2, card.face.len() - PROBE),
            (DG7, card.signature.len() - PROBE)
        ]
    );
}

#[test]
fn desktop_protected_length_refusal_uses_short_commands_for_both_images() {
    let mut card = Card::td1("I<FIN", true);
    let mut attempts = 0;
    let doc = read(
        crate::reader::MAX_EMRTD_FILE_BYTES,
        &mut card,
        IdentityCard,
        |_| true,
        |_, _| {
            attempts += 1;
            let [sw1, sw2] = StatusWord::WrongLength.as_u16().to_be_bytes();
            Ok(TransportOutcome::Response(ResponseApdu {
                body: Vec::new(),
                sw1,
                sw2,
            }))
        },
        || true,
    )
    .expect("same channel");
    assert_eq!(attempts, 1);
    assert!(doc.portrait().is_some() && doc.signature().is_some());
}
