// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::cell::RefCell;
use std::rc::Rc;

use const_oid::ObjectIdentifier;
use refineid_apdu::iso7816::{
    ReadBinary, SelectEfNoFci, SelectFile, SelectFileResponseMode, SelectFileTarget,
};
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CredentialCommand, FileId, PinRetries, ResponseApdu,
    StatusWord, TransportOutcome,
};
use refineid_atr::{Atr, AtrError, MINIMAL_DIRECT_ATR, fineid::FineidCardModel};
use refineid_auth::{ActivationScheme, CardPinLengths, PinReferenceScheme, PinStatus};
use refineid_ber::{BerEncoder, BerTag, Integer, OctetString, Oid, Sequence, Set, Utf8String};
use refineid_cms::testkit::{CertificateSpec, TestCurve, TestKey, certificate};
use refineid_cms::x509::DateTime;
use refineid_pace::testkit::OrganizationalCard;
use refineid_pace::{Can, EF_CARD_ACCESS_FID, PASSWORD_REF_CAN, PaceDomain, UnvalidatedCan};
use refineid_pcsc::{ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo};
use refineid_pkcs15::ChipSerial;

use super::{
    contactless_lookup_atr, inspect_contactless, lengths_or_scheme_bounds, present_readers,
};
use crate::backend::{CardOpsBackend, CardSessionTransport, PinSequenceTransport};
use crate::pin::CardPinError;

/// `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (BSI TR-03110-3 section A.1.1.1).
const PACE_ECDH_GM_AES_256_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.2.2.4.2.4");
/// `PACEInfo` protocol version 2.
const PACE_INFO_VERSION_TWO: u8 = 2;
/// Observed citizen TokenInfo window, https://github.com/refineid/apple/issues/138.
const CITIZEN_WINDOW: usize = 32;
/// Minimum `EstEID` 2025 Signature PIN 2 length (`5` digits).
const ESTONIAN_PIN2_MIN: usize = 5;
/// Maximum PIN / PUK digit length (`12` digits).
const PIN_MAX: usize = 12;
/// Minimum PUK digit length (`8` digits).
const PUK_MIN: usize = 8;
/// Synthetic CAN digits for PACE test.
// codeql[rust/hard-coded-cryptographic-value]: Synthetic unit-test CAN fixture.
const TEST_CAN_STR: &str = "123456";
/// Synthetic wrong CAN digits for PACE failure test.
const WRONG_CAN_STR: &str = "654321";
/// Offset of INS byte in an APDU.
const INS_OFFSET: usize = 1;
/// TokenInfo version.
const TOKEN_VERSION: u8 = 0;
/// Certificate serial.
const CERT_SERIAL: u8 = 3;
/// Certificate start year (post-2026 cutover).
const CERT_YEAR: u16 = 2026;
/// Certificate month (March).
const CERT_MONTH: u8 = 3;
/// Certificate end year.
const CERT_END_YEAR: u16 = 2030;
/// Certificate day.
const CERT_DAY: u8 = 1;
/// Five retries remaining.
const FIVE_RETRIES: u8 = 5;
/// Initial card events.
const INITIAL_EVENTS: u32 = 0;
/// Synthetic chip serial for the contactless inspection test.
fn test_chip_serial() -> ChipSerial {
    const CITIZEN_SERIAL_DIGITS: &str = "1122334455";
    ChipSerial::new(CITIZEN_SERIAL_DIGITS.to_owned())
}

fn ok_apdu(body: Vec<u8>) -> ResponseApdu {
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    ResponseApdu { body, sw1, sw2 }
}

fn status_apdu(sw: StatusWord) -> ResponseApdu {
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    ResponseApdu {
        body: Vec::new(),
        sw1,
        sw2,
    }
}

fn encode_token_info() -> Vec<u8> {
    let mut inner = BerEncoder::default();
    let int_tag = u8::try_from(Integer::TAG).expect("int tag");
    let oct_tag = u8::try_from(OctetString::TAG).expect("oct tag");
    let seq_tag = u8::try_from(Sequence::TAG).expect("seq tag");
    inner.push_tlv(int_tag, &[TOKEN_VERSION]).expect("version");
    inner
        .push_tlv(oct_tag, test_chip_serial().as_str().as_bytes())
        .expect("serial");
    let label = u8::try_from(Utf8String::TAG).expect("label tag");
    inner
        .push_tlv(label, b"Synthetic card manufacturer")
        .expect("manufacturer");
    refineid_ber::tlv(seq_tag, &inner.finish()).expect("seq")
}

fn encode_card_access() -> Vec<u8> {
    let mut fields = BerEncoder::default();
    let oid_tag = u8::try_from(Oid::TAG).expect("oid tag");
    let int_tag = u8::try_from(Integer::TAG).expect("int tag");
    let seq_tag = u8::try_from(Sequence::TAG).expect("seq tag");
    let set_tag = u8::try_from(Set::TAG).expect("set tag");
    fields
        .push_tlv(oid_tag, PACE_ECDH_GM_AES_256_OID.as_bytes())
        .expect("oid");
    fields
        .push_tlv(int_tag, &[PACE_INFO_VERSION_TWO])
        .expect("version");
    fields
        .push_tlv(int_tag, &[PaceDomain::NistP384.parameter_id()])
        .expect("domain");
    let info = refineid_ber::tlv(seq_tag, &fields.finish()).expect("info");
    refineid_ber::tlv(set_tag, &info).expect("set")
}

fn test_auth_cert() -> Vec<u8> {
    let key = TestKey::derive(TestCurve::P384, b"contactless-auth-key");
    let issuer = TestKey::derive(TestCurve::P384, b"contactless-auth-issuer");
    let spec = CertificateSpec {
        serial: CERT_SERIAL,
        subject: "Liisa Testi",
        issuer: "Test FINEID CA",
        not_before: DateTime::new(CERT_YEAR, CERT_MONTH, CERT_DAY, 0, 0, 0).expect("start"),
        not_after: DateTime::new(CERT_END_YEAR, CERT_MONTH, CERT_DAY, 0, 0, 0).expect("end"),
        extensions: Vec::new(),
    };
    certificate(&spec, &key, &issuer)
}

struct ContactlessCard {
    atr: Atr,
    connection: usize,
    pace_card: OrganizationalCard,
    card_access_bytes: Vec<u8>,
    selected_card_access: bool,
    resets: Rc<RefCell<usize>>,
}

impl CardSessionTransport for ContactlessCard {
    fn atr(&self) -> Result<Atr, AtrError> {
        Ok(self.atr.clone())
    }

    fn reset(&mut self) -> Result<(), Self::Error> {
        *self.resets.borrow_mut() += 1;
        self.selected_card_access = false;
        Ok(())
    }
}

impl CardTransport for ContactlessCard {
    type Error = String;

    fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let select_mf = SelectFile {
            class: ApduClass::Plain,
            target: SelectFileTarget::AnyByFileId(Some(FileId::MF)),
            response_mode: SelectFileResponseMode::None,
        }
        .into_apdu();
        let select_mf_empty = SelectFile {
            class: ApduClass::Plain,
            target: SelectFileTarget::AnyByFileId(None),
            response_mode: SelectFileResponseMode::None,
        }
        .into_apdu();
        let select_card_access = SelectEfNoFci {
            fid: FileId::new(EF_CARD_ACCESS_FID.to_be_bytes()),
        }
        .into_apdu();
        let read_binary_ins = ReadBinary::INS;

        let bytes = apdu.as_bytes();
        if bytes == select_mf.as_bytes() || bytes == select_mf_empty.as_bytes() {
            self.selected_card_access = false;
            return Ok(TransportOutcome::Response(ok_apdu(Vec::new())));
        }
        if bytes == select_card_access.as_bytes() {
            self.selected_card_access = true;
            return Ok(TransportOutcome::Response(ok_apdu(Vec::new())));
        }
        if bytes.get(INS_OFFSET) == Some(&read_binary_ins) && self.selected_card_access {
            self.selected_card_access = false;
            return Ok(TransportOutcome::Response(ok_apdu(
                self.card_access_bytes.clone(),
            )));
        }
        self.pace_card
            .transmit(apdu)
            .map_err(|e| format!("pace card: {e}"))
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.pace_card
            .transmit_credential(command)
            .map_err(|e| format!("pace card cred: {e}"))
    }
}

struct ContactlessBackend {
    atr: Atr,
    connection: std::cell::Cell<usize>,
    events: std::cell::Cell<u32>,
    reader: String,
    answers: Vec<ResponseApdu>,
    resets: Rc<RefCell<usize>>,
}

impl ReaderBackend for ContactlessBackend {
    type Transport = ContactlessCard;
    type Error = String;

    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        Ok(vec![ReaderInfo {
            id: ReaderId::new(self.reader.clone()),
            card_present: true,
            card_mute: false,
            card_events: INITIAL_EVENTS,
        }])
    }

    fn card_events(&self, _reader: &ReaderId) -> Result<u32, Self::Error> {
        Ok(self.events.get())
    }

    fn open_exclusive(
        &self,
        _reader: &ReaderId,
        _access: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error> {
        Ok(ContactlessCard {
            atr: self.atr.clone(),
            connection: self.connection.get(),
            pace_card: OrganizationalCard::new(
                PASSWORD_REF_CAN,
                TEST_CAN_STR.as_bytes(),
                self.answers.clone(),
            ),
            card_access_bytes: encode_card_access(),
            selected_card_access: false,
            resets: Rc::clone(&self.resets),
        })
    }
}

impl CardOpsBackend for ContactlessBackend {
    fn run_pin_sequence<R>(
        &self,
        mut card: Self::Transport,
        body: impl FnOnce(&mut PinSequenceTransport<'_, Self::Error>) -> R,
    ) -> Result<R, Self::Error> {
        if card.connection != self.connection.get() {
            return Err("disconnected".to_owned());
        }
        let mut wrapped = PinSequenceTransport::new(&mut card);
        let out = body(&mut wrapped);
        card.reset()?;
        Ok(out)
    }
}

#[test]
fn lengths_that_do_not_read_take_the_scheme_bounds() {
    for numbering in [
        PinReferenceScheme::Citizen,
        PinReferenceScheme::Organizational,
        PinReferenceScheme::Estonian,
    ] {
        let failed: Result<CardPinLengths, &str> = Err("synthetic transport failure");
        assert_eq!(
            lengths_or_scheme_bounds(failed, numbering),
            CardPinLengths::not_listed(numbering)
        );
        let read: Result<CardPinLengths, &str> = Ok(CardPinLengths::not_listed(numbering));
        assert_eq!(
            lengths_or_scheme_bounds(read, numbering),
            CardPinLengths::not_listed(numbering)
        );
    }
    let estonian =
        lengths_or_scheme_bounds::<&str>(Err("unreadable"), PinReferenceScheme::Estonian);
    let pin2_range = estonian.pin2().accepted().expect("EstEID PIN 2 fallback");
    assert_eq!(pin2_range.min(), ESTONIAN_PIN2_MIN);
    assert_eq!(pin2_range.max(), PIN_MAX);
    let puk_range = estonian.puk().accepted().expect("EstEID PUK fallback");
    assert_eq!(puk_range.min(), PUK_MIN);
    assert_eq!(puk_range.max(), PIN_MAX);
}

#[test]
fn contactless_pace_inspection_reads_protected_fields_and_resets_card() {
    check_inspection(
        Atr::new(MINIMAL_DIRECT_ATR).expect("generic card"),
        encode_token_info(),
    );
}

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

fn check_inspection(atr: Atr, token_info: Vec<u8>) {
    let cert = test_auth_cert();
    let five = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(FIVE_RETRIES).expect("fits a nibble"),
    };
    // One application selection, TokenInfo selection and read, then
    // resolve numbering before reading the certificate and all statuses.
    let answers = vec![
        ok_apdu(Vec::new()),
        ok_apdu(Vec::new()),
        ok_apdu(token_info),
        status_apdu(five),
        ok_apdu(Vec::new()),
        ok_apdu(Vec::new()),
        ok_apdu(cert),
        ok_apdu(Vec::new()),
        status_apdu(five),
        status_apdu(five),
        status_apdu(five),
    ];
    let resets = Rc::new(RefCell::new(0_usize));
    let backend = ContactlessBackend {
        atr,
        connection: std::cell::Cell::new(0),
        events: std::cell::Cell::new(INITIAL_EVENTS),
        reader: "NFC Reader 0".to_owned(),
        answers,
        resets: Rc::clone(&resets),
    };

    assert_eq!(
        present_readers(&backend).expect("present readers"),
        vec!["NFC Reader 0".to_owned()]
    );
    let atr = contactless_lookup_atr(&backend, None)
        .expect("lookup atr")
        .expect("some atr");
    assert_eq!(atr, backend.atr);

    let can = Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN_STR.to_owned()))
        .expect("valid can");
    let snapshot = inspect_contactless(&backend, None, &can).expect("contactless inspect ok");
    assert_eq!(snapshot.reader, "NFC Reader 0");
    assert_eq!(snapshot.numbering, PinReferenceScheme::Citizen);
    assert_eq!(snapshot.scheme, Some(ActivationScheme::PresetActivationPin));
    assert_eq!(snapshot.serial, test_chip_serial());
    let remaining = PinRetries::from_nibble(FIVE_RETRIES).expect("fits a nibble");
    for status in [snapshot.pin1, snapshot.pin2, snapshot.puk] {
        assert_eq!(status, Some(PinStatus::Remaining(remaining)));
    }
    assert_eq!(*resets.borrow(), 1);

    // Wrong CAN must fail with AccessNumberRejected and still power-reset the card.
    let wrong_can = Can::reconstruct(UnvalidatedCan::from_owned_text(WRONG_CAN_STR.to_owned()))
        .expect("valid wrong can");
    let err =
        inspect_contactless(&backend, None, &wrong_can).expect_err("wrong CAN must fail PACE");
    assert!(matches!(err, CardPinError::AccessNumberRejected(_)));
    assert_eq!(*resets.borrow(), 1 + 1);
}

#[test]
fn contactless_unblock_with_can_runs_inside_pin_sequence_and_resets_card() {
    use refineid_auth::{ManageOutcome, Pin1, Puk, UnvalidatedSecret};

    use crate::pin::{UnblockPinTarget, unblock_pin_contactless_with_can};

    let token_info = encode_token_info();
    let five = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(FIVE_RETRIES).expect("fits a nibble"),
    };
    // Scripted protected responses in exact call order of `unblock_pin_contactless_with_can`:
    // 1. select PKCS#15
    // 2. read_token_info -> select PKCS#15, select EF.TokenInfo, READ BINARY
    // 3. select PKCS#15
    // 4. resolve_pin_reference_scheme -> VERIFY PIN1 citizen (5 retries -> Citizen)
    // 5. read_card_pin_lengths_with_scheme -> select PKCS#15, select EF.AOD (Ok),
    //    READ BINARY (empty -> InvalidData -> skip AODF), then 3 GET DATA probes
    //    (PIN1, PIN2, PUK -> FileNotFound -> fall back to Citizen scheme bounds)
    // 6. Check the PUK counter and both changed flags before RESET RETRY COUNTER.
    const PIN_CHANGED_TAG: u16 = 0xDF2F;
    let mut configured = refineid_ber::BerEncoder::default();
    configured
        .push_tlv_tag2(PIN_CHANGED_TAG, &[u8::from(true)])
        .expect("PIN flag");
    let flags = configured.finish();
    let answers = vec![
        ok_apdu(Vec::new()),
        ok_apdu(Vec::new()),
        ok_apdu(Vec::new()),
        ok_apdu(token_info),
        ok_apdu(Vec::new()),
        status_apdu(five),
        ok_apdu(Vec::new()),
        ok_apdu(Vec::new()),
        ok_apdu(Vec::new()),
        status_apdu(StatusWord::FileNotFound),
        status_apdu(StatusWord::FileNotFound),
        status_apdu(StatusWord::FileNotFound),
        status_apdu(five),
        ok_apdu(flags.clone()),
        ok_apdu(flags),
        ok_apdu(Vec::new()),
    ];
    let resets = Rc::new(RefCell::new(0_usize));
    let backend = ContactlessBackend {
        atr: Atr::new(MINIMAL_DIRECT_ATR).expect("generic card"),
        connection: std::cell::Cell::new(0),
        events: std::cell::Cell::new(INITIAL_EVENTS),
        reader: "NFC Reader 0".to_owned(),
        answers,
        resets: Rc::clone(&resets),
    };
    let selected = crate::pin::select_contactless(&backend, None).expect("select");
    /// Synthetic 8-digit test PUK for mock contactless unblock.
    const TEST_PUK_DIGITS: &str = "12345678";
    /// Synthetic 4-digit replacement PIN 1 for mock contactless unblock.
    const TEST_PIN1_DIGITS: &str = "1234";

    let can = Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN_STR.to_owned()))
        .expect("valid can");
    let puk = Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(
        TEST_PUK_DIGITS.as_bytes().to_vec(),
    ))
    .expect("valid puk");
    let new_pin1 = Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(
        TEST_PIN1_DIGITS.as_bytes().to_vec(),
    ))
    .expect("valid pin1");

    let report =
        unblock_pin_contactless_with_can(selected, &can, puk, UnblockPinTarget::Pin1(new_pin1))
            .expect("contactless PUK unblock succeeds");
    assert_eq!(report.outcome, ManageOutcome::Ok);
    assert_eq!(report.reader, "NFC Reader 0");
    assert_eq!(*resets.borrow(), 1);
}

#[test]
fn contactless_replacement_after_selection_stops_before_pace() {
    use crate::pin::{
        CardPinError, ChangePinCredentials, change_org_pin_contactless, select_contactless,
    };
    use refineid_auth::{Pin1, UnvalidatedSecret};
    let backend = ContactlessBackend {
        atr: Atr::new(MINIMAL_DIRECT_ATR).expect("generic card"),
        connection: std::cell::Cell::new(0),
        events: std::cell::Cell::new(INITIAL_EVENTS),
        reader: "NFC replacement reader".to_owned(),
        answers: Vec::new(),
        resets: Rc::new(RefCell::new(0)),
    };
    let submit = |selected| {
        const OLD: &[u8] = b"123456";
        const NEW: &[u8] = b"654321";
        let pin = |digits: &[u8]| {
            Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec()))
                .expect("fixture")
        };
        change_org_pin_contactless(
            selected,
            ChangePinCredentials::Pin1 {
                current: pin(OLD),
                new: pin(NEW),
            },
        )
    };
    let selected = select_contactless(&backend, None).expect("select");
    backend.connection.set(backend.connection.get() + 1);
    assert!(
        matches!(submit(selected), Err(CardPinError::Transport(reason)) if reason == "disconnected")
    );
    let selected = select_contactless(&backend, None).expect("select");
    const REMOVE_INSERT: u32 = 2;
    backend.events.set(INITIAL_EVENTS + REMOVE_INSERT);
    let result = submit(selected);
    assert!(matches!(
        result,
        Err(CardPinError::CardSessionRevoked { .. })
    ));
}
