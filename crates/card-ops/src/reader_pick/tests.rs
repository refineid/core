// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use const_oid::ObjectIdentifier;
use refineid_apdu::iso7816::{
    ReadBinary, SelectByAidNoFci, SelectEfNoFci, SelectFile, SelectFileResponseMode,
    SelectFileTarget,
};
use refineid_apdu::{
    Aid, ApduClass, CardTransport, CommandApdu, CredentialCommand, FileId, ResponseApdu,
    StatusWord, TransportOutcome,
};
use refineid_ber::{BerEncoder, BerTag, Integer, OctetString, Oid, Sequence, Set};
use refineid_pace::PaceDomain;
use refineid_pcsc::{
    ReaderAccessCap, ReaderBackend, ReaderFilter, ReaderId, ReaderInfo, ReaderPickError,
};
use refineid_pkcs15::{EF_AUTH_CERT_FID, EF_TOKEN_INFO_FID, PKCS15_AID};

use super::{pick_contactless_reader, pick_fineid_reader};

/// `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (BSI TR-03110-3 section A.1.1.1).
const PACE_ECDH_GM_AES_256_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.2.2.4.2.4");
/// `PACEInfo` protocol version 2 (BSI TR-03110-3 section A.1.1.1).
const PACE_INFO_VERSION_TWO: u8 = 2;
/// Synthetic PKCS#15 `TokenInfo.version` (`0`).
const TOKEN_INFO_VERSION: u8 = 0;
/// Synthetic token serial bytes for `EF.TokenInfo`.
const TEST_TOKEN_SERIAL_BYTES: &[u8] = b"1234567890";
/// Initial card-event counter in synthetic `ReaderInfo` entries.
const INITIAL_CARD_EVENTS: u32 = 0;
/// Offset of the INS byte in a command APDU. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const INS_INDEX: usize = 1;
/// Expected number of matched readers in the ambiguity test.
const TWO_READERS: usize = 2;

#[derive(Clone, Copy)]
enum ScriptedKind {
    Fineid,
    ReleaseFailure,
    Contactless,
    OtherToken,
}

struct MockTransport {
    kind: ScriptedKind,
    selected_token_info: bool,
    selected_card_access: bool,
}

impl MockTransport {
    const fn new(kind: ScriptedKind) -> Self {
        Self {
            kind,
            selected_token_info: false,
            selected_card_access: false,
        }
    }
}

fn ok_response(body: Vec<u8>) -> TransportOutcome {
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
}

fn status_response(sw: StatusWord) -> TransportOutcome {
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    TransportOutcome::Response(ResponseApdu {
        body: Vec::new(),
        sw1,
        sw2,
    })
}

fn encode_token_info() -> Vec<u8> {
    let mut inner = BerEncoder::default();
    let int_tag = u8::try_from(Integer::TAG).expect("universal tag fits in u8");
    let oct_tag = u8::try_from(OctetString::TAG).expect("universal tag fits in u8");
    let seq_tag = u8::try_from(Sequence::TAG).expect("universal tag fits in u8");
    inner
        .push_tlv(int_tag, &[TOKEN_INFO_VERSION])
        .expect("version");
    inner
        .push_tlv(oct_tag, TEST_TOKEN_SERIAL_BYTES)
        .expect("serial");
    refineid_ber::tlv(seq_tag, &inner.finish()).expect("sequence")
}

fn encode_card_access() -> Vec<u8> {
    let mut fields = BerEncoder::default();
    let oid_tag = u8::try_from(Oid::TAG).expect("universal tag fits in u8");
    let int_tag = u8::try_from(Integer::TAG).expect("universal tag fits in u8");
    let seq_tag = u8::try_from(Sequence::TAG).expect("universal tag fits in u8");
    let set_tag = u8::try_from(Set::TAG).expect("universal tag fits in u8");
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

impl refineid_pcsc::DocumentSession for MockTransport {
    type Channel<'a> = Self;
    fn read_document<R>(self, body: impl FnOnce(Self::Channel<'_>) -> R) -> Result<R, Self::Error> {
        let fail = matches!(self.kind, ScriptedKind::ReleaseFailure);
        let result = body(self);
        if fail {
            Err("release failed".into())
        } else {
            Ok(result)
        }
    }
}

impl CardTransport for MockTransport {
    type Error = String;

    fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let select_pkcs15 = SelectByAidNoFci {
            aid: Aid::from_slice(PKCS15_AID).expect("aid"),
        }
        .into_apdu();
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
        let select_token_info = SelectEfNoFci {
            fid: EF_TOKEN_INFO_FID,
        }
        .into_apdu();
        let select_auth_cert = SelectEfNoFci {
            fid: EF_AUTH_CERT_FID,
        }
        .into_apdu();
        let select_card_access = SelectEfNoFci {
            fid: FileId::CARD_ACCESS,
        }
        .into_apdu();

        let bytes = apdu.as_bytes();
        let read_binary_ins = ReadBinary::INS;

        match self.kind {
            ScriptedKind::OtherToken => Ok(status_response(StatusWord::FileNotFound)),
            ScriptedKind::Fineid | ScriptedKind::ReleaseFailure => {
                if bytes == select_pkcs15.as_bytes() {
                    self.selected_token_info = false;
                    Ok(ok_response(Vec::new()))
                } else if bytes == select_token_info.as_bytes() {
                    self.selected_token_info = true;
                    Ok(ok_response(Vec::new()))
                } else if bytes == select_auth_cert.as_bytes() {
                    self.selected_token_info = false;
                    Ok(status_response(StatusWord::FileNotFound))
                } else if bytes.get(INS_INDEX) == Some(&read_binary_ins) && self.selected_token_info
                {
                    self.selected_token_info = false;
                    Ok(ok_response(encode_token_info()))
                } else {
                    Ok(status_response(StatusWord::FileNotFound))
                }
            }
            ScriptedKind::Contactless => {
                if bytes == select_mf.as_bytes() || bytes == select_mf_empty.as_bytes() {
                    self.selected_card_access = false;
                    Ok(ok_response(Vec::new()))
                } else if bytes == select_card_access.as_bytes() {
                    self.selected_card_access = true;
                    Ok(ok_response(Vec::new()))
                } else if bytes.get(INS_INDEX) == Some(&read_binary_ins)
                    && self.selected_card_access
                {
                    self.selected_card_access = false;
                    Ok(ok_response(encode_card_access()))
                } else {
                    Ok(status_response(StatusWord::FileNotFound))
                }
            }
        }
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("credential command forbidden during reader probing".to_owned())
    }
}

struct MockBackend {
    readers: Vec<(String, bool, ScriptedKind)>,
}

impl ReaderBackend for MockBackend {
    type Transport = MockTransport;
    type Error = String;

    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        Ok(self
            .readers
            .iter()
            .map(|(name, present, _)| ReaderInfo {
                id: ReaderId::new(name.clone()),
                card_present: *present,
                card_mute: false,
                card_events: INITIAL_CARD_EVENTS,
            })
            .collect())
    }

    fn card_events(&self, _reader: &ReaderId) -> Result<u32, Self::Error> {
        Ok(INITIAL_CARD_EVENTS)
    }

    fn open_exclusive(
        &self,
        reader: &ReaderId,
        _access: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error> {
        let entry = self
            .readers
            .iter()
            .find(|(name, _, _)| name == reader.as_str())
            .ok_or_else(|| "unknown reader".to_owned())?;
        Ok(MockTransport::new(entry.2))
    }
}

#[test]
fn picks_only_fineid_reader_and_skips_other_tokens() {
    let backend = MockBackend {
        readers: vec![
            ("YubiKey CCID".to_owned(), true, ScriptedKind::OtherToken),
            ("ACR39U Contact".to_owned(), true, ScriptedKind::Fineid),
            ("Empty Slot".to_owned(), false, ScriptedKind::Fineid),
        ],
    };
    let picked = pick_fineid_reader(&backend, None).expect("single FINEID card picked");
    assert_eq!(picked.reader_id.as_str(), "ACR39U Contact");
}

#[test]
fn multiple_fineid_readers_require_disambiguating_filter() {
    let backend = MockBackend {
        readers: vec![
            ("Reader A".to_owned(), true, ScriptedKind::Fineid),
            ("Reader B".to_owned(), true, ScriptedKind::Fineid),
        ],
    };
    let err = pick_fineid_reader(&backend, None).expect_err("ambiguous without filter");
    assert!(matches!(
        err,
        ReaderPickError::MultipleReadersNoFilter { ref available }
            if available.len() == TWO_READERS
    ));

    let filter = ReaderFilter::new("Reader B");
    let picked = pick_fineid_reader(&backend, Some(&filter)).expect("filtered pick");
    assert_eq!(picked.reader_id.as_str(), "Reader B");
}

#[test]
fn picks_contactless_reader_serving_card_access() {
    let backend = MockBackend {
        readers: vec![
            ("ACR39U Contact".to_owned(), true, ScriptedKind::Fineid),
            (
                "ACS ACR1252U PICC".to_owned(),
                true,
                ScriptedKind::Contactless,
            ),
        ],
    };
    let picked = pick_contactless_reader(&backend, None).expect("contactless reader picked");
    assert_eq!(picked.as_str(), "ACS ACR1252U PICC");
}

#[test]
fn mute_cards_surface_card_mute_instead_of_no_fineid_card() {
    struct MuteOnlyBackend;

    impl ReaderBackend for MuteOnlyBackend {
        type Transport = MockTransport;
        type Error = String;

        fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
            Ok(vec![ReaderInfo {
                id: ReaderId::new("ACS ACR39U ICC Reader".to_owned()),
                card_present: true,
                card_mute: true,
                card_events: INITIAL_CARD_EVENTS,
            }])
        }

        fn card_events(&self, _reader: &ReaderId) -> Result<u32, Self::Error> {
            Ok(INITIAL_CARD_EVENTS)
        }

        fn open_exclusive(
            &self,
            _reader: &ReaderId,
            _access: ReaderAccessCap,
        ) -> Result<Self::Transport, Self::Error> {
            Err("mute reader must not be opened during pick".to_owned())
        }
    }

    let fineid_err = pick_fineid_reader(&MuteOnlyBackend, None).expect_err("mute contact card");
    assert!(matches!(
        fineid_err,
        ReaderPickError::CardMute { ref available } if available == &["ACS ACR39U ICC Reader"]
    ));

    let nfc_err = pick_contactless_reader(&MuteOnlyBackend, None).expect_err("mute contactless");
    assert!(matches!(
        nfc_err,
        ReaderPickError::CardMute { ref available } if available == &["ACS ACR39U ICC Reader"]
    ));

    let single_err =
        refineid_pcsc::pick_single_reader(&MuteOnlyBackend, None).expect_err("mute single reader");
    assert!(matches!(
        single_err,
        ReaderPickError::CardMute { ref available } if available == &["ACS ACR39U ICC Reader"]
    ));
}

#[test]
fn valid_card_access_from_a_different_insertion_does_not_identify_a_reader() {
    let backend = MockBackend {
        readers: vec![("NFC".to_owned(), true, ScriptedKind::Contactless)],
    };
    let mut info = backend.enumerate().expect("reader").remove(0);
    assert!(super::probe_card_access(&backend, &info));
    info.card_events = info.card_events.wrapping_add(1);
    assert!(!super::probe_card_access(&backend, &info));
}

#[test]
fn failed_release_cannot_make_another_reader_unique() {
    let backend = MockBackend {
        readers: vec![
            ("selected".into(), true, ScriptedKind::Fineid),
            ("unavailable".into(), true, ScriptedKind::ReleaseFailure),
        ],
    };
    assert!(matches!(
        pick_fineid_reader(&backend, None),
        Err(ReaderPickError::ReadFailed { reader }) if reader.as_str() == "unavailable"
    ));
    let filter = ReaderFilter::new("selected");
    assert!(pick_fineid_reader(&backend, Some(&filter)).is_ok());
}
