// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use core::cell::RefCell;

pub(super) use refineid_apdu::iso7816::{ReadBinary, SelectByAidNoFci, SelectEfNoFci};

pub(super) use refineid_apdu::{
    Aid, CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
    TransportOutcome,
};

pub(super) use refineid_atr::{Atr, AtrError};

pub(super) use refineid_auth::manage::{CHANGE_REFERENCE_DATA_INS, RESET_RETRY_COUNTER_INS};

pub(super) use refineid_auth::verify::VERIFY_INS;

pub(super) use refineid_auth::{
    ActivationScheme, ManageOutcome, PIN1_REFERENCE, PIN1_REFERENCE_ORGANIZATIONAL, PIN2_REFERENCE,
    PUK_REFERENCE, PUK_REFERENCE_ORGANIZATIONAL, Pin1, Pin2, PinReferenceScheme, PinStatus, Puk,
    UnvalidatedSecret,
};

pub(super) use refineid_ber::{BerEncoder, Integer, OctetString, Sequence};

pub(super) use refineid_cms::testkit::{CertificateSpec, TestCurve, TestKey, certificate};

pub(super) use refineid_cms::x509::DateTime;

pub(super) use refineid_pcsc::{ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo};

pub(super) use refineid_pkcs15::{ChipSerial, EF_AUTH_CERT_FID, EF_TOKEN_INFO_FID, PKCS15_AID};

pub(super) use zeroize::ZeroizeOnDrop;

pub(super) use super::{
    ActivateOptions, ActivatePreflightOutcome, ActivationEvidence, ActivationInput, ActivationMode,
    ActivationTarget, CardPinError, ChangePinCredentials, PinActivation, PinManageSlot,
    UnblockPinTarget, activate, change_pin, classify_card_for_activation, ensure_serial,
    establish_card_session, judge_activation, pin2_requires_change, probe_activation_gate,
    probe_change_gate, probe_unblock_gate, unblock_pin,
};

pub(super) use crate::backend::{CardOpsBackend, CardSessionTransport, PinSequenceTransport};

mod activation_gate;
mod part_1;

mod helpers;

use helpers::{
    FINEID_CITIZEN_ATR, FIVE_RETRIES, GENERIC_T0_ATR, GET_DATA_ODD_INS, GET_DATA_REF_OFFSET,
    INITIAL_EVENTS, INS_OFFSET, P1_OFFSET, P2_OFFSET, PRE_CUTOVER_MONTH, PRE_CUTOVER_YEAR,
    SW_INS_NOT_SUPPORTED, encode_token_info, ok_body, pin_container_body, status_sw,
    test_auth_cert,
};

/// Synthetic chip serial for the mock citizen card.
const CITIZEN_CARD_SERIAL: &[u8] = b"1122334455";
/// Synthetic chip serial for the mock organizational card.
const ORGANIZATIONAL_CARD_SERIAL: &[u8] = b"9988776655";

type OnReadRelease = fn(&mut CardState) -> Result<(), String>;

#[derive(Clone)]
struct CardState {
    atr: Vec<u8>,
    serial: Vec<u8>,
    numbering: PinReferenceScheme,
    auth_cert: Vec<u8>,
    pin1_status: StatusWord,
    pin2_status: StatusWord,
    puk_status: StatusWord,
    pin1_changed: Option<bool>,
    pin2_changed: Option<bool>,
    modify_reply: StatusWord,
    credential_ins_sent: Vec<u8>,
    pin_sequences_run: usize,
    swap_serial_on_tx: Option<Vec<u8>>,
    read_opens: usize,
    read_releases: usize,
    on_release: Option<OnReadRelease>,
    fail_reset: bool,
    reinsert_after_command: bool,
    swap_after_command: Option<Vec<u8>>,
}

impl CardState {
    fn citizen(year: u16, month: u8) -> Self {
        Self {
            atr: FINEID_CITIZEN_ATR.to_vec(),
            serial: CITIZEN_CARD_SERIAL.to_vec(),
            numbering: PinReferenceScheme::Citizen,
            auth_cert: test_auth_cert(year, month),
            pin1_status: StatusWord::PinIncorrect {
                retries: PinRetries::from_nibble(FIVE_RETRIES).expect("fits a nibble"),
            },
            pin2_status: StatusWord::PinIncorrect {
                retries: PinRetries::from_nibble(FIVE_RETRIES).expect("fits a nibble"),
            },
            puk_status: StatusWord::PinIncorrect {
                retries: PinRetries::from_nibble(FIVE_RETRIES).expect("fits a nibble"),
            },
            pin1_changed: Some(true),
            pin2_changed: Some(true),
            modify_reply: StatusWord::Success,
            credential_ins_sent: Vec::new(),
            pin_sequences_run: 0,
            swap_serial_on_tx: None,
            read_opens: 0,
            read_releases: 0,
            on_release: None,
            fail_reset: false,
            reinsert_after_command: false,
            swap_after_command: None,
        }
    }

    fn organizational() -> Self {
        Self {
            atr: GENERIC_T0_ATR.to_vec(),
            serial: ORGANIZATIONAL_CARD_SERIAL.to_vec(),
            numbering: PinReferenceScheme::Organizational,
            auth_cert: test_auth_cert(PRE_CUTOVER_YEAR, PRE_CUTOVER_MONTH),
            pin1_status: StatusWord::AuthenticationBlocked,
            pin2_status: StatusWord::AuthenticationBlocked,
            puk_status: StatusWord::PinIncorrect {
                retries: PinRetries::from_nibble(FIVE_RETRIES).expect("fits a nibble"),
            },
            pin1_changed: None,
            pin2_changed: None,
            modify_reply: StatusWord::Success,
            credential_ins_sent: Vec::new(),
            pin_sequences_run: 0,
            swap_serial_on_tx: None,
            read_opens: 0,
            read_releases: 0,
            on_release: None,
            fail_reset: false,
            reinsert_after_command: false,
            swap_after_command: None,
        }
    }
}

enum SelectedFile {
    None,
    TokenInfo,
    AuthCert,
}

struct MockCard<'a> {
    state: &'a RefCell<CardState>,
    allow_credentials: bool,
    selected: SelectedFile,
}

const PIN_SLOTS: usize = 2;

/// Run discovery against the same card model as the credential tests.
pub(crate) fn authentication_readiness(
    scheme: ActivationScheme,
    numbering: PinReferenceScheme,
    records: [Option<bool>; PIN_SLOTS],
    statuses: [StatusWord; PIN_SLOTS],
) -> crate::document::AuthenticationReadiness {
    use crate::document::{AuthenticationFile, LocalAuthentication};
    let mut state = match (numbering, scheme) {
        (PinReferenceScheme::Organizational, _) => CardState::organizational(),
        (_, ActivationScheme::PresetActivationPin) => {
            CardState::citizen(helpers::POST_CUTOVER_YEAR, helpers::POST_CUTOVER_MONTH)
        }
        (_, ActivationScheme::ActivationCodeIsPuk) => {
            CardState::citizen(PRE_CUTOVER_YEAR, PRE_CUTOVER_MONTH)
        }
    };
    [state.pin1_changed, state.pin2_changed] = records;
    [state.pin1_status, state.pin2_status] = statuses;
    let state = RefCell::new(state);
    let mut card = MockCard {
        state: &state,
        allow_credentials: false,
        selected: SelectedFile::None,
    };
    LocalAuthentication::read(&mut card, AuthenticationFile::Primary)
        .expect("scripted certificate and status probes")
        .readiness()
}

impl CardSessionTransport for MockCard<'_> {
    fn atr(&self) -> Result<Atr, AtrError> {
        Atr::new(&self.state.borrow().atr)
    }

    fn reset(&mut self) -> Result<(), Self::Error> {
        self.selected = SelectedFile::None;
        Ok(())
    }
}

impl CardTransport for MockCard<'_> {
    type Error = String;

    fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let bytes = apdu.as_bytes();
        let select_pkcs15 = SelectByAidNoFci {
            aid: Aid::from_slice(PKCS15_AID).expect("aid"),
        }
        .into_apdu();
        let select_token = SelectEfNoFci {
            fid: EF_TOKEN_INFO_FID,
        }
        .into_apdu();
        let select_auth = SelectEfNoFci {
            fid: EF_AUTH_CERT_FID,
        }
        .into_apdu();
        let read_binary_ins = ReadBinary::INS;

        if bytes == select_pkcs15.as_bytes() {
            self.selected = SelectedFile::None;
            return Ok(status_sw(StatusWord::Success));
        }
        if bytes == select_token.as_bytes() {
            self.selected = SelectedFile::TokenInfo;
            return Ok(status_sw(StatusWord::Success));
        }
        if bytes == select_auth.as_bytes() {
            self.selected = SelectedFile::AuthCert;
            return Ok(status_sw(StatusWord::Success));
        }
        let st = self.state.borrow();
        if bytes.get(INS_OFFSET) == Some(&read_binary_ins) {
            let offset = usize::from(u16::from_be_bytes([bytes[P1_OFFSET], bytes[P2_OFFSET]]));
            let data = match self.selected {
                SelectedFile::TokenInfo => encode_token_info(&st.serial),
                SelectedFile::AuthCert => st.auth_cert.clone(),
                SelectedFile::None => return Ok(status_sw(StatusWord::FileNotFound)),
            };
            if offset >= data.len() {
                return Ok(status_sw(StatusWord::WrongParametersP1P2));
            }
            return Ok(ok_body(data[offset..].to_vec()));
        }
        if bytes.get(INS_OFFSET) == Some(&VERIFY_INS) {
            let p2 = bytes[P2_OFFSET];
            let expected_pin1 = st.numbering.reference(refineid_auth::PinSlot::Pin1);
            let expected_pin2 = st.numbering.reference(refineid_auth::PinSlot::Pin2);
            let expected_puk = match st.numbering {
                PinReferenceScheme::Citizen => PUK_REFERENCE,
                PinReferenceScheme::Organizational => PUK_REFERENCE_ORGANIZATIONAL,
                PinReferenceScheme::Estonian => refineid_auth::PUK_REFERENCE_ESTONIAN,
            };
            if p2 == expected_pin1 {
                return Ok(status_sw(st.pin1_status));
            }
            if p2 == expected_pin2 {
                return Ok(status_sw(st.pin2_status));
            }
            if p2 == expected_puk {
                return Ok(status_sw(st.puk_status));
            }
            return Ok(status_sw(StatusWord::ReferenceDataNotFound));
        }
        if bytes.get(INS_OFFSET) == Some(&GET_DATA_ODD_INS) {
            if st.numbering == PinReferenceScheme::Organizational {
                return Ok(status_sw(StatusWord::Other(SW_INS_NOT_SUPPORTED)));
            }
            let reference = bytes.get(GET_DATA_REF_OFFSET).copied().unwrap_or(0);
            let changed = if reference == PIN1_REFERENCE {
                st.pin1_changed
            } else if reference == PIN2_REFERENCE {
                st.pin2_changed
            } else {
                None
            };
            return Ok(ok_body(pin_container_body(reference, changed)));
        }
        Ok(status_sw(StatusWord::FileNotFound))
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        if !self.allow_credentials {
            return Err("credential command sent outside pin_sequence".to_owned());
        }
        let mut ins = 0_u8;
        command.expose_wire(|wire| {
            if let Some(&b) = wire.get(INS_OFFSET) {
                ins = b;
            }
        });
        let mut st = self.state.borrow_mut();
        st.credential_ins_sent.push(ins);
        if let Some(serial) = st.swap_after_command.take() {
            st.serial = serial;
        }
        Ok(status_sw(st.modify_reply))
    }
}

struct OwnedMockCard {
    state: std::rc::Rc<RefCell<CardState>>,
    allow_credentials: bool,
    selected: SelectedFile,
}

impl CardSessionTransport for OwnedMockCard {
    fn atr(&self) -> Result<Atr, AtrError> {
        Atr::new(&self.state.borrow().atr)
    }

    fn reset(&mut self) -> Result<(), Self::Error> {
        self.selected = SelectedFile::None;
        if self.state.borrow().fail_reset {
            return Err("reset failed".to_owned());
        }
        Ok(())
    }
}

impl refineid_pcsc::DocumentSession for OwnedMockCard {
    type Channel<'a> = Self;
    fn read_document<R>(self, body: impl FnOnce(Self::Channel<'_>) -> R) -> Result<R, Self::Error> {
        let state = std::rc::Rc::clone(&self.state);
        let result = body(self);
        let mut state = state.borrow_mut();
        state.read_releases += 1;
        if let Some(release) = state.on_release.take() {
            release(&mut state)?;
        }
        Ok(result)
    }
}

impl CardTransport for OwnedMockCard {
    type Error = String;

    fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let mut inner = MockCard {
            state: &self.state,
            allow_credentials: self.allow_credentials,
            selected: match self.selected {
                SelectedFile::None => SelectedFile::None,
                SelectedFile::TokenInfo => SelectedFile::TokenInfo,
                SelectedFile::AuthCert => SelectedFile::AuthCert,
            },
        };
        let result = inner.transmit(apdu);
        self.selected = inner.selected;
        result
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        let mut inner = MockCard {
            state: &self.state,
            allow_credentials: self.allow_credentials,
            selected: SelectedFile::None,
        };
        inner.transmit_credential(command)
    }
}

struct OwnedMockBackend {
    events: std::cell::Cell<u32>,
    reader: String,
    state: std::rc::Rc<RefCell<CardState>>,
}

impl OwnedMockBackend {
    fn new(state: CardState) -> Self {
        Self {
            reader: format!("Mock Reader {:?}", std::thread::current().id()),
            events: std::cell::Cell::new(INITIAL_EVENTS),
            state: std::rc::Rc::new(RefCell::new(state)),
        }
    }
}

impl ReaderBackend for OwnedMockBackend {
    type Transport = OwnedMockCard;
    type Error = String;

    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        Ok(vec![ReaderInfo {
            id: ReaderId::new(self.reader.clone()),
            card_present: true,
            card_mute: false,
            card_events: self.events.get(),
        }])
    }

    fn card_events(&self, _reader: &ReaderId) -> Result<u32, Self::Error> {
        let state = self.state.borrow();
        const REMOVE_INSERT: u32 = 2;
        if state.reinsert_after_command && !state.credential_ins_sent.is_empty() {
            return Ok(self.events.get() + REMOVE_INSERT);
        }
        Ok(self.events.get())
    }

    fn open_exclusive(
        &self,
        reader: &ReaderId,
        access: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error> {
        if reader.as_str() != self.reader {
            return Err("unknown reader".to_owned());
        }
        if access == ReaderAccessCap::Read {
            self.state.borrow_mut().read_opens += 1;
        }
        Ok(OwnedMockCard {
            state: std::rc::Rc::clone(&self.state),
            allow_credentials: false,
            selected: SelectedFile::None,
        })
    }
}

impl CardOpsBackend for OwnedMockBackend {
    fn run_pin_sequence<R>(
        &self,
        mut card: Self::Transport,
        body: impl FnOnce(&mut PinSequenceTransport<'_, Self::Error>) -> R,
    ) -> Result<R, Self::Error> {
        {
            let mut st = self.state.borrow_mut();
            st.pin_sequences_run += 1;
            if let Some(swapped) = st.swap_serial_on_tx.take() {
                st.serial = swapped;
            }
        }
        card.allow_credentials = true;
        let mut wrapped = PinSequenceTransport::new(&mut card);
        let out = body(&mut wrapped);
        card.reset()?;
        Ok(out)
    }
}

mod continuity;
