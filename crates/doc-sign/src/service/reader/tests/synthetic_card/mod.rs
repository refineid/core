// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use core::cell::{Cell, RefCell};

pub(super) use std::rc::Rc;

pub(super) use refineid_apdu::iso7816::{ReadBinary, SelectByAidNoFci};

pub(super) use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
    TransportOutcome,
};

pub(super) use refineid_auth::verify::VERIFY_INS;

pub(super) use refineid_auth::{PinReferenceScheme, PinSlot};

pub(super) use refineid_ber::{BerEncoder, BerTag, Integer, OctetString, Sequence};

pub(super) use refineid_pcsc::{
    PcscError, ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo, ReaderPickError,
};

pub(super) use refineid_pkcs15::{EF_TOKEN_INFO_FID, ESIGN_AID};

pub(super) use refineid_sign::commands::{MSE_INS, PSO_CDS_P1, PSO_INS};

pub(super) use refineid_sign::{ORG_QUALIFIED_KEY_REF, RSA_3072_SIG_BYTES};

pub(super) use super::super::{
    CARD_CHANGED_DURING_PROMPT, ReaderSignError, Sha256, SignOptions, SignOutput, SignReport,
    SignSlot, SigningSession, commit_in_transaction, prepare_on_card, sign,
};

pub(super) use crate::pin::{CardPin, PinEntryError, PinRole, PinSource, PromptedPin};

pub(super) use crate::test_util::{TempDir, TestResult, check, check_true};

pub(super) use crate::testkit::{
    CertificateSpec, FIXTURE_LAST_DAY, TestCurve, TestKey, certificate, day,
};

pub(super) use refineid_auth::UnvalidatedSecret;

mod part_1;

mod part_2;

mod helpers;

use helpers::{
    ANSWER_FILL, CERTIFICATE_SERIAL, DATA_INDEX, FIRST_DAY, GET_DATA_INS, GET_DATA_REF_OFFSET,
    INS_INDEX, MESSAGE, OTHER_SERIAL, P1_INDEX, P2_INDEX, PIN_CHANGED_FLAG_CHANGED,
    PIN_CHANGED_FLAG_UNCHANGED, PIN_CHANGED_TAG, PIN_CONTAINER_REF_TAG, PIN_CONTAINER_TEMPLATE_TAG,
    SERIAL, SIGNER_NAME, SIGNING_SEED, SYNTHETIC_READER, TOKEN_INFO_VERSION, TRIES_SERVED,
    certificate_der, respond,
};

/// What the card serves on READ BINARY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Selected {
    Certificate,
    TokenInfo,
}

/// The card's state, shared by every session the backend opens.
#[derive(Debug)]
struct State {
    certificate: Vec<u8>,
    signature: Vec<u8>,
    tries1: Cell<PinRetries>,
    tries2: Cell<PinRetries>,
    verify_answer: StatusWord,
    numbering: PinReferenceScheme,
    pin2_changed: Cell<bool>,
    in_esign: Cell<bool>,
    qualified_key: Cell<bool>,
    swapped: Cell<bool>,
    selected: Cell<Selected>,
    credentials: RefCell<Vec<u8>>,
    instructions: RefCell<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct SyntheticCard(Rc<State>);

impl SyntheticCard {
    fn new(tries: u8, verify_answer: StatusWord) -> Result<Self, &'static str> {
        Self::holding(
            certificate_der(),
            vec![ANSWER_FILL; RSA_3072_SIG_BYTES],
            tries,
            verify_answer,
        )
    }

    /// A card whose key signs [`MESSAGE`] so the local verify
    /// passes: a synthetic P-384 key and its own certificate.
    fn signing() -> Result<Self, &'static str> {
        let key = TestKey::derive(TestCurve::P384, SIGNING_SEED);
        let spec = CertificateSpec {
            serial: CERTIFICATE_SERIAL,
            subject: SIGNER_NAME,
            issuer: SIGNER_NAME,
            not_before: day(FIRST_DAY),
            not_after: day(FIXTURE_LAST_DAY),
            extensions: Vec::new(),
        };
        Self::holding(
            certificate(&spec, &key, &key),
            key.sign_raw(MESSAGE),
            TRIES_SERVED,
            StatusWord::Success,
        )
    }

    fn holding(
        certificate: Vec<u8>,
        signature: Vec<u8>,
        tries: u8,
        verify_answer: StatusWord,
    ) -> Result<Self, &'static str> {
        let r = PinRetries::from_nibble(tries).ok_or("not a counter value")?;
        Ok(Self(Rc::new(State {
            certificate,
            signature,
            tries1: Cell::new(r),
            tries2: Cell::new(r),
            verify_answer,
            numbering: PinReferenceScheme::Citizen,
            pin2_changed: Cell::new(true),
            in_esign: Cell::new(false),
            qualified_key: Cell::new(false),
            swapped: Cell::new(false),
            selected: Cell::new(Selected::Certificate),
            credentials: RefCell::new(Vec::new()),
            instructions: RefCell::new(Vec::new()),
        })))
    }

    fn served() -> Result<Self, &'static str> {
        Self::new(TRIES_SERVED, StatusWord::Success)
    }

    /// A served card under the organization numbering: it
    /// answers the citizen references "reference data not found".
    fn organizational() -> Result<Self, &'static str> {
        let Self(state) = Self::served()?;
        let state = Rc::try_unwrap(state).map_err(|_| "fresh state")?;
        Ok(Self(Rc::new(State {
            numbering: PinReferenceScheme::Organizational,
            ..state
        })))
    }

    /// A served card under the Estonian eID numbering with a
    /// P-384 signing key matching [`MESSAGE`]: answers both
    /// Estonian PIN 1 and PIN 2 references under the eID
    /// application with the three-try counter and `pin2_changed`
    /// governing `DF 2F`.
    fn estonian_signing(pin2_changed: bool) -> Result<Self, &'static str> {
        let Self(state) = Self::signing()?;
        let state = Rc::try_unwrap(state).map_err(|_| "fresh state")?;
        let tries = PinRetries::from_nibble(PinReferenceScheme::Estonian.pin_retry_limit())
            .ok_or("not a counter value")?;
        Ok(Self(Rc::new(State {
            numbering: PinReferenceScheme::Estonian,
            pin2_changed: Cell::new(pin2_changed),
            tries1: Cell::new(tries),
            tries2: Cell::new(tries),
            ..state
        })))
    }

    /// The P2 byte of every credential command the card saw.
    fn credential_references(&self) -> Vec<u8> {
        self.0.credentials.borrow().clone()
    }

    fn token_info(&self) -> Vec<u8> {
        let serial = if self.0.swapped.get() {
            OTHER_SERIAL
        } else {
            SERIAL
        };
        let tag = |tag: u16| u8::try_from(tag).unwrap_or_default();
        let mut inner = BerEncoder::default();
        let _version = inner.push_tlv(tag(<Integer as BerTag>::TAG), &[TOKEN_INFO_VERSION]);
        let _serial = inner.push_tlv(tag(<OctetString as BerTag>::TAG), serial);
        let mut outer = BerEncoder::default();
        let _sequence = outer.push_tlv(tag(<Sequence as BerTag>::TAG), &inner.finish());
        outer.finish()
    }

    /// The INS byte of every command the card saw, in order.
    fn instructions(&self) -> Vec<u8> {
        self.0.instructions.borrow().clone()
    }

    fn answer(&self, apdu: &[u8]) -> ResponseApdu {
        let ins = apdu.get(INS_INDEX).copied();
        self.0
            .instructions
            .borrow_mut()
            .push(ins.unwrap_or_default());
        if ins == Some(GET_DATA_INS) && self.0.numbering == PinReferenceScheme::Citizen {
            let mut answer = BerEncoder::default();
            let flag = if apdu.get(GET_DATA_REF_OFFSET)
                == Some(&PinReferenceScheme::Citizen.reference(PinSlot::Pin2))
                && !self.0.pin2_changed.get()
            {
                PIN_CHANGED_FLAG_UNCHANGED
            } else {
                PIN_CHANGED_FLAG_CHANGED
            };
            let _flag = answer.push_tlv_tag2(PIN_CHANGED_TAG, &[flag]);
            return respond(answer.finish(), StatusWord::Success);
        }
        if ins == Some(GET_DATA_INS) && self.0.numbering == PinReferenceScheme::Estonian {
            let requested_ref = apdu.get(GET_DATA_REF_OFFSET).copied();
            let pin2_ref = PinReferenceScheme::Estonian.reference(PinSlot::Pin2);
            if requested_ref != Some(pin2_ref) {
                return respond(Vec::new(), StatusWord::ReferenceDataNotFound);
            }
            let flag = if self.0.pin2_changed.get() {
                PIN_CHANGED_FLAG_CHANGED
            } else {
                PIN_CHANGED_FLAG_UNCHANGED
            };
            let mut inner = BerEncoder::default();
            let _ref_tlv = inner.push_tlv(PIN_CONTAINER_REF_TAG, &[pin2_ref]);
            let _changed_tlv = inner.push_tlv_tag2(PIN_CHANGED_TAG, &[flag]);
            let mut outer = BerEncoder::default();
            let _template = outer.push_tlv(PIN_CONTAINER_TEMPLATE_TAG, &inner.finish());
            return respond(outer.finish(), StatusWord::Success);
        }
        if ins == Some(VERIFY_INS) {
            if self.0.numbering == PinReferenceScheme::Estonian {
                let p2 = apdu.get(P2_INDEX).copied();
                let retries = if p2 == Some(PinReferenceScheme::Estonian.reference(PinSlot::Pin1)) {
                    self.0.tries1.get()
                } else if p2 == Some(PinReferenceScheme::Estonian.reference(PinSlot::Pin2)) {
                    self.0.tries2.get()
                } else {
                    return respond(Vec::new(), StatusWord::ReferenceDataNotFound);
                };
                return respond(Vec::new(), StatusWord::PinIncorrect { retries });
            }
            let is_pin2 = apdu.get(P2_INDEX)
                == Some(&PinReferenceScheme::Citizen.reference(PinSlot::Pin2))
                || apdu.get(P2_INDEX)
                    == Some(&PinReferenceScheme::Organizational.reference(PinSlot::Pin2));
            let citizen_reference = [PinSlot::Pin1, PinSlot::Pin2]
                .map(|slot| PinReferenceScheme::Citizen.reference(slot))
                .iter()
                .any(|reference| apdu.get(P2_INDEX) == Some(reference));
            if self.0.numbering == PinReferenceScheme::Organizational && citizen_reference {
                return respond(Vec::new(), StatusWord::ReferenceDataNotFound);
            }
            return respond(
                Vec::new(),
                StatusWord::PinIncorrect {
                    retries: if is_pin2 {
                        self.0.tries2.get()
                    } else {
                        self.0.tries1.get()
                    },
                },
            );
        }
        if ins == Some(SelectByAidNoFci::INS) {
            self.0
                .in_esign
                .set(apdu.get(DATA_INDEX..) == Some(ESIGN_AID));
            let token_info = apdu.get(DATA_INDEX..) == Some(EF_TOKEN_INFO_FID.as_bytes());
            self.0.selected.set(if token_info {
                Selected::TokenInfo
            } else {
                Selected::Certificate
            });
            return respond(Vec::new(), StatusWord::Success);
        }
        if ins == Some(ReadBinary::INS) {
            return self.read_binary(apdu);
        }
        if ins == Some(MSE_INS) {
            self.0
                .qualified_key
                .set(apdu.last() == Some(&ORG_QUALIFIED_KEY_REF));
        }
        if ins == Some(PSO_INS) && apdu.get(P1_INDEX) == Some(&PSO_CDS_P1) {
            // The organization card names its qualified key only
            // with DF.ESIGN current.
            if self.0.numbering == PinReferenceScheme::Organizational
                && self.0.qualified_key.get()
                && !self.0.in_esign.get()
            {
                return respond(Vec::new(), StatusWord::ReferenceDataNotFound);
            }
            return respond(self.0.signature.clone(), StatusWord::Success);
        }
        if ins == Some(PSO_INS) || ins == Some(MSE_INS) {
            return respond(Vec::new(), StatusWord::Success);
        }
        respond(Vec::new(), StatusWord::FileNotFound)
    }

    fn read_binary(&self, apdu: &[u8]) -> ResponseApdu {
        let (Some(&high), Some(&low), Some(&le)) =
            (apdu.get(P1_INDEX), apdu.get(P2_INDEX), apdu.last())
        else {
            return respond(Vec::new(), StatusWord::FileNotFound);
        };
        let file = match self.0.selected.get() {
            Selected::Certificate => self.0.certificate.clone(),
            Selected::TokenInfo => self.token_info(),
        };
        let offset = usize::from(u16::from_be_bytes([high, low]));
        let end = offset.saturating_add(usize::from(le)).min(file.len());
        let body = file.get(offset..end).map_or_else(Vec::new, <[u8]>::to_vec);
        respond(body, StatusWord::Success)
    }
}

impl CardTransport for SyntheticCard {
    type Error = PcscError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        Ok(TransportOutcome::Response(self.answer(command.as_bytes())))
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        let (ins, reference) =
            command.expose_wire(|wire| (wire.get(INS_INDEX).copied(), wire.get(P2_INDEX).copied()));
        self.0
            .instructions
            .borrow_mut()
            .push(ins.unwrap_or_default());
        self.0
            .credentials
            .borrow_mut()
            .push(reference.unwrap_or_default());
        Ok(TransportOutcome::Response(respond(
            Vec::new(),
            self.0.verify_answer,
        )))
    }
}

impl SigningSession for SyntheticCard {
    type Sequence<'a> = Self;

    fn reset_card(&mut self) -> Result<(), PcscError> {
        Ok(())
    }

    fn pin_sequence<R>(
        self,
        body: impl for<'a> FnOnce(Self::Sequence<'a>) -> R,
    ) -> Result<R, PcscError> {
        Ok(body(self))
    }
}

/// Readers and the card in them.
struct SyntheticBackend {
    events: Rc<core::cell::Cell<u32>>,
    remove_after_credential: bool,
    readers: Vec<ReaderInfo>,
    card: SyntheticCard,
}

impl SyntheticBackend {
    fn one_reader(card_present: bool, card: SyntheticCard) -> Self {
        Self {
            events: Rc::default(),
            remove_after_credential: false,
            readers: vec![ReaderInfo {
                id: ReaderId::new(SYNTHETIC_READER.to_owned()),
                card_present,
                card_mute: false,
                card_events: 0,
            }],
            card,
        }
    }
}

impl ReaderBackend for SyntheticBackend {
    type Transport = SyntheticCard;
    type Error = PcscError;

    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        Ok(self.readers.clone())
    }

    fn card_events(&self, _reader: &ReaderId) -> Result<u32, Self::Error> {
        if self.remove_after_credential && !self.card.credential_references().is_empty() {
            return Ok(self.events.get() + 1);
        }
        Ok(self.events.get())
    }

    fn open_exclusive(
        &self,
        _reader: &ReaderId,
        _access: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error> {
        Ok(self.card.clone())
    }
}

/// A boxed PIN prompt.
type Prompt = Box<dyn FnMut(PinRole) -> Result<Vec<u8>, PinEntryError>>;
