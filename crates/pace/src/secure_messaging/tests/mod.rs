// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    AES_BLOCK, Aes256Key, LE_ALL_BYTES, PaceSession, SM_READ_BINARY_MAX_LE, SessionKeys, SmError,
    SmTransport, Ssc, TAG_CRYPTOGRAM, TAG_CRYPTOGRAM_ODD, TAG_MAC, TAG_PROTECTED_STATUS,
    aes256_cbc_encrypt_no_padding, aes256_cmac_truncated, aes256_ecb_encrypt_block,
    decode_short_apdu, iso7816_4_pad, iso7816_4_unpad, split_protected_read,
};

pub(super) use crate::handshake::OpenedByCan;

pub(super) use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CommandHeader, CredentialCommand, ResponseApdu,
    StatusWord, TransportOutcome,
};

mod part_1;

mod part_2;

mod extended;

/// Non-sentinel test encryption key filler.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test key fixture.
const K_ENC_FILL: u8 = 0x42;

/// Non-sentinel test authentication key filler.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test key fixture.
const K_MAC_FILL: u8 = 0x77;

/// Test key length in bytes.
const KEY_LEN: usize = 32;

/// A warning status word the card can return with a protected body. ISO/IEC 7816-4 response status bytes SW1 and SW2.
const WARNING_SW: u16 = 0x6282;

/// Counter steps a full command-and-response exchange takes.
const EXCHANGE_STEPS: u32 = 2;

/// A parameter byte of zero.
const P_ZERO: u8 = 0x00;

/// READ BINARY instruction. ISO/IEC 7816-4 READ BINARY.
const READ_BINARY_INS: u8 = 0xB0;

/// SELECT instruction. ISO/IEC 7816-4 SELECT FILE.
const SELECT_INS: u8 = 0xA4;

/// SELECT P1 for an EF under the current directory. ISO/IEC 7816-4 SELECT FILE.
const SELECT_EF_P1: u8 = 0x02;

/// SELECT P2 requesting no response data. ISO/IEC 7816-4 SELECT FILE.
const NO_RESPONSE_P2: u8 = 0x0C;

/// A two-byte read length.
const READ_LE_TWO: u8 = 0x02;

/// A synthetic file-identifier high byte.
const FID_HIGH: u8 = 0x50;

/// A synthetic file-identifier low byte.
const FID_LOW: u8 = 0x31;

/// Status-word length in bytes. ISO/IEC 7816-4 response trailer (SW1 and SW2).
const SW_LEN: usize = 2;

/// A decrypted response payload; the ASCII value is synthetic.
const RESPONSE_PAYLOAD: &[u8] = b"TEST";

/// A short decrypted response payload; the ASCII value is synthetic.
const SHORT_PAYLOAD: &[u8] = b"hi";

/// A command data field; the ASCII value is synthetic.
const COMMAND_DATA: &[u8] = b"go";

/// A case-2 expected-length fixture.
const CASE2_LE: u8 = 0x10;

/// A synthetic data-carrying instruction. ISO/IEC 7816-4 command header, synthetic fixture field.
const DATA_INS: u8 = 0x20;

/// The length octet for the case fixtures: [`CASE_DATA`]'s length.
const CASE_LC: u8 = 0x04;

/// A data field for the case fixtures; the ASCII value is synthetic.
const CASE_DATA: &[u8] = b"data";

/// Case-1 fixture APDU: header only.
const CASE1_APDU: &[u8] = &[P_ZERO, SELECT_INS, P_ZERO, P_ZERO];

/// Case-2 fixture APDU: header and expected length.
const CASE2_APDU: &[u8] = &[P_ZERO, READ_BINARY_INS, P_ZERO, P_ZERO, CASE2_LE];

/// Case-3 fixture APDU: header, length, and the data field.
fn case3_apdu() -> Vec<u8> {
    let mut wire = vec![P_ZERO, DATA_INS, P_ZERO, P_ZERO, CASE_LC];
    wire.extend_from_slice(CASE_DATA);
    wire
}

/// Case-4 fixture APDU: the case-3 body followed by the expected
/// length.
fn case4_apdu() -> Vec<u8> {
    let mut wire = case3_apdu();
    wire.push(P_ZERO);
    wire
}

/// A SELECT-EF plain command for the class-check test.
const SELECT_EF_APDU: &[u8] = &[
    P_ZERO,
    SELECT_INS,
    SELECT_EF_P1,
    NO_RESPONSE_P2,
    READ_LE_TWO,
    FID_HIGH,
    FID_LOW,
];

fn read_binary_header() -> CommandHeader {
    CommandHeader {
        class: ApduClass::Plain,
        instruction: READ_BINARY_INS,
        p1: P_ZERO,
        p2: P_ZERO,
    }
}

fn session() -> PaceSession<OpenedByCan> {
    PaceSession {
        keys: SessionKeys {
            k_enc: Aes256Key::from_bytes([K_ENC_FILL; KEY_LEN]).expect("non-sentinel key"),
            k_mac: Aes256Key::from_bytes([K_MAC_FILL; KEY_LEN]).expect("non-sentinel key"),
            ssc: Ssc::default(),
        },
        opened_by: OpenedByCan(()),
    }
}

/// A transport that hands back one prepared response.
struct FixedResponse {
    response: Option<ResponseApdu>,
}

impl CardTransport for FixedResponse {
    type Error = String;

    fn transmit(&mut self, _command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.response
            .take()
            .map(TransportOutcome::Response)
            .ok_or_else(|| "fixed response already consumed".to_owned())
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("no credential in this test".to_owned())
    }
}

/// A transport that never answers; used to drive wrap and unwrap
/// directly.
struct Null;

impl CardTransport for Null {
    type Error = String;

    fn transmit(&mut self, _command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        Err("null transport".to_owned())
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("null transport".to_owned())
    }
}

/// Build a card-side response for a body the terminal will decrypt,
/// mirroring the unwrap inverse: the counter is stepped, the body is
/// encrypted, and the objects are authenticated.
fn card_response(counter_steps: u32, payload: &[u8], sw: StatusWord) -> Vec<u8> {
    let mut ssc = Ssc::default();
    for _step in 0..counter_steps {
        ssc.increment();
    }
    let k_enc = [K_ENC_FILL; KEY_LEN];
    let k_mac = [K_MAC_FILL; KEY_LEN];
    let padded = iso7816_4_pad(payload);
    let block_iv = aes256_ecb_encrypt_block(&k_enc, ssc.as_bytes());
    let cipher = aes256_cbc_encrypt_no_padding(&k_enc, &block_iv, &padded)
        .expect("padded payload is aligned");
    let mut value = vec![super::PADDING_INDICATOR];
    value.extend_from_slice(cipher.as_bytes());
    let cryptogram = refineid_ber::tlv(TAG_CRYPTOGRAM, &value).expect("encodes");
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    let status = refineid_ber::tlv(TAG_PROTECTED_STATUS, &[sw1, sw2]).expect("encodes");

    let mut mac_input = Vec::new();
    mac_input.extend_from_slice(ssc.as_bytes());
    mac_input.extend_from_slice(&cryptogram);
    mac_input.extend_from_slice(&status);
    let mac_input = iso7816_4_pad(&mac_input);
    let tag = aes256_cmac_truncated(&k_mac, &mac_input);
    let mac_object = refineid_ber::tlv(TAG_MAC, tag.as_bytes()).expect("encodes");

    let mut body = Vec::new();
    body.extend_from_slice(&cryptogram);
    body.extend_from_slice(&status);
    body.extend_from_slice(&mac_object);
    body
}

fn success_bytes() -> [u8; SW_LEN] {
    StatusWord::Success.as_u16().to_be_bytes()
}

/// Total length the fragmentation tests request: one byte over
/// the fragment ceiling, so every split test covers a full first
/// fragment plus a remainder.
const SPLIT_TOTAL_LE: u8 = 0xE0;

/// Second-fragment length for a full-size split.
const SECOND_FRAGMENT_LEN: usize = SPLIT_TOTAL_LE as usize - SM_READ_BINARY_MAX_LE as usize;

/// Nonzero direct offset high byte for the split tests.
const SPLIT_OFFSET_HIGH: u8 = 0x01;

/// P1 selecting short file identifier 2 at offset high 0. ISO/IEC 7816-4 READ BINARY.
const SFI_PROBE_P1: u8 = 0x90;

/// Direct offset high byte whose fragment would leave the
/// fifteen-bit form.
const OVERFLOW_OFFSET_HIGH: u8 = 0x7F;

/// P1 whose SFI fragment would leave the eleven-bit form: short
/// file identifier 2 at offset high 7 with the low byte at the
/// fragment ceiling. ISO/IEC 7816-4 READ BINARY.
const SFI_OVERFLOW_P1: u8 = 0x97;

/// Transmit count for one unfragmented exchange.
const SINGLE_EXCHANGE_COUNT: usize = 1;

/// Transmit count for one fragmented exchange.
const FRAGMENTED_EXCHANGE_COUNT: usize = 2;

/// First-fragment payload filler.
const FIRST_FILL: u8 = 0x41;

/// Second-fragment payload filler.
const SECOND_FILL: u8 = 0x43;

/// Bytes past a full fragment a 61xx surplus may add.
const SURPLUS_EXTRA_LEN: usize = 12;

fn read_command(p1: u8, p2: u8, le: u8) -> CommandApdu {
    CommandApdu::case_2(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: READ_BINARY_INS,
            p1,
            p2,
        },
        le,
    )
}

/// Le index in a raw case-2 command under test.
const LE_INDEX_TEST: usize = 4;

/// P1 index in a raw case-2 command under test. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P1_INDEX_TEST: usize = 2;

/// P2 index in a raw case-2 command under test. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P2_INDEX_TEST: usize = 3;

/// A transport replaying scripted outcomes while recording every
/// command it receives.
struct ScriptedInner {
    script: Vec<TransportOutcome>,
    seen: Vec<Vec<u8>>,
}

impl CardTransport for ScriptedInner {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.seen.push(command.as_bytes().to_vec());
        self.script
            .get(self.seen.len() - 1)
            .cloned()
            .ok_or_else(|| "script exhausted".to_owned())
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("no credential in this test".to_owned())
    }
}

/// The protected Le byte a wrapped command carries in its
/// expected-length object.
fn protected_le(wire: &[u8]) -> Option<u8> {
    const LEN_OCTET_SKIP: usize = 2;
    let at = wire
        .iter()
        .position(|byte| *byte == super::TAG_PROTECTED_LE)?;
    wire.get(at + LEN_OCTET_SKIP).copied()
}

fn scripted_response(payload: &[u8], steps: u32) -> TransportOutcome {
    let [sw1, sw2] = success_bytes();
    TransportOutcome::Response(ResponseApdu {
        body: card_response(steps, payload, StatusWord::Success),
        sw1,
        sw2,
    })
}

/// Odd instruction GET DATA for test verification. ISO/IEC 7816-4 GET DATA.
const GET_DATA_ODD_INS: u8 = 0xCB;

fn card_odd_response(counter_steps: u32, payload: &[u8], sw: StatusWord) -> Vec<u8> {
    let mut ssc = Ssc::default();
    for _step in 0..counter_steps {
        ssc.increment();
    }
    let k_enc = [K_ENC_FILL; KEY_LEN];
    let k_mac = [K_MAC_FILL; KEY_LEN];
    let padded = iso7816_4_pad(payload);
    let block_iv = aes256_ecb_encrypt_block(&k_enc, ssc.as_bytes());
    let cipher = aes256_cbc_encrypt_no_padding(&k_enc, &block_iv, &padded)
        .expect("padded payload is aligned");
    let cryptogram = refineid_ber::tlv(TAG_CRYPTOGRAM_ODD, cipher.as_bytes()).expect("encodes");
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    let status = refineid_ber::tlv(TAG_PROTECTED_STATUS, &[sw1, sw2]).expect("encodes");

    let mut mac_input = Vec::new();
    mac_input.extend_from_slice(ssc.as_bytes());
    mac_input.extend_from_slice(&cryptogram);
    mac_input.extend_from_slice(&status);
    let mac_input = iso7816_4_pad(&mac_input);
    let tag = aes256_cmac_truncated(&k_mac, &mac_input);
    let mac_object = refineid_ber::tlv(TAG_MAC, tag.as_bytes()).expect("encodes");

    let mut body = Vec::new();
    body.extend_from_slice(&cryptogram);
    body.extend_from_slice(&status);
    body.extend_from_slice(&mac_object);
    body
}
