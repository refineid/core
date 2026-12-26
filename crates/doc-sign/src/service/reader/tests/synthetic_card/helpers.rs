// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Cell, MSE_INS, PSO_INS, PinSource, Prompt, PromptedPin, Rc, ReaderSignError, ResponseApdu,
    SelectByAidNoFci, SignOptions, SignOutput, SignReport, SignSlot, StatusWord, SyntheticBackend,
    TempDir, VERIFY_INS, sign,
};

/// Synthetic reader name.
pub(super) const SYNTHETIC_READER: &str = "Synthetic Card Reader";

/// Offset of INS in a command APDU (ISO 7816-4 s5.1).
pub(super) const INS_INDEX: usize = 1;

/// Offset of P1 in a command APDU (ISO 7816-4 s5.1).
pub(super) const P1_INDEX: usize = 2;

/// Offset of P2 in a command APDU (ISO 7816-4 s5.1).
pub(super) const P2_INDEX: usize = 3;

/// Length of the CLA INS P1 P2 header (ISO 7816-4 s5.1).
pub(super) const HEADER_LEN: usize = 4;

/// Offset of a short command's data field: the header and `Lc`.
pub(super) const DATA_INDEX: usize = HEADER_LEN + 1;

/// Fill byte of the card's synthetic signature.
pub(super) const ANSWER_FILL: u8 = b'S';

/// The instructions an organization card sees last when it signs
/// with the qualified key: SELECT MF, SELECT DF.ESIGN, the
/// VERIFY's own counter probe, VERIFY PIN 2, MSE:Set and the one
/// inline PSO:CDS.
pub(super) const ORGANIZATIONAL_TAIL: &[u8] = &[
    SelectByAidNoFci::INS,
    SelectByAidNoFci::INS,
    VERIFY_INS,
    VERIFY_INS,
    VERIFY_INS,
    MSE_INS,
    PSO_INS,
];

/// The instructions a citizen card sees last when it signs with
/// the qualified key: the VERIFY's own counter probe, VERIFY
/// PIN 2, MSE:Set, PSO:HASH and the empty PSO:CDS.
pub(super) const CITIZEN_TAIL: &[u8] = &[
    VERIFY_INS,
    GET_DATA_INS,
    GET_DATA_INS,
    VERIFY_INS,
    MSE_INS,
    PSO_INS,
    PSO_INS,
];

/// A PIN counter the retry floor serves (five, four, three or two).
pub(super) const TRIES_SERVED: u8 = 5;

/// A PIN counter the retry floor refuses (one).
pub(super) const TRIES_BELOW_FLOOR: u8 = 1;

/// GET DATA instruction byte (ISO 7816-4 / GED24035_015 section 8.3.4).
pub(super) const GET_DATA_INS: u8 = 0xCB;

/// PIN container template and reference tags (`A0` / `83`, GED24035_015 section 8.3.4).
pub(super) const PIN_CONTAINER_TEMPLATE_TAG: u8 = 0xA0;

pub(super) const PIN_CONTAINER_REF_TAG: u8 = 0x83;

/// Offset of the requested PIN reference inside `GET DATA` (`CLA INS P1 P2 Lc A0 03 83 01 <ref> Le`).
pub(super) const GET_DATA_REF_OFFSET: usize = 9;

/// PIN changed tag (`DF 2F`, GED24035_015 section 8.3.4).
pub(super) const PIN_CHANGED_TAG: u16 = 0xDF2F;

pub(super) const PIN_CHANGED_FLAG_UNCHANGED: u8 = 0x00;

pub(super) const PIN_CHANGED_FLAG_CHANGED: u8 = 0x01;

/// The counter a refused VERIFY reports.
pub(super) const TRIES_AFTER_WRONG: u8 = 4;

/// The certificate the card holds in every slot: a public root
/// standing in for the card's own.
pub(super) fn certificate_der() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/dvv-gov-root-ca-g3-rsa.der"
    ))
    .expect("read dvv RSA root test vector")
}

/// `TokenInfo.version` of the synthetic card.
pub(super) const TOKEN_INFO_VERSION: u8 = 0;

/// The synthetic card's serial, and the one a swapped card has.
pub(super) const SERIAL: &[u8] = b"SYNTHETIC0001";

pub(super) const OTHER_SERIAL: &[u8] = b"SYNTHETIC0002";

/// A synthetic PIN in the shape every PIN role accepts.
pub(super) const SYNTHETIC_PIN: &[u8] = b"123456";

/// Synthetic message to sign.
pub(super) const MESSAGE: &[u8] = b"synthetic message";

/// Seed of the signing card's synthetic key.
pub(super) const SIGNING_SEED: &[u8] = b"synthetic signing card";

/// Serial and name of the signing card's certificate.
pub(super) const CERTIFICATE_SERIAL: u8 = 1;

pub(super) const SIGNER_NAME: &str = "Synthetic Signer";

/// First day of the certificate's validity.
pub(super) const FIRST_DAY: u8 = 1;

pub(super) fn respond(body: Vec<u8>, status: StatusWord) -> ResponseApdu {
    let [sw1, sw2] = status.as_u16().to_be_bytes();
    ResponseApdu { body, sw1, sw2 }
}

/// A PIN source that counts its prompts and runs `during` inside
/// each one.
pub(super) fn counting(during: impl Fn() + 'static) -> (PromptedPin<Prompt>, Rc<Cell<usize>>) {
    let asked = Rc::new(Cell::new(0_usize));
    let counter = Rc::clone(&asked);
    let source = PromptedPin::new(Box::new(move |_role| {
        counter.set(counter.get().saturating_add(1));
        during();
        Ok(SYNTHETIC_PIN.to_vec())
    }) as Prompt);
    (source, asked)
}

pub(super) fn sign_on(
    backend: &SyntheticBackend,
    slot: SignSlot,
    pin: &mut dyn PinSource,
) -> Result<Result<SignReport, ReaderSignError>, Box<dyn core::error::Error>> {
    let dir = TempDir::new("sign-pin-late")?;
    let input = dir.write("message.txt", MESSAGE)?;
    let options = SignOptions {
        input,
        output: SignOutput::At(dir.path().join("signature.bin")),
        slot,
        save_cert: None,
        reader_filter: None,
        can: None,
        expected_serial: None,
        document: None,
    };
    Ok(sign(backend, options, pin))
}

/// The synthetic card cannot make a signature that verifies, so a
/// flow that got past VERIFY ends at local verify.
pub(super) fn passed_verify(result: &Result<SignReport, ReaderSignError>) -> bool {
    matches!(
        result,
        Err(ReaderSignError::LocalVerifyFailed(_) | ReaderSignError::UnexpectedSignatureLength(_))
    )
}
