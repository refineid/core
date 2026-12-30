// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared scripted transport, constants, and APDU wire builders for `sign_flow`.

use refineid_apdu::iso7816::{
    SelectByAidNoFci, SelectFile, SelectFileResponseMode, SelectFileTarget,
};
use refineid_apdu::{
    Aid, ApduClass, CardTransport, CommandApdu, CredentialCommand, FileId, PinRetries,
    ResponseApdu, StatusWord, TransportOutcome,
};
use refineid_auth::verify::{VERIFY_INS, VERIFY_P1};
use refineid_auth::{PIN_STORED_LENGTH, Pin2, PinReferenceScheme, PinSlot, UnvalidatedSecret};
use refineid_pkcs15::ESIGN_AID;
use refineid_sign::commands::{
    ExternalHashValue, MseSet, PsoComputeDigitalSignature, PsoHashExternal, SignatureAlgRef,
    expected_length_le,
};
use refineid_sign::{
    ECDSA_P256_SIG_BYTES, ECDSA_P384_SIG_BYTES, KeyRef, RSA_3072_SIG_BYTES, SignScheme,
};

/// Digest filler byte for the fixtures.
pub(crate) const DIGEST_FILL: u8 = 0x5A;
/// Signature filler byte for the fixtures.
pub(crate) const SIG_FILL: u8 = 0xC3;
/// The counter a refused VERIFY reports.
pub(crate) const TRIES_AFTER_WRONG: u8 = 4;
/// The counter of a pristine PIN 2, which the retry floor serves.
pub(crate) const TRIES_PRISTINE: u8 = 5;
/// The counter of a pristine Estonian PIN 2, which the retry floor serves.
pub(crate) const ESTONIAN_TRIES_PRISTINE: u8 = 3;
/// The lowest counter the retry floor serves (two tries left).
pub(crate) const ESTONIAN_TRIES_FLOOR: u8 = 2;
/// The highest counter the retry floor refuses (the last try).
pub(crate) const TRIES_BELOW_FLOOR: u8 = 1;
/// Expected raw `r || s` byte width of a P-256 ECDSA signature, pinned
/// independently of [`ECDSA_P256_SIG_BYTES`] in the wire test.
pub(crate) const EXPECTED_P256_SIG_LEN: usize = 64;
/// Expected short-form `Le` byte for a 64-byte P-256 ECDSA signature.
pub(crate) const EXPECTED_P256_LE: u8 = 0x40;

/// GET DATA instruction byte (ISO 7816-4 / GED24035_015 section 8.3.4).
const GET_DATA_INS: u8 = 0xCB;
/// GET DATA P1/P2/Le bytes for the PIN-container query. FINEID S1 v4.2 section 3.15.2, GET DATA for PIN information.
const GET_DATA_P1: u8 = 0x00;
/// FINEID S1 v4.2 section 3.15.2, GET DATA for PIN information.
const GET_DATA_P2: u8 = 0xFF;
const GET_DATA_LE: u8 = 0x00;
const PIN_CONTAINER_TEMPLATE_TAG: u8 = 0xA0;
const PIN_CONTAINER_TEMPLATE_LEN: u8 = 3;
const PIN_CONTAINER_REF_TAG: u8 = 0x83;
const PIN_CONTAINER_REF_LEN: u8 = 1;
const PIN_CHANGED_TAG_HIGH: u8 = 0xDF;
const PIN_CHANGED_TAG_LOW: u8 = 0x2F;
const PIN_CHANGED_LEN: u8 = 1;
const PIN_CHANGED_FLAG_UNCHANGED: u8 = 0x00;
const PIN_CHANGED_FLAG_CHANGED: u8 = 0x01;
const GET_DATA_LC: u8 = 5;

/// A synthetic PIN 2 in the shape both numberings accept.
const SYNTHETIC_PIN2: &[u8] = b"135790";

pub(crate) fn success(body: Vec<u8>) -> ResponseApdu {
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    ResponseApdu { body, sw1, sw2 }
}

pub(crate) fn status(sw: StatusWord) -> ResponseApdu {
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    ResponseApdu {
        body: vec![],
        sw1,
        sw2,
    }
}

pub(crate) fn mse_wire(scheme: SignScheme, alg: SignatureAlgRef, key: KeyRef) -> Vec<u8> {
    MseSet {
        alg_ref: alg,
        key_ref: key
            .reference(scheme)
            .expect("supported key under signing scheme"),
    }
    .into_apdu()
    .expect("MSE:Set encodes")
    .as_bytes()
    .to_vec()
}

pub(crate) fn pso_hash_wire(hash: ExternalHashValue) -> Vec<u8> {
    PsoHashExternal { hash }
        .into_apdu()
        .expect("PSO:HASH encodes")
        .as_bytes()
        .to_vec()
}

pub(crate) fn pso_cds_empty_wire(le: u8) -> Vec<u8> {
    PsoComputeDigitalSignature.into_apdu(le).as_bytes().to_vec()
}

pub(crate) fn pso_cds_inline_wire(hash: ExternalHashValue, le: u8) -> Vec<u8> {
    PsoComputeDigitalSignature
        .into_apdu_with_digest(hash, le)
        .expect("inline PSO:CDS encodes")
        .as_bytes()
        .to_vec()
}

/// The expected-length Le for an RSA-3072 signature: it exceeds the short
/// form, so the maximum encoding.
pub(crate) fn rsa_le() -> u8 {
    expected_length_le(RSA_3072_SIG_BYTES)
}

/// The expected-length Le for a P-384 ECDSA signature: it fits the short
/// form, so its exact length.
pub(crate) fn ecdsa_le() -> u8 {
    expected_length_le(ECDSA_P384_SIG_BYTES)
}

/// The expected-length Le for a P-256 ECDSA signature: it fits the short
/// form, so its exact length.
pub(crate) fn ecdsa_p256_le() -> u8 {
    expected_length_le(ECDSA_P256_SIG_BYTES)
}

/// Which transport path a scripted command must arrive on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Path {
    /// The plain path: every signing and selection command.
    Plain,
    /// The credential path: VERIFY carrying the PIN.
    Credential,
}

/// A transport that checks each command, and the path it arrives on,
/// against a scripted expectation and returns the paired response.
#[derive(Debug)]
pub(crate) struct Scripted {
    steps: Vec<(Path, Vec<u8>, ResponseApdu)>,
    cursor: usize,
}

impl Scripted {
    /// A script of plain-path commands only.
    pub(crate) fn new(steps: Vec<(Vec<u8>, ResponseApdu)>) -> Self {
        Self::with_paths(
            steps
                .into_iter()
                .map(|(wire, response)| (Path::Plain, wire, response))
                .collect(),
        )
    }

    pub(crate) fn with_paths(steps: Vec<(Path, Vec<u8>, ResponseApdu)>) -> Self {
        Self { steps, cursor: 0 }
    }

    pub(crate) fn drained(&self) -> bool {
        self.cursor == self.steps.len()
    }

    fn answer(&mut self, path: Path, wire: &[u8]) -> Result<TransportOutcome, String> {
        let (expected_path, expected, response) = self
            .steps
            .get(self.cursor)
            .ok_or_else(|| format!("script exhausted at step {}", self.cursor))?;
        if *expected_path != path || expected != wire {
            return Err(format!("unexpected command at step {}", self.cursor));
        }
        self.cursor += 1;
        Ok(TransportOutcome::Response(response.clone()))
    }
}

impl CardTransport for Scripted {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.answer(Path::Plain, command.as_bytes())
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        let wire = command.expose_wire(<[u8]>::to_vec);
        self.answer(Path::Credential, &wire)
    }
}

pub(crate) fn pin2() -> Pin2 {
    Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(SYNTHETIC_PIN2.to_vec()))
        .expect("valid PIN 2 fixture")
}

/// SELECT MF by its file identifier, the first variant the directory
/// walk tries.
pub(crate) fn select_mf_wire() -> Vec<u8> {
    SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AnyByFileId(Some(FileId::MF)),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

/// SELECT DF.ESIGN by its published name.
pub(crate) fn select_esign_by_name_wire() -> Vec<u8> {
    SelectByAidNoFci {
        aid: Aid::from_slice(ESIGN_AID).expect("the published name is an AID"),
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

/// The counter-safe probe of PIN 2 under `scheme`: a VERIFY header with
/// no data field, which every VERIFY carrying PIN 2 sends first.
pub(crate) fn probe_pin2_wire(scheme: PinReferenceScheme) -> Vec<u8> {
    vec![
        ApduClass::Plain.as_byte(),
        VERIFY_INS,
        VERIFY_P1,
        scheme.reference(PinSlot::Pin2),
    ]
}

/// The probe's answer at `tries` left, a count the retry floor serves.
pub(crate) fn probe_served(tries: u8) -> ResponseApdu {
    status(StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(tries).expect("counter value"),
    })
}

/// VERIFY PIN 2 under `scheme`: the organizational card is sent the bare
/// digits, citizen and Estonian cards the block padded to the stored length.
pub(crate) fn verify_pin2_wire(scheme: PinReferenceScheme) -> Vec<u8> {
    let mut body = SYNTHETIC_PIN2.to_vec();
    if matches!(
        scheme,
        PinReferenceScheme::Citizen | PinReferenceScheme::Estonian
    ) {
        body.resize(PIN_STORED_LENGTH, scheme.pad().octet());
    }
    let mut wire = vec![
        ApduClass::Plain.as_byte(),
        VERIFY_INS,
        VERIFY_P1,
        scheme.reference(PinSlot::Pin2),
        u8::try_from(body.len()).expect("a PIN block fits a short Lc"),
    ];
    wire.extend_from_slice(&body);
    wire
}

pub(crate) fn get_data_pin2_wire(scheme: PinReferenceScheme) -> Vec<u8> {
    get_data_pin_wire(scheme, PinSlot::Pin2)
}

fn get_data_pin_wire(scheme: PinReferenceScheme, slot: PinSlot) -> Vec<u8> {
    vec![
        ApduClass::Plain.as_byte(),
        GET_DATA_INS,
        GET_DATA_P1,
        GET_DATA_P2,
        GET_DATA_LC,
        PIN_CONTAINER_TEMPLATE_TAG,
        PIN_CONTAINER_TEMPLATE_LEN,
        PIN_CONTAINER_REF_TAG,
        PIN_CONTAINER_REF_LEN,
        scheme.reference(slot),
        GET_DATA_LE,
    ]
}

pub(crate) fn configured_pin(slot: PinSlot) -> (Path, Vec<u8>, ResponseApdu) {
    (
        Path::Plain,
        get_data_pin_wire(PinReferenceScheme::Citizen, slot),
        success(df2f_body(true)),
    )
}

pub(crate) fn organizational_pin1() -> (Path, Vec<u8>, ResponseApdu) {
    (
        Path::Plain,
        vec![
            ApduClass::Plain.as_byte(),
            VERIFY_INS,
            VERIFY_P1,
            PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
        ],
        success(Vec::new()),
    )
}

pub(crate) fn df2f_body(changed: bool) -> Vec<u8> {
    vec![
        PIN_CHANGED_TAG_HIGH,
        PIN_CHANGED_TAG_LOW,
        PIN_CHANGED_LEN,
        if changed {
            PIN_CHANGED_FLAG_CHANGED
        } else {
            PIN_CHANGED_FLAG_UNCHANGED
        },
    ]
}
