// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use refineid_apdu::iso7816::{ReadBinary, SelectFile};

pub(super) use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
    TransportOutcome,
};

pub(super) use refineid_ber::{BerEncoder, BerTag, BitString, Integer, OctetString, Sequence};

pub(super) use refineid_pkcs15::{AuthenticationObjects, PasswordLengthRange};

pub(super) use crate::activation::{
    ActivationCode, ActivationScheme, GET_DATA_INS, PIN_CONTAINER_REF_TAG,
    PIN_CONTAINER_TEMPLATE_TAG, PIN_POLICY_LEN, PIN_POLICY_MAX_LENGTH_OFFSET,
    PIN_POLICY_MIN_LENGTH_OFFSET, PIN_POLICY_TAG,
};

pub(super) use crate::manage::ManageOutcome;

pub(super) use crate::verify::{AuthError, PinSlot, VERIFY_INS};

pub(super) use super::{
    CardLengthSource, CardPinLengths, ListedLength, PinLengthRefusal, SPECIFIC_REFERENCE_BIT,
};

pub(super) use crate::credentials::{
    CredentialRole, FINEID_PIN1_MIN_LENGTH, FINEID_PIN2_MIN_LENGTH, PIN_MAX_LENGTH, PIN_MIN_LENGTH,
    PUK_MAX_LENGTH, PUK_MIN_LENGTH, Pin1, Pin2, Puk, UnvalidatedSecret,
};

pub(super) use crate::verify::{
    PIN1_REFERENCE, PIN1_REFERENCE_ORGANIZATIONAL, PIN2_REFERENCE, PIN2_REFERENCE_ORGANIZATIONAL,
    PUK_REFERENCE, PUK_REFERENCE_ORGANIZATIONAL, PinReferenceScheme,
};

mod part_1;

mod part_2;

/// `pwdType` `ascii-numeric(1)` (ISO/IEC 7816-15).
const ASCII_NUMERIC: u8 = 1;

/// ASN.1 universal `ENUMERATED`.
const ENUMERATED_TAG: u8 = 0x0A;

/// `typeAttributes [1]`, constructed.
const TYPE_ATTRIBUTES_TAG: u8 = 0xA1;

/// `pwdReference [0]`.
const PWD_REFERENCE_TAG: u8 = 0x80;

/// `pwdFlags` content: no unused bits, then one flag octet with no
/// flag set; the flags are not consulted.
const FLAGS_UNUSED_BITS: u8 = 0;

const FLAGS_OCTET: u8 = 0;

/// The stored length FINEID password objects list.
const STORED_LENGTH: u8 = 12;

/// An older organization card's PIN 1 maximum.
const OLDER_ORGANIZATION_MAX: u8 = 8;

/// The Cosmo X organization card's PIN 1 minimum and maximum.
const ORGANIZATION_PIN1_MIN: u8 = 4;

const ORGANIZATION_PIN1_MAX: u8 = 12;

/// A card-listed PIN 2 minimum below the role type's.
const SHORT_PIN2_MIN: u8 = 4;

/// A card-listed range below the PIN role types' minimum.
const BELOW_CAPACITY_MIN: u8 = 2;

const BELOW_CAPACITY_MAX: u8 = 3;

/// A card-listed maximum above the role types' capacity.
const LONG_MAX: u8 = 16;

/// A reference no FINEID numbering uses.
const UNKNOWN_REFERENCE: u8 = 0x15;

/// Citizen password-object minimums (FINEID S4-1 v4.2 section 8.1.5).
const CITIZEN_PIN1_MIN: u8 = 4;

const CITIZEN_PIN2_MIN: u8 = 6;

const CITIZEN_PUK_MIN: u8 = 8;

fn integer(value: u8) -> Vec<u8> {
    if value.leading_zeros() == 0 {
        vec![0, value]
    } else {
        vec![value]
    }
}

fn object(reference: u8, min: u8, stored: u8, max: Option<u8>) -> Vec<u8> {
    let integer_tag = u8::try_from(<Integer as BerTag>::TAG).expect("one octet");
    let sequence_tag = u8::try_from(<Sequence as BerTag>::TAG).expect("one octet");
    let mut fields = BerEncoder::default();
    fields
        .push_tlv(
            u8::try_from(<BitString as BerTag>::TAG).expect("one octet"),
            &[FLAGS_UNUSED_BITS, FLAGS_OCTET],
        )
        .expect("encodes");
    fields
        .push_tlv(ENUMERATED_TAG, &[ASCII_NUMERIC])
        .expect("encodes");
    fields
        .push_tlv(integer_tag, &integer(min))
        .expect("encodes");
    fields
        .push_tlv(integer_tag, &integer(stored))
        .expect("encodes");
    if let Some(max) = max {
        fields
            .push_tlv(integer_tag, &integer(max))
            .expect("encodes");
    }
    fields
        .push_tlv(PWD_REFERENCE_TAG, &integer(reference))
        .expect("encodes");
    let mut typed = BerEncoder::default();
    typed
        .push_tlv(sequence_tag, &fields.finish())
        .expect("encodes");
    let mut class = BerEncoder::default();
    class
        .push_tlv(
            u8::try_from(<OctetString as BerTag>::TAG).expect("one octet"),
            &[reference],
        )
        .expect("encodes");
    let mut body = BerEncoder::default();
    body.push_tlv(sequence_tag, &[]).expect("encodes");
    body.push_tlv(sequence_tag, &class.finish())
        .expect("encodes");
    body.push_tlv(TYPE_ATTRIBUTES_TAG, &typed.finish())
        .expect("encodes");
    let mut outer = BerEncoder::default();
    outer
        .push_tlv(sequence_tag, &body.finish())
        .expect("encodes");
    outer.finish()
}

fn directory(objects: &[Vec<u8>]) -> AuthenticationObjects {
    AuthenticationObjects::parse(&objects.concat()).expect("fixture parses")
}

fn range(min: u8, max: u8) -> PasswordLengthRange {
    PasswordLengthRange::new(min, max).expect("valid range")
}

fn from_directory(
    numbering: PinReferenceScheme,
    objects: &AuthenticationObjects,
) -> CardPinLengths {
    CardPinLengths::from_card(numbering, Some(objects), |_| None)
}

fn listed_from_directory(range: PasswordLengthRange) -> ListedLength {
    ListedLength::Listed {
        range,
        source: CardLengthSource::AuthenticationObjectDirectory,
    }
}

fn citizen_directory() -> AuthenticationObjects {
    directory(&[
        object(PIN1_REFERENCE, CITIZEN_PIN1_MIN, STORED_LENGTH, None),
        object(PIN2_REFERENCE, CITIZEN_PIN2_MIN, STORED_LENGTH, None),
        object(PUK_REFERENCE, CITIZEN_PUK_MIN, STORED_LENGTH, None),
    ])
}

fn secret(length: usize) -> UnvalidatedSecret {
    UnvalidatedSecret::from_owned_bytes(vec![b'5'; length])
}

/// A card simulation for the session tests: SELECT succeeds when the
/// card has an EF.AOD, READ BINARY serves it, GET DATA serves the
/// PIN policy of the references listed, the counter-safe probes
/// resolve the numbering, and credential commands succeed.
struct SimulatedCard {
    numbering: PinReferenceScheme,
    aod: Option<Vec<u8>>,
    policies: Vec<(u8, PasswordLengthRange)>,
    get_data_references: Vec<u8>,
    credential_commands: usize,
    plain_commands: usize,
}

impl SimulatedCard {
    fn new(numbering: PinReferenceScheme, aod: Option<Vec<u8>>) -> Self {
        Self {
            numbering,
            aod,
            policies: Vec::new(),
            get_data_references: Vec::new(),
            credential_commands: 0,
            plain_commands: 0,
        }
    }

    fn policy_body(reference: u8, lengths: PasswordLengthRange) -> Vec<u8> {
        let mut policy = vec![0_u8; PIN_POLICY_LEN];
        policy[PIN_POLICY_MIN_LENGTH_OFFSET] = u8::try_from(lengths.min()).expect("fits");
        policy[PIN_POLICY_MAX_LENGTH_OFFSET] = u8::try_from(lengths.max()).expect("fits");
        let mut inner = BerEncoder::default();
        inner
            .push_tlv(PIN_CONTAINER_REF_TAG, &[reference])
            .expect("encodes");
        inner
            .push_tlv_tag2(PIN_POLICY_TAG, &policy)
            .expect("encodes");
        let mut outer = BerEncoder::default();
        outer
            .push_tlv(PIN_CONTAINER_TEMPLATE_TAG, &inner.finish())
            .expect("encodes");
        outer.finish()
    }
}

/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const INS_INDEX: usize = 1;

/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P1_INDEX: usize = 2;

/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P2_INDEX: usize = 3;

/// Wire offset of the GET DATA PIN reference: header, Lc, template
/// tag and length, reference tag and length.
const GET_DATA_REFERENCE_INDEX: usize = 9;

/// Wire offset of READ BINARY's Le in a case 2 command.
const READ_LE_INDEX: usize = 4;

/// Retry count of a pristine credential.
const PRISTINE: u8 = 5;

/// A cut inside the first password object.
const TRUNCATED_LENGTH: usize = 7;

fn reply(body: Vec<u8>, sw: StatusWord) -> TransportOutcome {
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
}

impl CardTransport for SimulatedCard {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.plain_commands += 1;
        let wire = command.as_bytes();
        match wire[INS_INDEX] {
            SelectFile::INS => Ok(reply(
                Vec::new(),
                if self.aod.is_some() {
                    StatusWord::Success
                } else {
                    StatusWord::FileNotFound
                },
            )),
            ReadBinary::INS => {
                let aod = self.aod.as_deref().unwrap_or_default();
                let offset = usize::from(u16::from_be_bytes([wire[P1_INDEX], wire[P2_INDEX]]));
                let want = usize::from(wire[READ_LE_INDEX]);
                let end = aod.len().min(offset + want);
                Ok(reply(
                    aod.get(offset..end).unwrap_or_default().to_vec(),
                    StatusWord::Success,
                ))
            }
            GET_DATA_INS => {
                let reference = wire[GET_DATA_REFERENCE_INDEX];
                self.get_data_references.push(reference);
                if self.policies.is_empty()
                    && let Some(configured) = crate::activation::configured_response(command)
                {
                    return Ok(configured);
                }
                let policy = self
                    .policies
                    .iter()
                    .find(|(listed, _)| *listed == reference)
                    .map(|(_, lengths)| Self::policy_body(reference, *lengths));
                Ok(match policy {
                    Some(body) => reply(body, StatusWord::Success),
                    None => reply(Vec::new(), StatusWord::FileNotFound),
                })
            }
            VERIFY_INS => {
                let p2 = wire[P2_INDEX];
                let known = p2 == self.numbering.reference(PinSlot::Pin1)
                    || p2 == self.numbering.reference(PinSlot::Pin2)
                    || p2 == self.numbering.puk_reference();
                Ok(reply(
                    Vec::new(),
                    if known {
                        StatusWord::PinIncorrect {
                            retries: PinRetries::from_nibble(PRISTINE).expect("nibble"),
                        }
                    } else {
                        StatusWord::ReferenceDataNotFound
                    },
                ))
            }
            _ => Ok(reply(Vec::new(), StatusWord::FileNotFound)),
        }
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.credential_commands += 1;
        Ok(reply(Vec::new(), StatusWord::Success))
    }
}

fn citizen_aod() -> Vec<u8> {
    [
        object(PIN1_REFERENCE, CITIZEN_PIN1_MIN, STORED_LENGTH, None),
        object(PIN2_REFERENCE, CITIZEN_PIN2_MIN, STORED_LENGTH, None),
        object(PUK_REFERENCE, CITIZEN_PUK_MIN, STORED_LENGTH, None),
    ]
    .concat()
}

/// A card that lists PIN 1 and PIN 2 up to the older organization
/// maximum and the PUK from its stored length.
fn narrow_lengths(numbering: PinReferenceScheme) -> CardPinLengths {
    let objects = directory(&[
        object(
            numbering.reference(PinSlot::Pin1),
            CITIZEN_PIN1_MIN,
            STORED_LENGTH,
            Some(OLDER_ORGANIZATION_MAX),
        ),
        object(
            numbering.reference(PinSlot::Pin2),
            CITIZEN_PIN2_MIN,
            STORED_LENGTH,
            Some(OLDER_ORGANIZATION_MAX),
        ),
        object(
            numbering.puk_reference(),
            STORED_LENGTH,
            STORED_LENGTH,
            None,
        ),
    ]);
    from_directory(numbering, &objects)
}

fn pin1(length: usize) -> Pin1 {
    Pin1::reconstruct(secret(length)).expect("valid PIN 1")
}

fn pin2(length: usize) -> Pin2 {
    Pin2::reconstruct(secret(length)).expect("valid PIN 2")
}

fn puk(length: usize) -> Puk {
    Puk::reconstruct(secret(length)).expect("valid PUK")
}

fn is_length_refusal<T>(result: Result<T, AuthError<String>>, role: CredentialRole) -> bool {
    matches!(
        result,
        Err(AuthError::PinLength(
            PinLengthRefusal::OutsideAcceptedRange { role: refused, .. }
        )) if refused == role
    )
}

const NUMBERINGS: &[PinReferenceScheme] = &[
    PinReferenceScheme::Citizen,
    PinReferenceScheme::Organizational,
];

/// A transport whose session fails.
struct FailingCard;

impl CardTransport for FailingCard {
    type Error = String;

    fn transmit(&mut self, _command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        Err(String::from("card removed"))
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err(String::from("card removed"))
    }
}
