// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    AUTH_TOKEN_LEN, DynamicAuthData, KdfParam, NonZeroScalar, PASSWORD_REF_CAN, PaceError,
    PaceMidwayState, Password, Point, SW_PASSWORD_DEACTIVATED, Scalar, Ssc, TAG_AUTH_TOKEN_PCD,
    TAG_DYNAMIC_AUTH, TAG_MSE_DOMAIN, TAG_MSE_MECHANISM, TAG_MSE_PASSWORD, aes256_cmac_truncated,
    encode_auth_token, kdf_aes256, nonce_iv, random_scalar_mod_n, reject_reflection,
    run_pace_drawing, scalar_from_nonce,
};

pub(super) use crate::can::{Can, UnvalidatedCan};

pub(super) use crate::card_access::tests::{
    card_access_file, citizen_card_access, organizational_card_access, pace_info,
};

pub(super) use crate::card_access::{
    CardAccess, PACE_ECDH_GM_AES_256_OID, PACE_INFO_VERSION, PaceDomain, PaceInfo,
    UnvalidatedCardAccess,
};

pub(super) use crate::commands::{
    GeneralAuthenticate, MSE_INS, MSE_P1_SET_AT, MSE_P2_AUTH_TEMPLATE,
};

pub(super) use crate::crypto::curve::PaceCurve;

pub(super) use crate::crypto::symmetric::{Aes256Key, aes256_cbc_encrypt_no_padding};

pub(super) use elliptic_curve::bigint::U384;

pub(super) use elliptic_curve::ff::PrimeField as _;

pub(super) use refineid_apdu::{
    APDU_HEADER_LEN, ApduClass, CardTransport, CommandApdu, CredentialCommand, PinRetries,
    ResponseApdu, StatusWord, TransportOutcome,
};

pub(super) use refineid_auth::{
    FlooredCredential, PUK_REFERENCE_ORGANIZATIONAL, Pin1, Pin2, PinReferenceScheme, PinSlot,
    PinStatus, Puk, RetryFloorRefusal, UnvalidatedSecret,
};

pub(super) use refineid_ber::{BerTag, BerTlv};

mod part_1;

mod part_2;

mod probe;

mod helpers;

use helpers::{
    CARD_KEY_AGREEMENT_SCALAR, CARD_SCALAR, DETERMINISTIC_SEED, EXCHANGE_KEY_AGREEMENT,
    EXCHANGE_MAPPING, EXCHANGE_MSE, EXCHANGE_NONCE, EXCHANGE_TOKENS, PASSWORD_TEXT,
    TAG_AUTH_TOKEN_PICC, TAG_ENCRYPTED_NONCE, TAG_KEY_AGREE_PICC, TAG_MAPPING_PICC, card_answer,
    card_nonce, expected_mse_wire, response, success_response, terminal_object,
};

/// The terminal's mapping-data object inside a GA-2 command.
struct MapPcdPublic;

impl BerTag for MapPcdPublic {
    const TAG: u16 = 0x81;
}

/// The terminal's key-agreement object inside a GA-3 command.
struct KeyAgreePcdPublic;

impl BerTag for KeyAgreePcdPublic {
    const TAG: u16 = 0x83;
}

/// The terminal's authentication token inside a GA-4 command.
struct AuthTokenPcd;

impl BerTag for AuthTokenPcd {
    const TAG: u16 = TAG_AUTH_TOKEN_PCD as u16;
}

/// A deterministic scalar source: each draw fills the buffer with an
/// ascending byte run starting one above the previous draw's start.
/// Every byte stays below the leading byte of each curve order, so
/// every draw is a canonical nonzero scalar.
struct Deterministic {
    draws: u8,
}

impl Deterministic {
    fn fill(&mut self, buffer: &mut [u8]) {
        let start = DETERMINISTIC_SEED.wrapping_add(self.draws);
        for (offset, byte) in buffer.iter_mut().enumerate() {
            *byte = start.wrapping_add(u8::try_from(offset).unwrap_or(0));
        }
        self.draws += 1;
    }

    /// The scalar the `index`-th draw yields on `C`.
    fn scalar<C: PaceCurve>(index: u8) -> Scalar<C> {
        let mut source = Self { draws: index };
        let mut repr = elliptic_curve::FieldBytes::<C>::default();
        source.fill(repr.as_mut_slice());
        Option::from(Scalar::<C>::from_repr(repr)).expect("canonical")
    }
}

/// A card emulator that knows the password and runs every round
/// honestly over `C`: it checks the opening command, answers it with
/// `mse_status`, encrypts a fresh nonce under the password key,
/// maps the nonce with its own scalars, checks the terminal's token
/// and answers with its own (ICAO Doc 9303 Part 11 section 4.4) --
/// or with `token_status` in place of its token.
struct HonestCard<C: PaceCurve> {
    expected_mse: Vec<u8>,
    mse_status: StatusWord,
    partner_status: StatusWord,
    token_status: StatusWord,
    suite: PaceInfo,
    exchanges: usize,
    commands: Vec<Vec<u8>>,
    mapped_generator: Option<Point<C>>,
    terminal_key_agreement: Option<Point<C>>,
    card_key_agreement: Option<Point<C>>,
    k_mac: Option<Aes256Key>,
    nonce: Vec<u8>,
    nonce_reply: Option<Vec<u8>>,
    password: &'static [u8],
}

impl<C: PaceCurve> HonestCard<C> {
    fn new(suite: PaceInfo, password_ref: u8) -> Self {
        Self {
            expected_mse: expected_mse_wire(suite, password_ref),
            mse_status: StatusWord::Success,
            partner_status: StatusWord::Success,
            token_status: StatusWord::Success,
            suite,
            exchanges: 0,
            commands: Vec::new(),
            mapped_generator: None,
            terminal_key_agreement: None,
            card_key_agreement: None,
            k_mac: None,
            nonce: card_nonce(helpers::NONCE_LEN),
            nonce_reply: None,
            password: PASSWORD_TEXT.as_bytes(),
        }
    }

    fn decode(bytes: &[u8]) -> Point<C> {
        Point::decode_uncompressed(bytes).expect("terminal point decodes")
    }

    fn encode(point: &Point<C>) -> Vec<u8> {
        point
            .encode_uncompressed()
            .expect("finite point")
            .as_bytes()
            .to_vec()
    }

    /// The nonce encrypted under `K_pi`, derived here from the
    /// password's ASCII digits with this crate's own KDF, so a PIN
    /// password is checked against the CAN encoding.
    fn encrypted_nonce(&self) -> Vec<u8> {
        let k_pi = kdf_aes256(self.password, KdfParam::Password);
        aes256_cbc_encrypt_no_padding(k_pi.as_bytes(), &nonce_iv(), &self.nonce)
            .expect("one block")
            .as_bytes()
            .to_vec()
    }

    fn mse(&self, command: &CommandApdu) -> Result<TransportOutcome, String> {
        if command.as_bytes() != self.expected_mse.as_slice() {
            return Err("unexpected MSE:Set AT".to_owned());
        }
        Ok(TransportOutcome::Response(response(
            Vec::new(),
            self.mse_status,
        )))
    }

    fn map(&mut self, command: &CommandApdu) -> TransportOutcome {
        let terminal = Self::decode(&terminal_object::<MapPcdPublic>(command));
        let card_scalar = Scalar::<C>::from(CARD_SCALAR);
        let card_public = Point::<C>::generator().scalar_mul(&card_scalar);
        let shared = terminal.scalar_mul(&card_scalar);
        let nonce_point = Point::<C>::generator().scalar_mul(&scalar_from_nonce::<C>(&self.nonce));
        self.mapped_generator = Some(nonce_point.add(&shared));
        card_answer(TAG_MAPPING_PICC, &Self::encode(&card_public))
    }

    fn agree(&mut self, command: &CommandApdu) -> TransportOutcome {
        let terminal = Self::decode(&terminal_object::<KeyAgreePcdPublic>(command));
        let card_scalar = Scalar::<C>::from(CARD_KEY_AGREEMENT_SCALAR);
        let card_public = self
            .mapped_generator
            .as_ref()
            .expect("mapping ran")
            .scalar_mul(&card_scalar);
        let shared_x = terminal
            .scalar_mul(&card_scalar)
            .x_coordinate()
            .expect("shared point is finite");
        self.k_mac = Some(kdf_aes256(shared_x.as_slice(), KdfParam::Mac));
        self.terminal_key_agreement = Some(terminal);
        let answer = card_answer(TAG_KEY_AGREE_PICC, &Self::encode(&card_public));
        self.card_key_agreement = Some(card_public);
        answer
    }

    fn authenticate(&self, command: &CommandApdu) -> Result<TransportOutcome, String> {
        if self.token_status != StatusWord::Success {
            return Ok(TransportOutcome::Response(response(
                Vec::new(),
                self.token_status,
            )));
        }
        let k_mac = self.k_mac.as_ref().expect("key agreement ran");
        let card_public = self.card_key_agreement.as_ref().expect("key agreement ran");
        let terminal = self
            .terminal_key_agreement
            .as_ref()
            .expect("key agreement ran");
        let expected = aes256_cmac_truncated(
            k_mac.as_bytes(),
            &encode_auth_token(self.suite, card_public).expect("card point encodes"),
        );
        if terminal_object::<AuthTokenPcd>(command) != expected.as_bytes() {
            return Err("the terminal token does not verify".to_owned());
        }
        let t_picc = aes256_cmac_truncated(
            k_mac.as_bytes(),
            &encode_auth_token(self.suite, terminal).expect("terminal point encodes"),
        );
        Ok(card_answer(TAG_AUTH_TOKEN_PICC, t_picc.as_bytes()))
    }
}

impl<C: PaceCurve> CardTransport for HonestCard<C> {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let pin1 = expected_mse_wire(self.suite, helpers::pin1_ref());
        let pin2 = expected_mse_wire(self.suite, helpers::pin2_ref());
        if self.exchanges == EXCHANGE_MSE
            && ((self.expected_mse == pin1 && command.as_bytes() == pin2)
                || (self.expected_mse == pin2 && command.as_bytes() == pin1))
        {
            return Ok(TransportOutcome::Response(response(
                Vec::new(),
                self.partner_status,
            )));
        }
        let index = self.exchanges;
        self.exchanges += 1;
        self.commands.push(command.as_bytes().to_vec());
        match index {
            EXCHANGE_MSE => self.mse(command),
            EXCHANGE_NONCE => {
                let reply = self
                    .nonce_reply
                    .clone()
                    .unwrap_or_else(|| self.encrypted_nonce());
                Ok(card_answer(TAG_ENCRYPTED_NONCE, &reply))
            }
            EXCHANGE_MAPPING => Ok(self.map(command)),
            EXCHANGE_KEY_AGREEMENT => Ok(self.agree(command)),
            EXCHANGE_TOKENS => self.authenticate(command),
            _ => Err("the handshake is over".to_owned()),
        }
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("the handshake issues no credential command".to_owned())
    }
}

#[derive(Clone, Copy)]
enum PasswordKind {
    Can,
    Pin1,
    Pin2,
}

/// Which round the reflecting peer echoes back.
#[derive(Clone, Copy)]
enum Reflect {
    Mapping,
    KeyAgreement,
}

/// A card emulator that does not know the password: it answers GA-1
/// with a fixed block, GA-2 with the generator or the terminal's own
/// point, and GA-3 with the terminal's own point.
struct ReflectingPeer {
    reflect: Reflect,
    exchanges: usize,
}

impl CardTransport for ReflectingPeer {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let index = self.exchanges;
        self.exchanges += 1;
        match index {
            EXCHANGE_MSE => Ok(TransportOutcome::Response(success_response(Vec::new()))),
            EXCHANGE_NONCE => Ok(card_answer(
                TAG_ENCRYPTED_NONCE,
                &card_nonce(helpers::NONCE_LEN),
            )),
            EXCHANGE_MAPPING => Ok(match self.reflect {
                Reflect::Mapping => {
                    card_answer(TAG_MAPPING_PICC, &terminal_object::<MapPcdPublic>(command))
                }
                Reflect::KeyAgreement => {
                    let generator = Point::<bp384::BrainpoolP384r1>::generator()
                        .encode_uncompressed()
                        .expect("generator encodes");
                    card_answer(TAG_MAPPING_PICC, generator.as_bytes())
                }
            }),
            EXCHANGE_KEY_AGREEMENT => Ok(card_answer(
                TAG_KEY_AGREE_PICC,
                &terminal_object::<KeyAgreePcdPublic>(command),
            )),
            _ => Err("ReflectingPeer has no answer for the token round".to_owned()),
        }
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("the handshake issues no credential command".to_owned())
    }
}

/// A one-shot transport playing a card-side PACE peer for the
/// mutual-authentication round.
struct StepFiveMock {
    expected: Vec<u8>,
    response: ResponseApdu,
    called: bool,
}

impl CardTransport for StepFiveMock {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        if self.called {
            return Err("StepFiveMock called twice".to_owned());
        }
        if command.as_bytes() != self.expected.as_slice() {
            return Err("StepFiveMock unexpected command".to_owned());
        }
        self.called = true;
        Ok(TransportOutcome::Response(self.response.clone()))
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("StepFiveMock does not carry a credential command".to_owned())
    }
}

type MutualCurve = bp384::BrainpoolP384r1;
