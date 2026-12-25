// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card-side PACE handshake emulation for the organizational card emulator.

use elliptic_curve::Scalar;
use refineid_apdu::{APDU_HEADER_LEN, CommandApdu, TransportOutcome};
use refineid_ber::{BerEncoder, BerTag, BerTlv, BerTlvIter};

use super::channel::{Channel, success};
use crate::card_access::PaceInfo;
use crate::commands::MseSetAt;
use crate::crypto::curve::Point;
use crate::crypto::symmetric::{
    AES_BLOCK, Aes256Key, KdfParam, aes256_cbc_encrypt_no_padding, aes256_cmac_truncated,
    kdf_aes256,
};
use crate::handshake::{
    AuthTokenOut, BSI_TR03110_ZERO_IV, DynamicAuthData, EncryptedNonce, KeyAgreeOut,
    MappingDataOut, TAG_AUTH_TOKEN_PCD, TAG_DYNAMIC_AUTH, TAG_KEY_AGREE_PCD_PUBLIC,
    TAG_MAP_PCD_PUBLIC, TAG_MSE_DOMAIN, TAG_MSE_MECHANISM, TAG_MSE_PASSWORD, encode_auth_token,
    scalar_from_nonce,
};

/// The curve the emulator runs: the organizational card's preferred
/// generic-mapping domain.
type Curve = p384::NistP384;

/// The card's synthetic mapping private scalar.
const CARD_MAPPING_SCALAR: u64 = 7_340_033;
/// The card's synthetic key-agreement private scalar.
const CARD_KEY_AGREEMENT_SCALAR: u64 = 9_437_189;
/// The card's synthetic nonce, two AES blocks of ASCII, as the
/// organizational card sends.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic test-emulator nonce fixture.
const CARD_NONCE: &[u8; AES_BLOCK + AES_BLOCK] = b"emulated organizational nonce...";

/// Width of the short-form Lc field (ISO/IEC 7816-4 section 5.1).
const LC_LEN: usize = 1;
/// Width of the short-form Le field (ISO/IEC 7816-4 section 5.1).
const LE_LEN: usize = 1;

/// Card-side PACE handshake state before secure messaging is active.
pub(super) struct HandshakeState {
    suite: PaceInfo,
    password_reference: u8,
    password: Vec<u8>,
    mapped_generator: Option<Point<Curve>>,
    terminal_key_agreement: Option<Point<Curve>>,
    card_key_agreement: Option<Point<Curve>>,
    k_mac: Option<Aes256Key>,
}

impl HandshakeState {
    /// Initialize handshake state for `suite` and `password` under `password_reference`.
    pub(super) fn new(suite: PaceInfo, password_reference: u8, password: &[u8]) -> Self {
        Self {
            suite,
            password_reference,
            password: password.to_vec(),
            mapped_generator: None,
            terminal_key_agreement: None,
            card_key_agreement: None,
            k_mac: None,
        }
    }

    /// The `MSE:Set AT` the terminal must open with, assembled as the
    /// handshake assembles it.
    pub(super) fn expected_mse(&self) -> Result<Vec<u8>, String> {
        self.mse_for(self.password_reference)
    }

    pub(super) fn is_partner_probe(&self, command: &CommandApdu) -> Result<bool, String> {
        use refineid_auth::{PIN1_REFERENCE_ORGANIZATIONAL, PIN2_REFERENCE_ORGANIZATIONAL};
        let partner = match self.password_reference {
            PIN1_REFERENCE_ORGANIZATIONAL => PIN2_REFERENCE_ORGANIZATIONAL,
            PIN2_REFERENCE_ORGANIZATIONAL => PIN1_REFERENCE_ORGANIZATIONAL,
            _ => return Ok(false),
        };
        Ok(command.as_bytes() == self.mse_for(partner)?)
    }

    fn mse_for(&self, reference: u8) -> Result<Vec<u8>, String> {
        let mechanism = self.suite.protocol_oid();
        let mut encoder = BerEncoder::with_capacity(mechanism.len());
        encoder
            .push_tlv(TAG_MSE_MECHANISM, mechanism)
            .and_then(|()| encoder.push_tlv(TAG_MSE_PASSWORD, &[reference]))
            .and_then(|()| encoder.push_tlv(TAG_MSE_DOMAIN, &[self.suite.domain().parameter_id()]))
            .map_err(|_e| "MSE:Set AT does not encode".to_owned())?;
        let command = MseSetAt {
            data: encoder.finish(),
        }
        .into_apdu()
        .map_err(|_e| "MSE:Set AT does not encode".to_owned())?;
        Ok(command.as_bytes().to_vec())
    }

    /// The value of the terminal's `tag` object inside a `GENERAL
    /// AUTHENTICATE` command.
    fn terminal_object(command: &CommandApdu, tag: u8) -> Result<Vec<u8>, String> {
        let bytes = command.as_bytes();
        let data = bytes
            .get(APDU_HEADER_LEN + LC_LEN..bytes.len().saturating_sub(LE_LEN))
            .ok_or_else(|| "GENERAL AUTHENTICATE too short".to_owned())?;
        let outer = BerTlv::<DynamicAuthData>::parse(data).map_err(|e| e.to_string())?;
        let inner = BerTlvIter::new(outer.value())
            .next()
            .ok_or_else(|| "no terminal object".to_owned())?
            .map_err(|e| e.to_string())?;
        if inner.tag() != u16::from(tag) {
            return Err("unexpected terminal object".to_owned());
        }
        Ok(inner.value().to_vec())
    }

    /// A `GENERAL AUTHENTICATE` answer carrying one `T` object.
    fn answer<T: BerTag>(value: &[u8]) -> Result<TransportOutcome, String> {
        let tag = u8::try_from(T::TAG).map_err(|e| e.to_string())?;
        let inner = refineid_ber::tlv(tag, value).map_err(|e| e.to_string())?;
        let body = refineid_ber::tlv(TAG_DYNAMIC_AUTH, &inner).map_err(|e| e.to_string())?;
        Ok(TransportOutcome::Response(success(body)))
    }

    fn encode(point: &Point<Curve>) -> Result<Vec<u8>, String> {
        point
            .encode_uncompressed()
            .map(|encoded| encoded.as_bytes().to_vec())
            .ok_or_else(|| "point at infinity".to_owned())
    }

    fn decode(bytes: &[u8]) -> Result<Point<Curve>, String> {
        Point::decode_uncompressed(bytes).ok_or_else(|| "terminal point off the curve".to_owned())
    }

    /// Answer the encrypted-nonce round.
    pub(super) fn encrypted_nonce(&self) -> Result<TransportOutcome, String> {
        let k_pi = kdf_aes256(&self.password, KdfParam::Password);
        let cipher =
            aes256_cbc_encrypt_no_padding(k_pi.as_bytes(), &BSI_TR03110_ZERO_IV, CARD_NONCE)
                .map_err(|_e| "nonce not block-aligned".to_owned())?;
        Self::answer::<EncryptedNonce>(cipher.as_bytes())
    }

    /// Answer the generic-mapping round.
    pub(super) fn map(&mut self, command: &CommandApdu) -> Result<TransportOutcome, String> {
        let terminal = Self::decode(&Self::terminal_object(command, TAG_MAP_PCD_PUBLIC)?)?;
        let card_scalar = Scalar::<Curve>::from(CARD_MAPPING_SCALAR);
        let card_public = Point::<Curve>::generator().scalar_mul(&card_scalar);
        let shared = terminal.scalar_mul(&card_scalar);
        let nonce_point =
            Point::<Curve>::generator().scalar_mul(&scalar_from_nonce::<Curve>(CARD_NONCE));
        self.mapped_generator = Some(nonce_point.add(&shared));
        Self::answer::<MappingDataOut>(&Self::encode(&card_public)?)
    }

    /// Answer the key-agreement round and derive the secure-messaging channel.
    pub(super) fn agree(
        &mut self,
        command: &CommandApdu,
    ) -> Result<(TransportOutcome, Channel), String> {
        let terminal = Self::decode(&Self::terminal_object(command, TAG_KEY_AGREE_PCD_PUBLIC)?)?;
        let card_scalar = Scalar::<Curve>::from(CARD_KEY_AGREEMENT_SCALAR);
        let card_public = self
            .mapped_generator
            .as_ref()
            .ok_or_else(|| "key agreement before mapping".to_owned())?
            .scalar_mul(&card_scalar);
        let shared_x = terminal
            .scalar_mul(&card_scalar)
            .x_coordinate()
            .ok_or_else(|| "shared point at infinity".to_owned())?;
        self.k_mac = Some(kdf_aes256(shared_x.as_slice(), KdfParam::Mac));
        let channel = Channel::from_shared_secret(shared_x.as_slice());
        let answer = Self::answer::<KeyAgreeOut>(&Self::encode(&card_public)?)?;
        self.terminal_key_agreement = Some(terminal);
        self.card_key_agreement = Some(card_public);
        Ok((answer, channel))
    }

    /// Verify the terminal authentication token and return the card token.
    pub(super) fn authenticate(&self, command: &CommandApdu) -> Result<TransportOutcome, String> {
        let missing = || "authentication before key agreement".to_owned();
        let k_mac = self.k_mac.as_ref().ok_or_else(missing)?;
        let card_public = self.card_key_agreement.as_ref().ok_or_else(missing)?;
        let terminal = self.terminal_key_agreement.as_ref().ok_or_else(missing)?;
        let token_input = encode_auth_token(self.suite, card_public).ok_or_else(missing)?;
        let expected = aes256_cmac_truncated(k_mac.as_bytes(), &token_input);
        if Self::terminal_object(command, TAG_AUTH_TOKEN_PCD)? != expected.as_bytes() {
            return Err("the terminal token does not verify".to_owned());
        }
        let card_input = encode_auth_token(self.suite, terminal).ok_or_else(missing)?;
        let t_picc = aes256_cmac_truncated(k_mac.as_bytes(), &card_input);
        Self::answer::<AuthTokenOut>(t_picc.as_bytes())
    }
}
