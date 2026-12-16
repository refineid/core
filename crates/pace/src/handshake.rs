// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The PACE handshake driver.
//!
//! PACE authenticates a card session from a password before any
//! application command is exchanged; the FINEID cards require it on the
//! contactless interface. The citizen cards take the Card Access Number
//! as the password; the organizational cards take PIN 1 or PIN 2
//! instead (FINEID S1 v4.0, organizational cards, section 2.1, and
//! FINEID S4-2 v4.0 section 6), or the PUK to unblock a PIN (BSI
//! TR-03110-3 sections B.7.1 and B.14.1). This driver runs
//! `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (BSI TR-03110-3 section A.5, ICAO
//! Doc 9303 Part 11 section 4.4) over the standardized domain parameter
//! the card's EF.CardAccess lists, preferring NIST P-384, then
//! brainpoolP384r1, then NIST P-256. On success it returns the two
//! session keys and the initial send sequence counter for the
//! secure-messaging layer.
//!
//! The wire flow is `MSE:Set AT` followed by four `GENERAL AUTHENTICATE`
//! rounds: fetch and decrypt the card nonce; map the nonce to a session
//! generator; agree an ephemeral shared point; and exchange and verify
//! mutual authentication tokens. With a PIN or the PUK as the password
//! the card spends a try on a failed handshake, so `MSE:Set AT`'s answer
//! is read as the credential's tries left and the retry floor decides
//! before the first `GENERAL AUTHENTICATE` is sent.

use elliptic_curve::ff::Field as _;
use elliptic_curve::{FieldBytes, NonZeroScalar, Scalar};
use subtle::ConstantTimeEq as _;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use refineid_apdu::{
    CardTransport, CommandDataError, PinRetries, ResponseApdu, StatusWord, TransportOutcome,
};
use refineid_auth::{
    FlooredCredential, ManageOutcome, PacePasswordKey, Pin1, Pin2, PinReferenceScheme, PinSlot,
    PinStatus, Puk, RetryFloorRefusal, VerifyOutcome, check_retry_floor, counter_after_unanswered,
    counter_after_verify, lowered_counter,
};
use refineid_ber::{BerEncodeError, BerError, BerTag, BerTlv};
use refineid_pkcs15::Pkcs15Error;

use crate::can::Can;
use crate::card_access::{CardAccess, CardAccessError, PaceDomain, PaceInfo};
use crate::commands::{GeneralAuthenticate, MseSetAt};
use crate::crypto::container::{AesCbc, Ciphertext};
use crate::crypto::curve::{PaceCurve, Point};
use crate::crypto::symmetric::{
    AES_BLOCK, AES_KEY_LEN, Aes256Key, CMAC_TAG_TRUNCATED, KdfParam, aes256_cbc_decrypt_no_padding,
    aes256_cmac_truncated, kdf_aes256,
};
use crate::rng;

/// Dynamic-authentication-data template tag, wrapping every round's
/// payload (BSI TR-03110-3 section A.5).
pub(crate) struct DynamicAuthData;
impl BerTag for DynamicAuthData {
    const TAG: u16 = 0x7C;
}

/// The card's encrypted-nonce response payload.
pub(crate) struct EncryptedNonce;
impl BerTag for EncryptedNonce {
    const TAG: u16 = 0x80;
}

/// The card's mapping-data response.
pub(crate) struct MappingDataOut;
impl BerTag for MappingDataOut {
    const TAG: u16 = 0x82;
}

/// The card's key-agreement response.
pub(crate) struct KeyAgreeOut;
impl BerTag for KeyAgreeOut {
    const TAG: u16 = 0x84;
}

/// The card's authentication-token response.
pub(crate) struct AuthTokenOut;
impl BerTag for AuthTokenOut {
    const TAG: u16 = 0x86;
}

/// Password reference for the printed Card Access Number (BSI
/// TR-03110-3 section B.14.1).
pub const PASSWORD_REF_CAN: u8 = 0x02;

/// The tries a PIN of the organizational card starts with (FINEID S4-2
/// v4.0 sections 4.3.1 and 4.3.3). `MSE:Set AT` answers success, rather
/// than a counter, while a PIN still has them (BSI TR-03110-3 section
/// B.14.1).
const ORGANIZATIONAL_PIN_INITIAL_TRIES: u8 = 5;

/// The tries the PUK of the organizational card starts with (FINEID S4-2
/// v4.0 section 4.3.2), which `MSE:Set AT` answers as success in the same
/// way.
const ORGANIZATIONAL_PUK_INITIAL_TRIES: u8 = 5;

/// `MSE:Set AT` warning: the password is deactivated (BSI TR-03110-3
/// section B.14.1).
const SW_PASSWORD_DEACTIVATED: u16 = 0x6283;

/// All-zero initialisation vector for the encrypted-nonce decryption
/// (BSI TR-03110-3 section A.5.1.2).
// codeql[rust/hard-coded-cryptographic-value]: BSI TR-03110-3 sA.5.1.2 mandates an all-zero IV for PACE encrypted-nonce decryption.
pub(crate) const BSI_TR03110_ZERO_IV: [u8; AES_BLOCK] = [0_u8; AES_BLOCK];

/// The longest encrypted nonce accepted. The chip chooses the nonce
/// length as a multiple of the block size (ICAO Doc 9303 Part 11 section
/// 4.4.3.3); the citizen cards send one AES block and the
/// organizational card two. Four blocks bound what is buffered.
const NONCE_MAX_LEN: usize = 4 * AES_BLOCK;

/// The radix of one nonce octet in the big-endian integer the nonce
/// encodes.
const OCTET_RADIX: u64 = 1 << u8::BITS;

/// The card's mutual-authentication token length.
const AUTH_TOKEN_LEN: usize = CMAC_TAG_TRUNCATED;

/// Mechanism-reference object tag inside `MSE:Set AT`.
pub(crate) const TAG_MSE_MECHANISM: u8 = 0x80;
/// Password-reference object tag inside `MSE:Set AT`.
pub(crate) const TAG_MSE_PASSWORD: u8 = 0x83;
/// Domain-reference object tag inside `MSE:Set AT`.
pub(crate) const TAG_MSE_DOMAIN: u8 = 0x84;
/// The dynamic-authentication-data envelope tag as a one-byte value.
pub(crate) const TAG_DYNAMIC_AUTH: u8 = 0x7C;
/// Map-nonce request object tag: the terminal's ephemeral public key.
pub(crate) const TAG_MAP_PCD_PUBLIC: u8 = 0x81;
/// Key-agreement request object tag: the terminal's ephemeral public
/// key.
pub(crate) const TAG_KEY_AGREE_PCD_PUBLIC: u8 = 0x83;
/// Mutual-authentication request object tag: the terminal's token.
pub(crate) const TAG_AUTH_TOKEN_PCD: u8 = 0x85;
/// Public-key data template tag (BSI TR-03110-3 section B.7).
const TAG_PUBLIC_KEY_TEMPLATE: u16 = 0x7F49;
/// ASN.1 universal object-identifier tag.
const TAG_ASN1_OID: u8 = 0x06;
/// EC-point object tag inside the public-key template.
const TAG_PUBLIC_KEY_POINT: u8 = 0x86;

/// A password a PACE handshake authenticates the channel with: the
/// [`Can`], or a [`Pin1`], [`Pin2`] or [`Puk`] of an organizational card.
///
/// Sealed: exactly these four implement it. Each names the
/// [`PacePassword::OpenedBy`] proof the session it opens carries, so the
/// password that authenticated a channel is part of the channel's type.
/// The handshake borrows the password -- PACE never sends it, it derives
/// the nonce key from it -- and the holder keeps custody.
pub trait PacePassword: sealed::Sealed {
    /// What the opened session carries as the proof of its password.
    type OpenedBy;
}

/// The seal and the crate-private view of a password.
pub(crate) mod sealed {
    use super::{Pin1, Pin2, PinStatus, Puk};

    /// Implemented only here, for the four PACE passwords.
    pub trait Sealed {
        /// The password as the handshake drives it.
        fn password(&self) -> Password<'_>;

        /// The proof a session this password opened carries; `counter` is
        /// the state the retry floor served at `MSE:Set AT`, `None` for
        /// the Card Access Number.
        fn opened_by(&self, counter: Option<PinStatus>) -> <Self as super::PacePassword>::OpenedBy
        where
            Self: super::PacePassword;
    }

    /// The password as the handshake drives it.
    #[derive(Debug)]
    pub enum Password<'a> {
        /// The Card Access Number printed on a citizen card.
        Can(&'a [u8; crate::can::CAN_DIGITS]),
        /// PIN 1 of an organizational card.
        Pin1(&'a Pin1),
        /// PIN 2 of an organizational card.
        Pin2(&'a Pin2),
        /// The PUK of an organizational card.
        Puk(&'a Puk),
    }
}

use sealed::Password;

/// Proof that the Card Access Number opened a PACE session. It proves
/// no cardholder verification.
#[derive(Debug)]
pub struct OpenedByCan(pub(crate) ());

/// Proof that PIN 1 opened a PACE session: the organizational card
/// counts PIN 1 verified in that session (FINEID S4-2 v4.0 section 6).
///
/// It keeps PIN 1's counter as the card last reported it on the channel:
/// the `MSE:Set AT` answer the retry floor served, lowered by every later
/// refusal and never raised (see `refineid_auth::Pin1PaceChannel`).
#[derive(Debug)]
pub struct OpenedByPin1 {
    counter: PinStatus,
}

/// Proof that the PUK opened a PACE session, the channel a blocked PIN
/// is set on (BSI TR-03110-3 section B.7.1).
///
/// It keeps the PUK's counter as the card last reported it on the
/// channel: the `MSE:Set AT` answer the retry floor served, lowered by
/// every later refusal and never raised (see
/// `refineid_auth::PukPaceChannel`). Whether the organizational card
/// counts the PUK verified on the channel is a hardware finding.
#[derive(Debug)]
pub struct OpenedByPuk {
    counter: PinStatus,
}

impl OpenedByPin1 {
    /// PIN 1's counter as last reported on the channel.
    pub(crate) const fn counter(&self) -> PinStatus {
        self.counter
    }

    /// Lower the record by the card's answer to a PIN 1 presentation.
    pub(crate) const fn lower(&mut self, answer: ManageOutcome) {
        self.counter = lowered_counter(self.counter, answer);
    }

    /// Record that a PIN 1 presentation received no authenticated answer.
    pub(crate) const fn mark_unanswered(&mut self) {
        self.counter = counter_after_unanswered(self.counter);
    }
}

impl OpenedByPuk {
    /// The PUK's counter as last reported on the channel.
    pub(crate) const fn counter(&self) -> PinStatus {
        self.counter
    }

    /// Lower the record by the card's answer to a PUK presentation.
    pub(crate) const fn lower(&mut self, answer: ManageOutcome) {
        self.counter = lowered_counter(self.counter, answer);
    }

    /// Record that a PUK presentation received no authenticated answer.
    pub(crate) const fn mark_unanswered(&mut self) {
        self.counter = counter_after_unanswered(self.counter);
    }
}

/// Proof that PIN 2 opened a PACE session: the organizational card
/// counts PIN 2 verified in that session (FINEID S4-2 v4.0 section 6),
/// so the qualified-signature key signs over the channel without a
/// VERIFY.
///
/// The proof carries the one PIN 2 presentation the handshake made.
/// It is spent once, by the qualified key it unlocks: PIN 2 is entered
/// for every signature (FINEID S4-1 v4.2 sections 4.1 and 8.1.7), so a
/// second signature on the same channel takes a fresh VERIFY inside the
/// channel. For that VERIFY, and for a PIN 2 change, it keeps PIN 2's
/// counter as the card last reported it: the `MSE:Set AT` answer the
/// retry floor served, settled by every VERIFY's answer and lowered by
/// every change's answer on the channel (see
/// `refineid_auth::Pin2PaceChannel`).
#[derive(Debug)]
pub struct OpenedByPin2 {
    unspent: bool,
    counter: PinStatus,
}

/// The PIN 2 presentation of a PACE session was already spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin2PresentationSpent;

impl core::fmt::Display for Pin2PresentationSpent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PACE: the Signature PIN 2 presentation of this session is spent")
    }
}

impl core::error::Error for Pin2PresentationSpent {}

impl OpenedByPin2 {
    /// PIN 2's counter as last reported on the channel.
    pub(crate) const fn counter(&self) -> PinStatus {
        self.counter
    }

    /// Settle the record by the card's answer to a PIN 2 VERIFY.
    pub(crate) const fn settle(&mut self, answer: VerifyOutcome) {
        self.counter = counter_after_verify(self.counter, answer);
    }

    /// Lower the record by the card's answer to a PIN 2 change.
    pub(crate) const fn lower(&mut self, answer: ManageOutcome) {
        self.counter = lowered_counter(self.counter, answer);
    }

    /// Record that a PIN 2 presentation received no authenticated answer.
    pub(crate) const fn mark_unanswered(&mut self) {
        self.counter = counter_after_unanswered(self.counter);
    }

    /// Spend the session's PIN 2 presentation.
    pub(crate) const fn spend(&mut self) -> Result<(), Pin2PresentationSpent> {
        if self.unspent {
            self.unspent = false;
            Ok(())
        } else {
            Err(Pin2PresentationSpent)
        }
    }
}

impl<K> PacePassword for Can<K> {
    type OpenedBy = OpenedByCan;
}

impl PacePassword for Pin1 {
    type OpenedBy = OpenedByPin1;
}

impl PacePassword for Pin2 {
    type OpenedBy = OpenedByPin2;
}

impl PacePassword for Puk {
    type OpenedBy = OpenedByPuk;
}

impl<K> sealed::Sealed for Can<K> {
    fn password(&self) -> Password<'_> {
        Password::Can(self.password_bytes())
    }

    fn opened_by(&self, _counter: Option<PinStatus>) -> <Can<K> as super::PacePassword>::OpenedBy {
        OpenedByCan(())
    }
}

impl sealed::Sealed for Pin1 {
    fn password(&self) -> Password<'_> {
        Password::Pin1(self)
    }

    fn opened_by(&self, counter: Option<PinStatus>) -> OpenedByPin1 {
        OpenedByPin1 {
            counter: counter.unwrap_or(PinStatus::NoInfo),
        }
    }
}

impl sealed::Sealed for Pin2 {
    fn password(&self) -> Password<'_> {
        Password::Pin2(self)
    }

    fn opened_by(&self, counter: Option<PinStatus>) -> OpenedByPin2 {
        OpenedByPin2 {
            unspent: true,
            counter: counter.unwrap_or(PinStatus::NoInfo),
        }
    }
}

impl sealed::Sealed for Puk {
    fn password(&self) -> Password<'_> {
        Password::Puk(self)
    }

    fn opened_by(&self, counter: Option<PinStatus>) -> OpenedByPuk {
        OpenedByPuk {
            counter: counter.unwrap_or(PinStatus::NoInfo),
        }
    }
}

impl Password<'_> {
    /// The `MSE:Set AT` password reference. The organizational card
    /// enables PACE under the security-data-object identifier of the
    /// credential (FINEID S4-2 v4.0 section 6), the PIN AUTH, PIN SIG and
    /// PIN PUK identifiers its VERIFY uses (sections 4.2 and 4.3); BSI
    /// TR-03110-3 section B.14.1 assigns the same two PIN references.
    /// The PUK has a reference only under the organizational numbering.
    const fn reference(&self) -> u8 {
        match self {
            Self::Can(_) => PASSWORD_REF_CAN,
            Self::Pin1(_) => PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
            Self::Pin2(_) => PinReferenceScheme::Organizational.reference(PinSlot::Pin2),
            Self::Puk(_) => PinReferenceScheme::Organizational.puk_reference(),
        }
    }

    /// The credential whose retry counter a failed handshake spends;
    /// `None` for the Card Access Number, which has no counter.
    const fn floored_credential(&self) -> Option<FlooredCredential> {
        match self {
            Self::Can(_) => None,
            Self::Pin1(_) => Some(FlooredCredential::Pin1),
            Self::Pin2(_) => Some(FlooredCredential::Pin2),
            Self::Puk(_) => Some(FlooredCredential::Puk),
        }
    }

    /// `K_pi`, the nonce key (BSI TR-03110-3 section A.2.3): the
    /// password's character string under the password counter. A PIN's
    /// or the PUK's key is derived inside the crate that owns it.
    fn key(&self) -> PasswordKey {
        match self {
            Self::Can(bytes) => PasswordKey::Can(kdf_aes256(*bytes, KdfParam::Password)),
            Self::Pin1(pin) => PasswordKey::Credential(pin.pace_password_key()),
            Self::Pin2(pin) => PasswordKey::Credential(pin.pace_password_key()),
            Self::Puk(puk) => PasswordKey::Credential(puk.pace_password_key()),
        }
    }
}

/// The tries `credential` starts with on the organizational card, which
/// `MSE:Set AT` reports as success.
const fn initial_tries(credential: FlooredCredential) -> u8 {
    match credential {
        FlooredCredential::Pin1 | FlooredCredential::Pin2 => ORGANIZATIONAL_PIN_INITIAL_TRIES,
        FlooredCredential::Puk => ORGANIZATIONAL_PUK_INITIAL_TRIES,
    }
}

/// A derived nonce key, from the Card Access Number or from a credential
/// `refineid-auth` owns; both zeroize on drop.
enum PasswordKey {
    Can(Aes256Key),
    Credential(PacePasswordKey),
}

impl PasswordKey {
    const fn as_bytes(&self) -> &[u8; AES_KEY_LEN] {
        match self {
            Self::Can(key) => key.as_bytes(),
            Self::Credential(key) => key.as_bytes(),
        }
    }
}

/// The two session keys and the send sequence counter a completed PACE
/// handshake derives.
pub(crate) struct SessionKeys {
    /// The AES-256 secure-messaging encryption key.
    pub(crate) k_enc: Aes256Key,
    /// The AES-256 secure-messaging message-authentication key.
    pub(crate) k_mac: Aes256Key,
    /// The send sequence counter, initially zero.
    pub(crate) ssc: Ssc,
}

impl core::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionKeys([redacted])")
    }
}

/// A completed PACE session: its keys and send sequence counter, and the
/// proof `O` of the password that opened it ([`OpenedByCan`],
/// [`OpenedByPin1`], [`OpenedByPin2`] or [`OpenedByPuk`]).
///
/// Not clonable: one PACE run establishes one channel, and duplicating the
/// keys would let two channels share a send sequence counter -- a repeated
/// CBC IV and CMAC input -- and would duplicate a PIN 2 presentation. The
/// fields are crate-private; only [`run_pace`] creates a session, and the
/// only sink is [`crate::SmTransport::new`], which consumes it.
pub struct PaceSession<O> {
    /// The session keys and counter.
    pub(crate) keys: SessionKeys,
    /// The proof of the password that opened the session.
    pub(crate) opened_by: O,
}

impl<O> core::fmt::Debug for PaceSession<O> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PaceSession([redacted])")
    }
}

/// The secure-messaging send sequence counter (BSI TR-03110-3 section
/// F.4): a big-endian counter stepped before every wrap and unwrap, the
/// terminal and card advancing it in lockstep.
///
/// A distinct type from an initialisation vector or a cipher block,
/// which are also block-sized and also start all-zero, so the counter
/// cannot be fed where one of those belongs, and the increment lives in
/// one place.
///
/// Neither `Copy` nor `Clone`: the counter has a single owner that
/// advances in lockstep with the card. A duplicate could advance
/// independently, and a reused counter repeats the CBC initialisation
/// vector and the CMAC input under the session key.
#[derive(Debug, PartialEq, Eq)]
pub struct Ssc([u8; AES_BLOCK]);

impl Ssc {
    /// The fresh-session counter, all zero.
    // codeql[rust/hard-coded-cryptographic-value]: ICAO Doc 9303 / BSI TR-03110 mandates an all-zero initial send sequence counter.
    pub const INITIAL: Self = Self([0_u8; AES_BLOCK]);

    /// Step the counter by one, big-endian, wrapping at the block
    /// boundary as the card's arithmetic does.
    pub fn increment(&mut self) {
        for byte in self.0.iter_mut().rev() {
            if *byte == u8::MAX {
                *byte = 0;
            } else {
                *byte = byte.wrapping_add(1);
                return;
            }
        }
    }

    /// Borrow the counter bytes for initialisation-vector derivation and
    /// message-authentication input.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; AES_BLOCK] {
        &self.0
    }
}

/// A failure from the PACE handshake.
#[derive(Debug)]
pub enum PaceError<E> {
    /// Adapter-level transport failure.
    Transport(E),
    /// A transport-level state transition instead of a response.
    Outcome(TransportOutcome),
    /// Selecting or reading EF.CardAccess failed.
    CardAccessRead(Pkcs15Error<E>),
    /// EF.CardAccess did not parse.
    CardAccess(CardAccessError),
    /// EF.CardAccess lists no generic-mapping AES-256 suite over a
    /// domain parameter this crate implements.
    NoSupportedSuite,
    /// The retry floor refused the PIN or the PUK before any `GENERAL
    /// AUTHENTICATE` was sent: the card reported one try left,
    /// or no readable counter.
    RetryFloor(RetryFloorRefusal),
    /// The card reports the PIN or PUK password deactivated (BSI
    /// TR-03110-3 section B.14.1); nothing was sent after `MSE:Set AT`.
    PasswordDeactivated,
    /// The card refused the handshake with a PIN password and reports
    /// the tries left (BSI TR-03110-3 section B.14.2): a wrong PIN.
    WrongPin {
        /// The tries the card reports left.
        retries_left: PinRetries,
    },
    /// The card refused the handshake with the PUK as the password and
    /// reports the PUK's tries left: a wrong PUK. A blocked PUK cannot be
    /// recovered.
    WrongPuk {
        /// The tries the card reports left.
        retries_left: PinRetries,
    },
    /// A BER parse failure on a card response.
    Ber(BerError),
    /// A command or object could not be encoded within the short form.
    Encoding,
    /// The card returned a non-success status word at a named stage.
    Status(&'static str, StatusWord),
    /// A card response did not match the expected shape at a named
    /// stage.
    UnexpectedResponse(&'static str),
    /// The card sent an off-curve or mis-encoded EC point.
    InvalidPoint,
    /// The card answered with the terminal's own ephemeral public key
    /// (ICAO Doc 9303 Part 11 section 4.4.1, step 4 d).
    ReflectedKey,
    /// The mutual-authentication token did not match; the terminal and
    /// card derived different keys, almost always a wrong password.
    AuthMismatch,
    /// The operating-system random-number generator was unavailable.
    Random(rng::Failure),
}

impl<E: core::fmt::Display> core::fmt::Display for PaceError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "PACE transport: {e}"),
            Self::Outcome(outcome) => write!(f, "PACE transport state: {outcome}"),
            Self::CardAccessRead(e) => write!(f, "PACE: reading EF.CardAccess: {e}"),
            Self::CardAccess(e) => write!(f, "PACE: {e}"),
            Self::NoSupportedSuite => {
                f.write_str("PACE: EF.CardAccess lists no suite this software runs")
            }
            Self::RetryFloor(refusal) => write!(f, "{refusal}"),
            Self::PasswordDeactivated => {
                f.write_str("PACE: the card reports the password deactivated")
            }
            Self::WrongPin { retries_left } => {
                write!(
                    f,
                    "PACE: the card refused the PIN, {retries_left} tries left"
                )
            }
            Self::WrongPuk { retries_left } => {
                write!(
                    f,
                    "PACE: the card refused the PUK, {retries_left} tries left"
                )
            }
            Self::Ber(e) => write!(f, "PACE BER: {e}"),
            Self::Encoding => f.write_str("PACE: object exceeds the short form"),
            Self::Status(stage, sw) => write!(f, "PACE {stage}: card returned {sw}"),
            Self::UnexpectedResponse(what) => write!(f, "PACE unexpected response: {what}"),
            Self::InvalidPoint => f.write_str("PACE: card sent an off-curve EC point"),
            Self::ReflectedKey => f.write_str("PACE: card echoed the terminal's ephemeral key"),
            Self::AuthMismatch => f.write_str("PACE: mutual authentication token did not match"),
            Self::Random(e) => write!(f, "PACE random: {e}"),
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display + 'static> core::error::Error for PaceError<E> {}

impl<E> From<BerError> for PaceError<E> {
    fn from(error: BerError) -> Self {
        Self::Ber(error)
    }
}

impl<E> From<BerEncodeError> for PaceError<E> {
    fn from(_error: BerEncodeError) -> Self {
        Self::Encoding
    }
}

impl<E> From<CommandDataError> for PaceError<E> {
    fn from(_error: CommandDataError) -> Self {
        Self::Encoding
    }
}

/// The steps one through four state carried into the mutual-auth round.
///
/// No `Debug`: the state holds the ephemeral private scalar, which must
/// never reach a formatter. Every field zeroizes on drop, so the scalar
/// and the points it was combined with do not outlive the handshake.
#[derive(ZeroizeOnDrop)]
pub(crate) struct PaceMidwayState<C: PaceCurve> {
    /// The card's key-agreement public point.
    v_picc: Point<C>,
    /// The terminal's ephemeral private scalar.
    u_pcd: NonZeroScalar<C>,
    /// The terminal's key-agreement public point.
    u_pcd_public: Point<C>,
}

/// The source of the terminal's ephemeral scalars: fills a buffer with
/// random bytes, or fails.
pub(crate) type ScalarSource<'a> = &'a mut dyn FnMut(&mut [u8]) -> Result<(), rng::Failure>;

/// Run the PACE handshake.
///
/// Picks the generic-mapping suite from `card_access` (read it with
/// [`crate::read_card_access`]) and authenticates the channel with
/// `password`. The card must be at master-file level; a FINEID card
/// refuses the opening command from an application context, so select
/// the master file first when the prior state is unknown. On success,
/// wrap the same transport in the secure-messaging layer and run the
/// protected command chain through it. The session's type names the
/// password that opened it: a session PIN 2 opened is a
/// `PaceSession<OpenedByPin2>`, which no other password produces.
///
/// A wrong Card Access Number spends no counter and surfaces as a
/// status-word or token-mismatch failure. A PIN or PUK password is
/// checked against the retry floor before the first `GENERAL
/// AUTHENTICATE`: at one try left, or a deactivated credential,
/// nothing further is sent; at no tries left the handshake goes on and
/// the card answers for itself. A wrong PIN surfaces
/// as [`PaceError::WrongPin`] and a wrong PUK as [`PaceError::WrongPuk`],
/// each with the tries the card reports left. A session the PUK opened is
/// a `PaceSession<OpenedByPuk>`, the channel the PIN resets of
/// `refineid_auth::PukPaceChannelOps` run on.
///
/// # Errors
///
/// Any EF.CardAccess, retry-floor, transport, BER, status-word,
/// off-curve-point, or token-mismatch failure encountered during the
/// handshake; see [`PaceError`].
pub fn run_pace<T: CardTransport, P: PacePassword>(
    transport: &mut T,
    card_access: &CardAccess,
    password: &P,
) -> Result<PaceSession<P::OpenedBy>, PaceError<T::Error>> {
    let completed = run_pace_drawing(transport, card_access, &password.password(), &mut rng::fill)?;
    Ok(PaceSession {
        keys: completed.keys,
        opened_by: password.opened_by(completed.counter),
    })
}

/// What a completed handshake hands to the session.
pub(crate) struct Completed {
    /// The session keys and counter.
    pub(crate) keys: SessionKeys,
    /// The credential state the retry floor served at `MSE:Set AT`;
    /// `None` for the Card Access Number.
    pub(crate) counter: Option<PinStatus>,
}

/// [`run_pace`] with the terminal's scalars drawn from `draw`.
pub(crate) fn run_pace_drawing<T: CardTransport>(
    transport: &mut T,
    card_access: &CardAccess,
    password: &Password<'_>,
    draw: ScalarSource<'_>,
) -> Result<Completed, PaceError<T::Error>> {
    let suite = card_access
        .generic_mapping_suite()
        .ok_or(PaceError::NoSupportedSuite)?;
    match suite.domain() {
        PaceDomain::NistP256 => handshake::<p256::NistP256, T>(transport, suite, password, draw),
        PaceDomain::NistP384 => handshake::<p384::NistP384, T>(transport, suite, password, draw),
        PaceDomain::BrainpoolP384r1 => {
            handshake::<bp384::BrainpoolP384r1, T>(transport, suite, password, draw)
        }
    }
}

/// The handshake over the curve the suite's domain parameter names.
fn handshake<C: PaceCurve, T: CardTransport>(
    transport: &mut T,
    suite: PaceInfo,
    password: &Password<'_>,
    draw: ScalarSource<'_>,
) -> Result<Completed, PaceError<T::Error>> {
    let counter = set_authentication_template(transport, suite, password)?;
    // Draw both terminal scalars before GA-1 so a local RNG failure
    // cannot abort the handshake after the card has started a credential
    // try.
    let x_pcd = random_scalar_mod_n::<C, T::Error>(draw)?;
    let u_pcd = random_scalar_mod_n::<C, T::Error>(draw)?;
    // The mapping nonce lives in a scrubbed buffer for its whole lifetime.
    let nonce = get_encrypted_nonce(transport, password)?;
    let state = map_nonce_and_key_agreement::<C, T>(transport, password, &nonce, &x_pcd, &u_pcd)?;
    let keys = run_mutual_authentication(transport, suite, password, state)?;
    Ok(Completed { keys, counter })
}

/// Transmit a replay-safe command and demand a real response.
fn transmit<T: CardTransport>(
    transport: &mut T,
    command: &refineid_apdu::CommandApdu,
) -> Result<ResponseApdu, PaceError<T::Error>> {
    transport
        .transmit(command)
        .map_err(PaceError::Transport)?
        .into_response()
        .map_err(PaceError::Outcome)
}

/// Transmit one `GENERAL AUTHENTICATE` round and demand success. With a
/// PIN or PUK password, a counter answer names a wrong credential (BSI
/// TR-03110-3 section B.14.2).
fn exchange_round<T: CardTransport>(
    transport: &mut T,
    password: &Password<'_>,
    command: &refineid_apdu::CommandApdu,
    stage: &'static str,
) -> Result<ResponseApdu, PaceError<T::Error>> {
    let response = transmit(transport, command)?;
    if response.is_ok() {
        return Ok(response);
    }
    match (password.floored_credential(), response.status_word()) {
        (Some(FlooredCredential::Puk), StatusWord::PinIncorrect { retries }) => {
            Err(PaceError::WrongPuk {
                retries_left: retries,
            })
        }
        (
            Some(FlooredCredential::Pin1 | FlooredCredential::Pin2),
            StatusWord::PinIncorrect { retries },
        ) => Err(PaceError::WrongPin {
            retries_left: retries,
        }),
        (_, status) => Err(PaceError::Status(stage, status)),
    }
}

/// Step one: announce the mechanism, password reference, and domain,
/// then, for a PIN or the PUK, read the answer as the credential's tries
/// left and apply the retry floor. Returns the state the floor served,
/// `None` for the Card Access Number.
fn set_authentication_template<T: CardTransport>(
    transport: &mut T,
    suite: PaceInfo,
    password: &Password<'_>,
) -> Result<Option<PinStatus>, PaceError<T::Error>> {
    let mechanism = suite.protocol_oid();
    let mut encoder = refineid_ber::BerEncoder::with_capacity(mechanism.len());
    encoder.push_tlv(TAG_MSE_MECHANISM, mechanism)?;
    encoder.push_tlv(TAG_MSE_PASSWORD, [password.reference()])?;
    encoder.push_tlv(TAG_MSE_DOMAIN, [suite.domain().parameter_id()])?;
    let command = MseSetAt {
        data: encoder.finish(),
    }
    .into_apdu()?;
    let response = transmit(transport, &command)?;
    let status = response.status_word();
    let Some(credential) = password.floored_credential() else {
        return if response.is_ok() {
            Ok(None)
        } else {
            Err(PaceError::Status("MSE:Set AT", status))
        };
    };
    let pin_status = match status {
        StatusWord::Success => PinRetries::from_nibble(initial_tries(credential))
            .map_or(PinStatus::NoInfo, PinStatus::Remaining),
        StatusWord::PinIncorrect { retries } if retries.is_exhausted() => PinStatus::Locked,
        StatusWord::PinIncorrect { retries } => PinStatus::Remaining(retries),
        StatusWord::Other(SW_PASSWORD_DEACTIVATED) => return Err(PaceError::PasswordDeactivated),
        other => return Err(PaceError::Status("MSE:Set AT", other)),
    };
    check_retry_floor(credential, pin_status).map_err(PaceError::RetryFloor)?;
    Ok(Some(pin_status))
}

/// Step two: fetch and decrypt the card's nonce: a non-zero multiple of
/// the AES block, up to [`NONCE_MAX_LEN`], decrypted in CBC mode with
/// the all-zero IV over every block (ICAO Doc 9303 Part 11 section
/// 4.4.3.3).
fn get_encrypted_nonce<T: CardTransport>(
    transport: &mut T,
    password: &Password<'_>,
) -> Result<Zeroizing<Vec<u8>>, PaceError<T::Error>> {
    let request = refineid_ber::tlv(TAG_DYNAMIC_AUTH, [])?;
    let command = GeneralAuthenticate {
        chain: true,
        payload: request,
    }
    .into_apdu()?;
    let response = exchange_round(transport, password, &command, "GA-1 encrypted nonce")?;

    let outer = BerTlv::<DynamicAuthData>::parse_exact(&response.body)?;
    let inner = BerTlv::<EncryptedNonce>::parse_exact(outer.value())?;
    let length = inner.value().len();
    if length == 0 || length % AES_BLOCK != 0 || length > NONCE_MAX_LEN {
        return Err(PaceError::UnexpectedResponse(
            "encrypted nonce wrong length",
        ));
    }

    let k_pi = password.key();
    let ciphertext = Ciphertext::<AesCbc>::new(inner.value().to_vec());
    // The decrypted nonce is the PACE mapping secret; the buffer that
    // carries it is erased on drop.
    let nonce = Zeroizing::new(
        aes256_cbc_decrypt_no_padding(k_pi.as_bytes(), &BSI_TR03110_ZERO_IV, &ciphertext).map_err(
            |_unaligned| PaceError::UnexpectedResponse("encrypted nonce not block-aligned"),
        )?,
    );
    if nonce.len() != length {
        return Err(PaceError::UnexpectedResponse(
            "decrypted nonce wrong length",
        ));
    }
    Ok(nonce)
}

/// Steps three and four: map the nonce to a session generator by the
/// generic mapping, `G' = s * G + H` with `H` the anonymous
/// Diffie-Hellman point (ICAO Doc 9303 Part 11 section 4.4.3.3.1), then
/// run the ephemeral ECDH on it.
fn map_nonce_and_key_agreement<C: PaceCurve, T: CardTransport>(
    transport: &mut T,
    password: &Password<'_>,
    nonce: &[u8],
    x_pcd: &NonZeroScalar<C>,
    u_pcd: &NonZeroScalar<C>,
) -> Result<PaceMidwayState<C>, PaceError<T::Error>> {
    let x_pcd_public = Point::<C>::generator().scalar_mul(x_pcd);
    let x_pcd_bytes = x_pcd_public
        .encode_uncompressed()
        .ok_or(PaceError::InvalidPoint)?;
    let payload = refineid_ber::tlv(
        TAG_DYNAMIC_AUTH,
        refineid_ber::tlv(TAG_MAP_PCD_PUBLIC, x_pcd_bytes.as_bytes())?,
    )?;
    let command = GeneralAuthenticate {
        chain: true,
        payload,
    }
    .into_apdu()?;
    let response = exchange_round(transport, password, &command, "GA-2 map nonce")?;
    let outer = BerTlv::<DynamicAuthData>::parse_exact(&response.body)?;
    let card_y = BerTlv::<MappingDataOut>::parse_exact(outer.value())?;
    let y_picc = Point::<C>::decode_uncompressed(card_y.value()).ok_or(PaceError::InvalidPoint)?;
    reject_reflection(&x_pcd_public, &y_picc)?;

    // The mapped generator and everything it is built from depend on
    // the nonce and the private scalar; each lives in a scrubbed owner.
    let h = Zeroizing::new(y_picc.scalar_mul(x_pcd));
    let s_scalar = scalar_from_nonce::<C>(nonce);
    let s_g = Zeroizing::new(Point::<C>::generator().scalar_mul(&s_scalar));
    let mapped_g = Zeroizing::new(s_g.add(&h));

    let u_pcd_public = mapped_g.scalar_mul(u_pcd);
    let u_pcd_bytes = u_pcd_public
        .encode_uncompressed()
        .ok_or(PaceError::InvalidPoint)?;
    let payload = refineid_ber::tlv(
        TAG_DYNAMIC_AUTH,
        refineid_ber::tlv(TAG_KEY_AGREE_PCD_PUBLIC, u_pcd_bytes.as_bytes())?,
    )?;
    let command = GeneralAuthenticate {
        chain: true,
        payload,
    }
    .into_apdu()?;
    let response = exchange_round(transport, password, &command, "GA-3 key agreement")?;
    let outer = BerTlv::<DynamicAuthData>::parse_exact(&response.body)?;
    let card_v = BerTlv::<KeyAgreeOut>::parse_exact(outer.value())?;
    let v_picc = Point::<C>::decode_uncompressed(card_v.value()).ok_or(PaceError::InvalidPoint)?;
    reject_reflection(&u_pcd_public, &v_picc)?;

    Ok(PaceMidwayState {
        v_picc,
        u_pcd: *u_pcd,
        u_pcd_public,
    })
}

/// Step five: exchange and verify the mutual-authentication tokens, then
/// derive the session keys.
pub(crate) fn run_mutual_authentication<C: PaceCurve, T: CardTransport>(
    transport: &mut T,
    suite: PaceInfo,
    password: &Password<'_>,
    state: PaceMidwayState<C>,
) -> Result<SessionKeys, PaceError<T::Error>> {
    let shared = Zeroizing::new(state.v_picc.scalar_mul(&state.u_pcd));
    let shared_x_bytes = shared.x_coordinate().ok_or(PaceError::InvalidPoint)?;

    let k_enc = kdf_aes256(shared_x_bytes.as_slice(), KdfParam::Encryption);
    let k_mac = kdf_aes256(shared_x_bytes.as_slice(), KdfParam::Mac);

    let token_for_card = encode_auth_token(suite, &state.v_picc).ok_or(PaceError::InvalidPoint)?;
    let t_pcd = aes256_cmac_truncated(k_mac.as_bytes(), &token_for_card);

    let payload = refineid_ber::tlv(
        TAG_DYNAMIC_AUTH,
        refineid_ber::tlv(TAG_AUTH_TOKEN_PCD, t_pcd.as_bytes())?,
    )?;
    let command = GeneralAuthenticate {
        chain: false,
        payload,
    }
    .into_apdu()?;
    let response = exchange_round(transport, password, &command, "GA-4 mutual authentication")?;

    let outer = BerTlv::<DynamicAuthData>::parse_exact(&response.body)?;
    let card_tag = BerTlv::<AuthTokenOut>::parse_exact(outer.value())?;
    if card_tag.value().len() != AUTH_TOKEN_LEN {
        return Err(PaceError::UnexpectedResponse("card token wrong length"));
    }

    let token_for_us =
        encode_auth_token(suite, &state.u_pcd_public).ok_or(PaceError::InvalidPoint)?;
    let expected = aes256_cmac_truncated(k_mac.as_bytes(), &token_for_us);
    let tokens_match = expected.as_bytes().ct_eq(card_tag.value()).unwrap_u8() == 1;
    if !tokens_match {
        return Err(PaceError::AuthMismatch);
    }

    Ok(SessionKeys {
        k_enc,
        k_mac,
        ssc: Ssc::INITIAL,
    })
}

/// Build the authentication-token message-authentication input over a
/// public point with the suite's protocol identifier (BSI TR-03110-3
/// section A.2.4). `None` for the point at infinity, a degenerate input.
pub(crate) fn encode_auth_token<C: PaceCurve>(
    suite: PaceInfo,
    point: &Point<C>,
) -> Option<Vec<u8>> {
    let mechanism = suite.protocol_oid();
    let point_bytes = point.encode_uncompressed()?;
    let mut inner = refineid_ber::BerEncoder::with_capacity(mechanism.len());
    inner.push_tlv(TAG_ASN1_OID, mechanism).ok()?;
    inner
        .push_tlv(TAG_PUBLIC_KEY_POINT, point_bytes.as_bytes())
        .ok()?;
    refineid_ber::tlv2(TAG_PUBLIC_KEY_TEMPLATE, inner.finish()).ok()
}

/// Refuse a card point equal to the terminal's own point for the same
/// step. ICAO Doc 9303 Part 11 section 4.4.1, step 4 d, has both parties
/// check that the two key-agreement public keys differ; the mapping
/// exchange gets the same check. Both run before anything derived from
/// the card's point is computed or sent.
fn reject_reflection<C: PaceCurve, E>(
    ours: &Point<C>,
    theirs: &Point<C>,
) -> Result<(), PaceError<E>> {
    if bool::from(ours.ct_eq(theirs)) {
        return Err(PaceError::ReflectedKey);
    }
    Ok(())
}

/// Maximum rejection-sampling attempts before concluding the randomness
/// source is broken rather than spinning forever.
const MAX_SCALAR_DRAW_ATTEMPTS: usize = 64;

/// Draw a random scalar in the range one up to the subgroup order minus
/// one, by bounded rejection sampling: a draw is kept only when its
/// big-endian value is a canonical, nonzero scalar. The draw buffer and
/// the scalar are both scrubbed owners: the scalar is a private key for
/// the rest of the handshake.
fn random_scalar_mod_n<C: PaceCurve, E>(
    draw: ScalarSource<'_>,
) -> Result<Zeroizing<NonZeroScalar<C>>, PaceError<E>> {
    for _ in 0..MAX_SCALAR_DRAW_ATTEMPTS {
        let mut buffer = Zeroizing::new(FieldBytes::<C>::default());
        draw(buffer.as_mut_slice()).map_err(PaceError::Random)?;
        if let Some(scalar) = NonZeroScalar::<C>::from_repr(*buffer).into_option() {
            return Ok(Zeroizing::new(scalar));
        }
    }
    Err(PaceError::Random(rng::Failure::UNEXPECTED))
}

/// Lift a nonce to the mapping scalar: the nonce read as a big-endian
/// integer, reduced modulo the subgroup order. The generic mapping
/// multiplies the generator by `s` (ICAO Doc 9303 Part 11 section
/// 4.4.3.3.1), and `s * G` equals `(s mod n) * G`, so a nonce wider than
/// the order maps the same as its reduction. The reduction is Horner's
/// rule in the library's scalar field, one octet at a time. The scalar
/// is the password-protected mapping secret, so it is a scrubbed owner.
pub(crate) fn scalar_from_nonce<C: PaceCurve>(nonce: &[u8]) -> Zeroizing<Scalar<C>> {
    let radix = Scalar::<C>::from(OCTET_RADIX);
    let mut scalar = Zeroizing::new(Scalar::<C>::ZERO);
    for &octet in nonce {
        let shifted: Scalar<C> = *scalar * radix;
        let digit = Scalar::<C>::from(u64::from(octet));
        *scalar = shifted + digit;
    }
    scalar
}

#[cfg(test)]
mod tests;
