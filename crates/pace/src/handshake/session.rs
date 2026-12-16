// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PACE session keys, send sequence counter, errors, and midway handshake state.

use elliptic_curve::NonZeroScalar;
use zeroize::ZeroizeOnDrop;

use refineid_apdu::{CommandDataError, PinRetries, StatusWord, TransportOutcome};
use refineid_auth::{PinStatus, RetryFloorRefusal};
use refineid_ber::{BerEncodeError, BerError};
use refineid_pkcs15::Pkcs15Error;

use crate::card_access::CardAccessError;
use crate::crypto::curve::{PaceCurve, Point};
use crate::crypto::symmetric::{AES_BLOCK, Aes256Key};
use crate::rng;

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
/// proof `O` of the password that opened it ([`super::OpenedByCan`],
/// [`super::OpenedByPin1`], [`super::OpenedByPin2`] or [`super::OpenedByPuk`]).
///
/// Not clonable: one PACE run establishes one channel, and duplicating the
/// keys would let two channels share a send sequence counter -- a repeated
/// CBC IV and CMAC input -- and would duplicate a PIN 2 presentation. The
/// fields are crate-private; only [`super::run_pace`] creates a session, and the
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
    /// Initial counter value mandated by ICAO Doc 9303 / BSI TR-03110-3 section F.4.
    const INITIAL_COUNTER: u128 = 0;

    /// Counter step applied before every secure-messaging wrap and unwrap.
    const STEP: u128 = 1;

    /// The fresh-session counter, all zero.
    pub const INITIAL: Self = Self(Self::INITIAL_COUNTER.to_be_bytes());

    /// Step the counter by one, big-endian, wrapping at the block
    /// boundary as the card's arithmetic does.
    pub fn increment(&mut self) {
        let next = u128::from_be_bytes(self.0).wrapping_add(Self::STEP);
        self.0 = next.to_be_bytes();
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
    pub(super) v_picc: Point<C>,
    /// The terminal's ephemeral private scalar.
    pub(super) u_pcd: NonZeroScalar<C>,
    /// The terminal's key-agreement public point.
    pub(super) u_pcd_public: Point<C>,
}

/// What a completed handshake hands to the session.
pub(crate) struct Completed {
    /// The session keys and counter.
    pub(crate) keys: SessionKeys,
    /// The credential state the retry floor served at `MSE:Set AT`;
    /// `None` for the Card Access Number.
    pub(crate) counter: Option<PinStatus>,
}
