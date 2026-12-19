// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PIN 2 presentation and change on a channel PACE opened with PIN 2.

use refineid_apdu::CardTransport;
use refineid_pkcs15::{Pkcs15Error, Pkcs15Ops as _};

use super::counter::exchange_unanswered;
#[cfg(doc)]
use super::counter::{counter_after_unanswered, counter_after_verify, lowered_counter};
use super::{CHANNEL_NUMBERING, ChannelProof, sealed};
use crate::credentials::Pin2;
use crate::manage::{ManageOutcome, change, reset_new_only};
use crate::pin_lengths::CardPinLengths;
use crate::retry_risk::{FlooredCredential, check_retry_floor};
use crate::verify::{AuthError, PinSlot, PinStatus, VerifyOutcome, verify_digits};

/// Unforgeable witness minted exclusively by [`Pin2PaceChannelOps`] after
/// receiving a card answer to an actual PIN 2 `VERIFY` command, preventing
/// external callers from raising the tracked PIN 2 retry counter without a
/// card exchange.
pub struct Pin2VerifyWitness(());

impl Pin2VerifyWitness {
    const fn mint() -> Self {
        Self(())
    }
}

/// A secure channel PACE opened with PIN 2.
///
/// Implemented by `refineid-pace` for the channel only a handshake with a
/// [`Pin2`] produces. The channel keeps PIN 2's counter as the card last
/// reported it: the `MSE:Set AT` answer the retry floor served, then
/// every VERIFY's answer on the channel ([`counter_after_verify`]). An
/// accepted VERIFY leaves PIN 2 verified with its counter at the limit,
/// so it is the one answer that raises the record.
pub trait Pin2PaceChannel: CardTransport + sealed::Sealed {
    /// PIN 2's counter as the card last reported it on this channel.
    fn pin2_counter(&self) -> PinStatus;

    /// Settle the record by the card's answer to a PIN 2 VERIFY on this
    /// channel; see [`counter_after_verify`]. Requires a
    /// [`Pin2VerifyWitness`] minted after a card exchange.
    fn settle_pin2_counter(&mut self, answer: VerifyOutcome, _witness: Pin2VerifyWitness);

    /// Lower the record by the card's answer to a PIN 2 change on this
    /// channel; see [`lowered_counter`]. An accepted change leaves the
    /// record as it stands.
    fn lower_pin2_counter(&mut self, answer: ManageOutcome);

    /// Record that a PIN 2 presentation received no authenticated answer
    /// on this channel; see [`counter_after_unanswered`].
    fn mark_pin2_counter_unanswered(&mut self);
}

/// Why a PIN 2 change on a channel PACE opened with PIN 2 was not made.
#[derive(Debug)]
pub enum Pin2ChangeError<E> {
    /// A refusal before any command, or a failure of the change command
    /// itself: [`AuthError::PinLength`] and [`AuthError::RetryFloor`]
    /// send nothing.
    Auth(AuthError<E>),
    /// DF.ESIGN could not be made current; no PIN was sent.
    Directory(Pkcs15Error<E>),
}

impl<E: core::fmt::Display> core::fmt::Display for Pin2ChangeError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Auth(e) => write!(f, "change Signature PIN 2: {e}"),
            Self::Directory(e) => write!(f, "select DF.ESIGN: {e}"),
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display + 'static> core::error::Error for Pin2ChangeError<E> {}

/// The PIN 2 presentation and the PIN 2 change on a channel PACE opened
/// with PIN 2.
///
/// Exists only on a [`Pin2PaceChannel`]. The organizational card does
/// not answer the counter-safe empty VERIFY over secure messaging with a
/// counter, so the floor is applied to the channel's own record instead
/// of a probe, and no probe is sent.
pub trait Pin2PaceChannelOps: Pin2PaceChannel + Sized {
    /// VERIFY PIN 2 inside the channel under the retry floor on the
    /// channel's record: refused at one try left or an unknown
    /// record, sent otherwise. The card's answer settles the record; an
    /// unanswered presentation marks the record unknown unless already
    /// blocked.
    ///
    /// # Errors
    ///
    /// [`AuthError::RetryFloor`] when the record reads one try
    /// left or is unknown; nothing is sent. [`AuthError`] on a transport
    /// failure or state transition. A wrong PIN is
    /// [`VerifyOutcome::WrongPin`], a blocked PIN
    /// [`VerifyOutcome::Locked`], the card's own answers.
    fn verify_pin2_after_pin2_pace(
        &mut self,
        pin: Pin2,
    ) -> Result<VerifyOutcome, AuthError<Self::Error>> {
        check_retry_floor(FlooredCredential::Pin2, self.pin2_counter())
            .map_err(AuthError::RetryFloor)?;
        let outcome = match verify_digits(self, CHANNEL_NUMBERING, PinSlot::Pin2, pin.digits()) {
            Ok(outcome) => outcome,
            Err(error) => {
                if exchange_unanswered(&error) {
                    self.mark_pin2_counter_unanswered();
                }
                return Err(error);
            }
        };
        self.settle_pin2_counter(outcome, Pin2VerifyWitness::mint());
        Ok(outcome)
    }

    /// Set `new` as PIN 2, from DF.ESIGN.
    ///
    /// PIN 2 is the Signature PIN SIG, local to DF.ESIGN (FINEID S4-2
    /// v4.0 section 4.2), and DF.ESIGN is the directory every PIN 2
    /// command of the organizational card has been observed in, so this
    /// selects DF.ESIGN by name from the MF before the change, after
    /// every refusal that sends nothing. Under
    /// [`ChannelProof::PaceHandshake`] one RESET RETRY COUNTER carries
    /// only the new PIN, the change BSI TR-03110-3 section B.7.1 defines
    /// after PACE with the PIN; nothing presents PIN 2. Under
    /// [`ChannelProof::PresentAgain`] the retry floor is applied to the
    /// channel's PIN 2 record, one CHANGE REFERENCE DATA carries the
    /// current PIN and the new one, and the record is lowered by the
    /// answer.
    ///
    /// # Errors
    ///
    /// [`AuthError::PinLength`] when the card does not accept the length
    /// of an entry, and [`AuthError::RetryFloor`] when the PIN 2 record
    /// reads one try left or is unknown, both under
    /// [`Pin2ChangeError::Auth`]; nothing is sent either way. At no tries
    /// left or blocked the card answers for itself.
    /// [`Pin2ChangeError::Directory`] when DF.ESIGN cannot be made
    /// current; no PIN is sent. [`Pin2ChangeError::Auth`] on a transport
    /// failure or state transition of the change. A wrong current PIN is
    /// [`ManageOutcome::WrongCredential`]; a reset the card does not
    /// authorise on this channel is [`ManageOutcome::Other`].
    fn change_pin2_after_pin2_pace(
        &mut self,
        lengths: &CardPinLengths,
        new: Pin2,
        proof: ChannelProof<Pin2>,
    ) -> Result<ManageOutcome, Pin2ChangeError<Self::Error>> {
        lengths
            .check_pin2(&new)
            .map_err(|refusal| Pin2ChangeError::Auth(AuthError::PinLength(refusal)))?;
        if let ChannelProof::PresentAgain(current) = &proof {
            lengths
                .check_pin2(current)
                .map_err(|refusal| Pin2ChangeError::Auth(AuthError::PinLength(refusal)))?;
            check_retry_floor(FlooredCredential::Pin2, self.pin2_counter())
                .map_err(|refusal| Pin2ChangeError::Auth(AuthError::RetryFloor(refusal)))?;
        }
        self.select_esign_directory()
            .map_err(Pin2ChangeError::Directory)?;
        let scheme = CHANNEL_NUMBERING;
        match proof {
            ChannelProof::PaceHandshake => {
                reset_new_only(self, scheme, PinSlot::Pin2, new.digits()).map_err(|error| {
                    if exchange_unanswered(&error) {
                        self.mark_pin2_counter_unanswered();
                    }
                    Pin2ChangeError::Auth(error)
                })
            }
            ChannelProof::PresentAgain(current) => {
                let outcome =
                    match change(self, scheme, PinSlot::Pin2, current.digits(), new.digits()) {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            if exchange_unanswered(&error) {
                                self.mark_pin2_counter_unanswered();
                            }
                            return Err(Pin2ChangeError::Auth(error));
                        }
                    };
                self.lower_pin2_counter(outcome);
                Ok(outcome)
            }
        }
    }
}

impl<T: Pin2PaceChannel> Pin2PaceChannelOps for T {}
