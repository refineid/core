// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PIN 1 change on a channel PACE opened with PIN 1.

use refineid_apdu::CardTransport;

use super::counter::exchange_unanswered;
#[cfg(doc)]
use super::counter::{counter_after_unanswered, lowered_counter};
use super::{CHANNEL_NUMBERING, ChannelProof, sealed};
use crate::credentials::Pin1;
use crate::manage::{ManageOutcome, change, reset_new_only};
use crate::pin_lengths::CardPinLengths;
use crate::retry_risk::{FlooredCredential, check_retry_floor};
use crate::verify::{AuthError, PinSlot, PinStatus};

/// A secure channel PACE opened with PIN 1.
///
/// Implemented by `refineid-pace` for the channel only a handshake with a
/// [`Pin1`] produces, with the same one-way counter record as
/// [`PukPaceChannel`](super::PukPaceChannel).
pub trait Pin1PaceChannel: CardTransport + sealed::Sealed {
    /// PIN 1's counter as the card last reported it on this channel.
    fn pin1_counter(&self) -> PinStatus;

    /// Lower the record by the card's answer to a PIN 1 presentation on
    /// this channel; see [`lowered_counter`].
    fn lower_pin1_counter(&mut self, answer: ManageOutcome);

    /// Record that a PIN 1 presentation received no authenticated answer
    /// on this channel; see [`counter_after_unanswered`].
    fn mark_pin1_counter_unanswered(&mut self);
}

/// PIN 1 change on a channel PACE opened with PIN 1.
///
/// Exists only on a [`Pin1PaceChannel`].
pub trait Pin1PaceChannelOps: Pin1PaceChannel + Sized {
    /// Set `new` as PIN 1.
    ///
    /// Under [`ChannelProof::PaceHandshake`] one RESET RETRY COUNTER
    /// carries only the new PIN, the change BSI TR-03110-3 section B.7.1
    /// defines after PACE with the PIN; nothing presents PIN 1. Under
    /// [`ChannelProof::PresentAgain`] the retry floor is applied to the
    /// channel's PIN 1 record, one CHANGE REFERENCE DATA carries the
    /// current PIN and the new one, and the record is lowered by the
    /// answer.
    ///
    /// # Errors
    ///
    /// [`AuthError::PinLength`] when the card does not accept the length
    /// of an entry, and [`AuthError::RetryFloor`] when the PIN 1 record
    /// reads one try left or is unknown; nothing is sent either
    /// way. At no tries left or blocked the card answers for itself.
    /// [`AuthError`] on a transport failure or state transition. A wrong
    /// current PIN is [`ManageOutcome::WrongCredential`]; a reset the card
    /// does not authorise on this channel is [`ManageOutcome::Other`].
    fn change_pin1_after_pin1_pace(
        &mut self,
        lengths: &CardPinLengths,
        new: Pin1,
        proof: ChannelProof<Pin1>,
    ) -> Result<ManageOutcome, AuthError<Self::Error>> {
        lengths.check_pin1(&new).map_err(AuthError::PinLength)?;
        let scheme = CHANNEL_NUMBERING;
        match proof {
            ChannelProof::PaceHandshake => {
                reset_new_only(self, scheme, PinSlot::Pin1, new.digits()).inspect_err(|error| {
                    if exchange_unanswered(error) {
                        self.mark_pin1_counter_unanswered();
                    }
                })
            }
            ChannelProof::PresentAgain(current) => {
                lengths.check_pin1(&current).map_err(AuthError::PinLength)?;
                check_retry_floor(FlooredCredential::Pin1, self.pin1_counter())
                    .map_err(AuthError::RetryFloor)?;
                let outcome =
                    match change(self, scheme, PinSlot::Pin1, current.digits(), new.digits()) {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            if exchange_unanswered(&error) {
                                self.mark_pin1_counter_unanswered();
                            }
                            return Err(error);
                        }
                    };
                self.lower_pin1_counter(outcome);
                Ok(outcome)
            }
        }
    }
}

impl<T: Pin1PaceChannel> Pin1PaceChannelOps for T {}
