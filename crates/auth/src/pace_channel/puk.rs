// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Activation and unblock on a channel PACE opened with the PUK.

use refineid_apdu::CardTransport;

use super::counter::exchange_unanswered;
#[cfg(doc)]
use super::counter::{counter_after_unanswered, lowered_counter};
use super::{CHANNEL_NUMBERING, ChannelProof, sealed};
use crate::credentials::{Pin1, Pin2, Puk};
use crate::manage::{ManageOutcome, reset_new_only, verify_puk};
use crate::pin_lengths::CardPinLengths;
use crate::retry_risk::{FlooredCredential, check_retry_floor};
use crate::verify::{AuthError, PinSlot, PinStatus};

/// A secure channel PACE opened with the PUK.
///
/// Implemented by `refineid-pace` for the channel only a handshake with a
/// [`Puk`] produces. The channel keeps the PUK's counter as the card last
/// reported it on the channel; [`PukPaceChannel::lower_puk_counter`]
/// only ever lowers it, so the one source of a counter the floor serves
/// is the handshake's `MSE:Set AT` answer.
pub trait PukPaceChannel: CardTransport + sealed::Sealed {
    /// The PUK's counter as the card last reported it on this channel.
    fn puk_counter(&self) -> PinStatus;

    /// Lower the record by the card's answer to a PUK presentation on
    /// this channel; see [`lowered_counter`].
    fn lower_puk_counter(&mut self, answer: ManageOutcome);

    /// Record that a PUK presentation received no authenticated answer
    /// on this channel; see [`counter_after_unanswered`].
    fn mark_puk_counter_unanswered(&mut self);
}

/// Activation and unblock on a channel PACE opened with the PUK.
///
/// Exists only on a [`PukPaceChannel`]: a channel the Card Access Number,
/// PIN 1 or PIN 2 opened does not have these methods. Each takes the
/// [`CardPinLengths`] the session read and refuses an entry the card
/// does not accept before any command. Activation under FINEID S4-1 v4.2
/// section 4.6.1 is these resets, one per PIN that awaits it.
pub trait PukPaceChannelOps: PukPaceChannel + Sized {
    /// Reset PIN 1's retry counter and set `new`.
    ///
    /// Under [`ChannelProof::PaceHandshake`] one RESET RETRY COUNTER
    /// carries only the new PIN; nothing presents the PUK and no try can
    /// be spent. Under [`ChannelProof::PresentAgain`] the retry floor is
    /// applied to the channel's PUK record, the PUK is verified as its
    /// own object, the record is lowered by the answer, and only an
    /// accepted PUK lets the reset go out.
    ///
    /// # Errors
    ///
    /// [`AuthError::PinLength`] when the card does not accept the length
    /// of an entry, and [`AuthError::RetryFloor`] when the PUK record
    /// reads one try left or is unknown; nothing is sent either
    /// way. At no tries left or blocked the card answers for itself.
    /// [`AuthError`] on a transport failure or state transition. A
    /// refused PUK is [`ManageOutcome::WrongCredential`]; a reset the card
    /// does not authorise on this channel is [`ManageOutcome::Other`].
    fn reset_pin1_after_puk_pace(
        &mut self,
        lengths: &CardPinLengths,
        new: Pin1,
        proof: ChannelProof<Puk>,
    ) -> Result<ManageOutcome, AuthError<Self::Error>> {
        lengths.check_pin1(&new).map_err(AuthError::PinLength)?;
        reset_after_puk_pace(self, lengths, PinSlot::Pin1, new.digits(), proof)
    }

    /// Reset PIN 2's retry counter and set `new`.
    ///
    /// PIN 2 is the Signature PIN SIG local to `DF.ESIGN` (FINEID S4-2 v4.0
    /// section 4.2); the caller must select `DF.ESIGN` before calling this
    /// method (see `Documentation/reference/pace.md`).
    ///
    /// # Errors
    ///
    /// As [`PukPaceChannelOps::reset_pin1_after_puk_pace`].
    fn reset_pin2_after_puk_pace(
        &mut self,
        lengths: &CardPinLengths,
        new: Pin2,
        proof: ChannelProof<Puk>,
    ) -> Result<ManageOutcome, AuthError<Self::Error>> {
        lengths.check_pin2(&new).map_err(AuthError::PinLength)?;
        reset_after_puk_pace(self, lengths, PinSlot::Pin2, new.digits(), proof)
    }
}

impl<T: PukPaceChannel> PukPaceChannelOps for T {}

/// The reset of `slot` on a PUK channel, after the new PIN's length was
/// checked.
fn reset_after_puk_pace<T: PukPaceChannel>(
    channel: &mut T,
    lengths: &CardPinLengths,
    slot: PinSlot,
    new: &[u8],
    proof: ChannelProof<Puk>,
) -> Result<ManageOutcome, AuthError<T::Error>> {
    let scheme = CHANNEL_NUMBERING;
    if let ChannelProof::PresentAgain(puk) = proof {
        lengths.check_puk(&puk).map_err(AuthError::PinLength)?;
        check_retry_floor(FlooredCredential::Puk, channel.puk_counter())
            .map_err(AuthError::RetryFloor)?;
        let verified = match verify_puk(channel, scheme, puk.digits()) {
            Ok(outcome) => outcome,
            Err(error) => {
                if exchange_unanswered(&error) {
                    channel.mark_puk_counter_unanswered();
                }
                return Err(error);
            }
        };
        channel.lower_puk_counter(verified);
        if !matches!(verified, ManageOutcome::Ok) {
            return Ok(verified);
        }
    }
    reset_new_only(channel, scheme, slot, new).inspect_err(|error| {
        if exchange_unanswered(error) {
            channel.mark_puk_counter_unanswered();
        }
    })
}
