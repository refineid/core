// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PIN management on a secure channel PACE opened with the PUK, PIN 1 or
//! PIN 2, and the PIN 2 presentation on a channel PACE opened with PIN 2.
//!
//! The organizational card answers every command on its contactless
//! interface only after PACE, and enables PACE with PIN 1, PIN 2 or the
//! PUK (FINEID S4-2 v4.0 sections 4.2 and 6). A channel PACE opened with
//! the PUK is where a blocked PIN is set -- the activation of a card
//! that ships with blocked PINs (FINEID S4-1 v4.2 section 4.6.1) and the
//! unblock -- and a channel PACE opened with PIN 1 or PIN 2 is where
//! that PIN is changed. BSI TR-03110-3 section B.7.1 has the terminal
//! unblock or change the PIN on such a channel with RESET RETRY COUNTER
//! carrying only the new PIN: PACE with the PUK or the PIN is the
//! authorisation, and the credential is not sent again. FINEID S4-2 v4.0 section 4.3 states the
//! reset's contactless access condition as the PUK's security
//! environment together with PACE, and the change's as PACE alone, with
//! the current PIN in the command (IAS ECC v1.0.1 section 9.4.2). Whether
//! the organizational card counts a completed PACE with the PUK, or with
//! a PIN, as the authorisation its reset needs is not stated there, so
//! each operation takes the choice as a [`ChannelProof`]: rely on the
//! handshake, or present the credential once more inside the channel.
//! Real hardware decides which one the card accepts.
//!
//! The channel types live in `refineid-pace`, which implements
//! [`PukPaceChannel`], [`Pin1PaceChannel`] and [`Pin2PaceChannel`] only
//! for the channels the matching password opened; the operations here
//! exist only on those channels. A channel PACE opened with PIN 2 signs
//! once on the handshake's presentation, and every further signature on
//! it presents PIN 2 again with
//! [`Pin2PaceChannelOps::verify_pin2_after_pin2_pace`]. Presenting the
//! credential again is floored by the one rule
//! every presentation follows (`check_retry_floor`), on the channel's
//! own record of the counter: the `MSE:Set AT` answer that opened the
//! channel, lowered by every later answer that reported fewer tries. The
//! record stands in for the counter-safe probe the plain primitives
//! send, because the organizational card does not answer the empty
//! VERIFY over secure messaging with a counter; the operations here send
//! the crate-private commands directly, so the record is read once and
//! no second probe is made.

mod counter;
mod pin1;
mod pin2;
mod puk;

pub use counter::{counter_after_unanswered, counter_after_verify, lowered_counter};
pub use pin1::{Pin1PaceChannel, Pin1PaceChannelOps};
pub use pin2::{Pin2ChangeError, Pin2PaceChannel, Pin2PaceChannelOps, Pin2VerifyWitness};
pub use puk::{PukPaceChannel, PukPaceChannelOps};

use crate::verify::PinReferenceScheme;

/// The numbering every operation here addresses the card under. PACE
/// with a PIN or the PUK exists only on the organizational card (FINEID
/// S4-2 v4.0 section 6), so the channel's type fixes it; the
/// [`CardPinLengths`](crate::pin_lengths::CardPinLengths) an operation
/// takes supply only the lengths.
const CHANNEL_NUMBERING: PinReferenceScheme = PinReferenceScheme::Organizational;

/// How an operation on a PACE channel proves the credential the card
/// needs verified.
///
/// The caller names the choice at every call; there is no implicit one.
/// [`ChannelProof::PaceHandshake`]: the handshake that opened the channel
/// is the proof and nothing carries the credential again.
/// [`ChannelProof::PresentAgain`] carries it once more inside secure
/// messaging, under the retry floor. Which one the organizational card
/// accepts is a hardware finding: the resets after PACE with the PUK take
/// the handshake, the PIN 1 change takes `PresentAgain`
/// (Documentation/reference/pace.md).
#[derive(Debug)]
pub enum ChannelProof<C> {
    /// The completed PACE handshake is the proof; the credential is not
    /// sent (BSI TR-03110-3 section B.7.1).
    PaceHandshake,
    /// The credential is presented once more inside the channel.
    PresentAgain(C),
}

/// Internal sealing module for PACE channel traits.
///
/// Only `refineid-pace`'s verified `SmTransport` session types may
/// implement [`PukPaceChannel`], [`Pin1PaceChannel`], and
/// [`Pin2PaceChannel`] so custom transports cannot bypass retry-floor
/// counter bookkeeping.
#[doc(hidden)]
pub mod sealed {
    pub trait Sealed {}
}

#[cfg(test)]
mod tests;
