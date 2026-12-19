// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Password-proof channel implementations over [`SmTransport`].

use refineid_apdu::CardTransport;
use refineid_auth::{
    ManageOutcome, Pin1PaceChannel, Pin2PaceChannel, PinStatus, PukPaceChannel, VerifyOutcome,
};

use crate::handshake::{OpenedByPin1, OpenedByPin2, OpenedByPuk, Pin2PresentationSpent};

use super::transport::SmTransport;

impl<T: CardTransport> SmTransport<T, OpenedByPin2> {
    /// Spend the one PIN 2 presentation the handshake made on this
    /// channel; the qualified-signature key it unlocks is the only
    /// consumer.
    ///
    /// # Errors
    ///
    /// [`Pin2PresentationSpent`] when the presentation was already
    /// spent; the card then needs a fresh VERIFY PIN 2 on the channel.
    pub const fn spend_pin2_presentation(&mut self) -> Result<(), Pin2PresentationSpent> {
        self.opened_by.spend()
    }
}

/// The channel only a PACE handshake with the PUK opens: the PIN resets
/// of `refineid_auth::PukPaceChannelOps` run on it.
impl<T: CardTransport> refineid_auth::pace_channel::sealed::Sealed for SmTransport<T, OpenedByPuk> {}

impl<T: CardTransport> PukPaceChannel for SmTransport<T, OpenedByPuk> {
    fn puk_counter(&self) -> PinStatus {
        self.opened_by.counter()
    }

    fn lower_puk_counter(&mut self, answer: ManageOutcome) {
        self.opened_by.lower(answer);
    }

    fn mark_puk_counter_unanswered(&mut self) {
        self.opened_by.mark_unanswered();
    }
}

/// The channel only a PACE handshake with PIN 2 opens: the PIN 2
/// presentation and the PIN 2 change of `refineid_auth::Pin2PaceChannelOps`
/// run on it, floored on this record and never on a probe over secure
/// messaging.
impl<T: CardTransport> refineid_auth::pace_channel::sealed::Sealed
    for SmTransport<T, OpenedByPin2>
{
}

impl<T: CardTransport> Pin2PaceChannel for SmTransport<T, OpenedByPin2> {
    fn pin2_counter(&self) -> PinStatus {
        self.opened_by.counter()
    }

    fn settle_pin2_counter(
        &mut self,
        answer: VerifyOutcome,
        _witness: refineid_auth::pace_channel::Pin2VerifyWitness,
    ) {
        self.opened_by.settle(answer);
    }

    fn lower_pin2_counter(&mut self, answer: ManageOutcome) {
        self.opened_by.lower(answer);
    }

    fn mark_pin2_counter_unanswered(&mut self) {
        self.opened_by.mark_unanswered();
    }
}

/// The channel only a PACE handshake with PIN 1 opens: the PIN 1 change
/// of `refineid_auth::Pin1PaceChannelOps` runs on it.
impl<T: CardTransport> refineid_auth::pace_channel::sealed::Sealed
    for SmTransport<T, OpenedByPin1>
{
}

impl<T: CardTransport> Pin1PaceChannel for SmTransport<T, OpenedByPin1> {
    fn pin1_counter(&self) -> PinStatus {
        self.opened_by.counter()
    }

    fn lower_pin1_counter(&mut self, answer: ManageOutcome) {
        self.opened_by.lower(answer);
    }

    fn mark_pin1_counter_unanswered(&mut self) {
        self.opened_by.mark_unanswered();
    }
}
