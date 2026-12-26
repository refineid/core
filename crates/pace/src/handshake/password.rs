// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Sealed PACE password abstraction and typed session-opening proofs.

use refineid_auth::{
    FlooredCredential, ManageOutcome, PUK_REFERENCE_ORGANIZATIONAL, PacePasswordKey, Pin1, Pin2,
    PinReferenceScheme, PinSlot, PinStatus, Puk, VerifyOutcome, counter_after_unanswered,
    counter_after_verify, lowered_counter,
};

use super::{
    ORGANIZATIONAL_PIN_INITIAL_TRIES, ORGANIZATIONAL_PUK_INITIAL_TRIES, PASSWORD_REF_CAN,
    PASSWORD_REF_MRZ,
};
use crate::can::{Can, Personal, UnknownCan};
use crate::crypto::symmetric::{AES_KEY_LEN, Aes256Key};
use crate::mrz::MrzKey;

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
    use crate::can::CanSecret;
    use crate::mrz::MrzSecret;

    /// Implemented only here, for the five PACE passwords.
    pub trait Sealed {
        /// The password as the handshake drives it.
        fn password(&self) -> Password<'_>;

        /// The proof a session this password opened carries; `counter` is
        /// the state the retry floor served at `MSE:Set AT`, `None` for
        /// the Card Access Number or MRZ key.
        fn opened_by(&self, counter: Option<PinStatus>) -> <Self as super::PacePassword>::OpenedBy
        where
            Self: super::PacePassword;
    }

    /// The password as the handshake drives it.
    #[derive(Debug)]
    pub enum Password<'a> {
        /// The Card Access Number printed on a citizen card or passport.
        Can(&'a CanSecret),
        /// The Machine Readable Zone key of a travel document (`PACE(MRZ)`).
        Mrz(&'a MrzSecret),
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

/// Proof that an MRZ key opened a PACE session (`PACE(MRZ)`). It proves
/// no cardholder verification.
#[derive(Debug)]
pub struct OpenedByMrz(pub(crate) ());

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

impl PacePassword for Can<UnknownCan> {
    type OpenedBy = OpenedByCan;
}

impl PacePassword for Can<Personal> {
    type OpenedBy = OpenedByCan;
}

impl PacePassword for MrzKey {
    type OpenedBy = OpenedByMrz;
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

impl sealed::Sealed for Can<UnknownCan> {
    fn password(&self) -> Password<'_> {
        Password::Can(self.secret())
    }

    fn opened_by(&self, _counter: Option<PinStatus>) -> OpenedByCan {
        OpenedByCan(())
    }
}

impl sealed::Sealed for Can<Personal> {
    fn password(&self) -> Password<'_> {
        Password::Can(self.secret())
    }

    fn opened_by(&self, _counter: Option<PinStatus>) -> OpenedByCan {
        OpenedByCan(())
    }
}

impl sealed::Sealed for MrzKey {
    fn password(&self) -> Password<'_> {
        Password::Mrz(self.secret())
    }

    fn opened_by(&self, _counter: Option<PinStatus>) -> OpenedByMrz {
        OpenedByMrz(())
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

/// Nominal PACE password reference transmitted in `MSE:Set AT`
/// (BSI TR-03110-3 section B.14.1; FINEID S4-2 v4.0 sections 4.2, 4.3 and 6).
///
/// Keeps raw password reference bytes restricted to the single `MSE:Set AT`
/// BER-encoding site instead of passing unrestricted `u8` across internal
/// handshake helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PasswordReference {
    Can,
    Mrz,
    OrgPin1,
    OrgPin2,
    OrgPuk,
}

impl PasswordReference {
    pub(super) const fn for_org_slot(slot: PinSlot) -> Self {
        match slot {
            PinSlot::Pin1 => Self::OrgPin1,
            PinSlot::Pin2 => Self::OrgPin2,
        }
    }

    pub(super) const fn of_password(password: &Password<'_>) -> Self {
        match password {
            Password::Can(_) => Self::Can,
            Password::Mrz(_) => Self::Mrz,
            Password::Pin1(_) => Self::OrgPin1,
            Password::Pin2(_) => Self::OrgPin2,
            Password::Puk(_) => Self::OrgPuk,
        }
    }

    /// The `MSE:Set AT` password reference octet (FINEID S4-2 v4.0 sections
    /// 4.2, 4.3 and 6; BSI TR-03110-3 section B.14.1).
    pub(super) const fn wire_byte(self) -> u8 {
        match self {
            Self::Can => PASSWORD_REF_CAN,
            Self::Mrz => PASSWORD_REF_MRZ,
            Self::OrgPin1 => PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
            Self::OrgPin2 => PinReferenceScheme::Organizational.reference(PinSlot::Pin2),
            Self::OrgPuk => PUK_REFERENCE_ORGANIZATIONAL,
        }
    }
}

impl Password<'_> {
    /// The credential whose retry counter a failed handshake spends;
    /// `None` for the Card Access Number and MRZ key, which have no counter.
    pub(super) const fn floored_credential(&self) -> Option<FlooredCredential> {
        match self {
            Self::Can(_) | Self::Mrz(_) => None,
            Self::Pin1(_) => Some(FlooredCredential::Pin1),
            Self::Pin2(_) => Some(FlooredCredential::Pin2),
            Self::Puk(_) => Some(FlooredCredential::Puk),
        }
    }

    /// `K_pi`, the nonce key (BSI TR-03110-3 section A.2.3): the
    /// password's character string under the password counter. A PIN's
    /// or the PUK's key is derived inside the crate that owns it.
    pub(super) fn key(&self) -> PasswordKey {
        match self {
            Self::Can(can) => PasswordKey::Can(can.pace_password_key()),
            Self::Mrz(mrz) => PasswordKey::Can(mrz.pace_password_key()),
            Self::Pin1(pin) => PasswordKey::Credential(pin.pace_password_key()),
            Self::Pin2(pin) => PasswordKey::Credential(pin.pace_password_key()),
            Self::Puk(puk) => PasswordKey::Credential(puk.pace_password_key()),
        }
    }
}

/// The tries `credential` starts with on the organizational card, which
/// `MSE:Set AT` reports as success.
pub(super) const fn initial_tries(credential: FlooredCredential) -> u8 {
    match credential {
        FlooredCredential::Pin1 | FlooredCredential::Pin2 => ORGANIZATIONAL_PIN_INITIAL_TRIES,
        FlooredCredential::Puk => ORGANIZATIONAL_PUK_INITIAL_TRIES,
    }
}

/// A derived nonce key, from the Card Access Number or from a credential
/// `refineid-auth` owns; both zeroize on drop.
pub(super) enum PasswordKey {
    Can(Aes256Key),
    Credential(PacePasswordKey),
}

impl PasswordKey {
    pub(super) const fn as_bytes(&self) -> &[u8; AES_KEY_LEN] {
        match self {
            Self::Can(key) => key.as_bytes(),
            Self::Credential(key) => key.as_bytes(),
        }
    }
}
