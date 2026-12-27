// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! FINEID and Estonian eID PIN retry-risk states and the retry floor.
//!
//! FINEID PINs allow five attempts before locking; Estonian eID PINs and
//! PUKs allow three (GED24035). The risk states below map the live retry
//! counter on the card profile's scale to a severity, and
//! [`check_retry_floor`] / [`check_retry_floor_with_scheme`] is the one
//! rule for every credential -- PIN 1, PIN 2, the PUK and the activation
//! code -- before a command that could spend a try: refused at one try
//! left (the last attempt) or an unreadable counter; sent otherwise, the
//! card answering for itself at zero or blocked.
//!
//! On five-attempt FINEID cards, five, four, three or two tries left (and
//! a PIN the card reports verified) are served. On three-attempt Estonian
//! eID cards, three or two tries left (and a PIN reported verified) are
//! served: a single wrong attempt drops the counter from three to two,
//! leaving one retry before the one-try floor, while a second wrong
//! attempt drops it to one, which hits the floor so subsequent attempts
//! are refused (e.g. as `CKR_PIN_LOCKED` at the PKCS#11 layer) rather
//! than spending the final attempt. At zero tries left or a blocked
//! credential the command goes out too, because the card refuses it and
//! spends nothing, and which code the holder has in hand (a PUK, or the
//! activation code of a card that ships with blocked PINs) is inferred,
//! never known, so this software does not close a recovery the card would
//! allow. At one try left, at a count above the profile's limit, and at a
//! status that carries no counter, nothing is sent: this software never
//! spends the last attempt, and a lockout is never its doing.
//!
//! The primitives that present a credential -- VERIFY, CHANGE REFERENCE
//! DATA, RESET RETRY COUNTER and the organizational card's PUK VERIFY --
//! read the counter themselves with the counter-safe probe and apply
//! this rule before the first command that carries the credential, so
//! no caller can spend a try by mistake. The rule became the same for
//! every credential by the maintainer's decision of 2026-11-07; before
//! it, the PINs were also refused at zero tries left and at a blocked
//! PIN, which only the card can judge.
//!
//! FINEID S1 v4.2 leaves the PUK's try limit to card personalization;
//! the floor reads the FINEID PUK on the five-try scale and the Estonian
//! eID PUK on the three-try scale. A blocked PUK cannot be recovered.
//! Setting a new PIN with the PUK is not a PIN attempt, so the PUK path
//! is gated by the PUK's own counter, whatever the target PIN's counter
//! reads. A PUK the card reports verified carries no count of the try a
//! wrong PUK would spend, so it is refused as unreadable. Holding PIN 1
//! for reuse is separate and stricter: it requires the card to report its
//! profile's pristine counter (five on FINEID, three on Estonian eID), or
//! PIN 1 standing verified, which a successful VERIFY leaves with the
//! counter at its limit (FINEID S1 v4.2 section 3.5).

use core::fmt;

use refineid_apdu::PinRetries;

use crate::verify::{PinReferenceScheme, PinSlot, PinStatus};

/// A credential whose retry counter the floor guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlooredCredential {
    /// PIN 1, presented by VERIFY or CHANGE REFERENCE DATA.
    Pin1,
    /// PIN 2, presented by VERIFY or CHANGE REFERENCE DATA.
    Pin2,
    /// The PUK, presented by RESET RETRY COUNTER or the organizational
    /// card's PUK VERIFY; on cards that ship with blocked PINs the
    /// activation PIN is presented under the PUK's counter.
    Puk,
}

impl FlooredCredential {
    /// The name the refusal text uses.
    const fn name(self) -> &'static str {
        match self {
            Self::Pin1 => "Basic PIN 1",
            Self::Pin2 => "Signature PIN 2",
            Self::Puk => "the PUK",
        }
    }
}

impl From<PinSlot> for FlooredCredential {
    fn from(slot: PinSlot) -> Self {
        match slot {
            PinSlot::Pin1 => Self::Pin1,
            PinSlot::Pin2 => Self::Pin2,
        }
    }
}

/// Retry count of a pristine FINEID PIN.
const RETRIES_PRISTINE: u8 = 5;
/// Retry count after one wrong attempt on a five-try FINEID PIN.
const RETRIES_ONE_SPENT: u8 = 4;
/// Retry count after two wrong attempts on a five-try FINEID PIN, and the
/// pristine retry count of a three-try Estonian eID PIN.
const RETRIES_THREE: u8 = 3;
/// Lowest retry count at which an attempt is served with the last try
/// spared.
const RETRIES_FLOOR: u8 = 2;
/// Retry count at which credential lockout is one wrong try away: below
/// the floor, no credential is spent here.
const RETRIES_LOCKDOWN_IMMINENT: u8 = 1;
/// Retry count after the credential is exhausted.
const RETRIES_EXHAUSTED: u8 = 0;

/// Severity derived from a retry counter on the card profile's scale
/// (five attempts on FINEID, three on Estonian eID).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinRetryRisk {
    /// The profile's pristine counter (five on FINEID, three on Estonian eID):
    /// normal operating conditions.
    NormalOperatingConditions,
    /// Four attempts remain on a five-try card: a disturbance was detected.
    DisturbanceDetected,
    /// Three attempts remain on a five-try card: a security incident is
    /// declared.
    SecurityIncidentDeclared,
    /// Two attempts remain: the last attempt this software serves while
    /// keeping the final try unspent.
    CriticalThreatLevel,
    /// One attempt remains: below the floor, credential lockout is
    /// imminent and no credential is spent here.
    LockdownImminent,
    /// No attempts remain: the credential is locked. The card refuses
    /// every presentation itself and spends nothing.
    DefencesFallen,
}

impl PinRetryRisk {
    /// Classify a retry counter on `scheme`'s scale. A value above the
    /// profile's limit (five on FINEID, three on Estonian eID) is rejected
    /// rather than assigned a misleading state.
    #[must_use]
    pub const fn from_retries(retries: PinRetries, scheme: PinReferenceScheme) -> Option<Self> {
        match scheme {
            PinReferenceScheme::Citizen | PinReferenceScheme::Organizational => match retries.get()
            {
                RETRIES_PRISTINE => Some(Self::NormalOperatingConditions),
                RETRIES_ONE_SPENT => Some(Self::DisturbanceDetected),
                RETRIES_THREE => Some(Self::SecurityIncidentDeclared),
                RETRIES_FLOOR => Some(Self::CriticalThreatLevel),
                RETRIES_LOCKDOWN_IMMINENT => Some(Self::LockdownImminent),
                RETRIES_EXHAUSTED => Some(Self::DefencesFallen),
                _ => None,
            },
            PinReferenceScheme::Estonian => match retries.get() {
                RETRIES_THREE => Some(Self::NormalOperatingConditions),
                RETRIES_FLOOR => Some(Self::CriticalThreatLevel),
                RETRIES_LOCKDOWN_IMMINENT => Some(Self::LockdownImminent),
                RETRIES_EXHAUSTED => Some(Self::DefencesFallen),
                _ => None,
            },
        }
    }

    /// Whether an attempt here would spend the last try (one left).
    /// Exhausted is not this state: at no tries left the card refuses by
    /// itself and spends nothing.
    pub(crate) const fn spends_a_last_try(self) -> bool {
        matches!(self, Self::LockdownImminent)
    }

    /// A reported count permits holding PIN 1 for reuse only in the
    /// profile's pristine state -- a separate, stricter gate than the
    /// retry floor.
    #[must_use]
    pub const fn permits_reusable_cache(self) -> bool {
        matches!(self, Self::NormalOperatingConditions)
    }
}

/// Why this software refuses to send a PIN 1, PIN 2 or PUK attempt.
///
/// Carries the credential and the state the card reported, never
/// candidate credential data. A PIN refusal other than
/// [`Self::CounterUnreadable`] leaves the PUK path open: the PUK sets a
/// new PIN and restores its tries. A PUK refusal names no other
/// credential, because none recovers a PUK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryFloorRefusal {
    /// The card reports one try left for the credential.
    TriesBelowFloor {
        /// The credential whose attempt was refused.
        credential: FlooredCredential,
        /// The tries the card reports left.
        remaining: PinRetries,
    },
    /// The card did not report how many tries are left.
    CounterUnreadable {
        /// The credential whose attempt was refused.
        credential: FlooredCredential,
    },
}

impl RetryFloorRefusal {
    /// The credential whose attempt was refused.
    #[must_use]
    pub const fn credential(self) -> FlooredCredential {
        match self {
            Self::TriesBelowFloor { credential, .. } | Self::CounterUnreadable { credential } => {
                credential
            }
        }
    }
}

impl fmt::Display for RetryFloorRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let credential = self.credential();
        let name = credential.name();
        match self {
            Self::TriesBelowFloor { remaining, .. } => {
                let count = remaining.get();
                let noun = if count == RETRIES_LOCKDOWN_IMMINENT {
                    "try"
                } else {
                    "tries"
                };
                write!(
                    f,
                    "RefineID does not try {name}: the card has {count} {noun} left, and \
                     RefineID never spends the last one."
                )?;
            }
            Self::CounterUnreadable { .. } => {
                return write!(
                    f,
                    "RefineID does not try {name}: the card did not report how many \
                     tries remain."
                );
            }
        }
        match credential {
            FlooredCredential::Pin1 | FlooredCredential::Pin2 => {
                write!(f, " The PUK can set a new {name}.")
            }
            FlooredCredential::Puk => Ok(()),
        }
    }
}

impl core::error::Error for RetryFloorRefusal {}

/// The retry floor: whether a command that can spend a `credential`
/// attempt may be sent, given the counter-safe status the card reported
/// for that credential.
///
/// Every credential follows the last-tries rule:
/// refused at one try left and at an unreadable counter, sent otherwise,
/// the card answering for itself at zero or blocked. The one reading the
/// credentials differ on is "verified": a PIN the card reports verified
/// in the current security context is served, as a successful
/// verification resets its counter to the maximum; a PUK reported
/// verified carries no count of the try a wrong PUK would spend, and is
/// refused as unreadable. PIN 2 is still presented fresh for every
/// signature; passing the floor is not an authorization.
///
/// # Errors
///
/// [`RetryFloorRefusal`] naming the credential and the state that
/// refused it.
pub const fn check_retry_floor(
    credential: FlooredCredential,
    status: PinStatus,
) -> Result<(), RetryFloorRefusal> {
    check_retry_floor_with_scheme(credential, status, PinReferenceScheme::Citizen)
}

/// [`check_retry_floor`] evaluated on `scheme`'s retry scale (five attempts
/// for FINEID profiles, three for Estonian eID), rejecting any reported
/// count above `scheme.pin_retry_limit()` as unreadable.
///
/// # Errors
///
/// [`RetryFloorRefusal`] naming the credential and the state that
/// refused it.
pub const fn check_retry_floor_with_scheme(
    credential: FlooredCredential,
    status: PinStatus,
    scheme: PinReferenceScheme,
) -> Result<(), RetryFloorRefusal> {
    match (credential, status) {
        (FlooredCredential::Puk, PinStatus::Verified) => {
            Err(RetryFloorRefusal::CounterUnreadable { credential })
        }
        (_, other) => check_last_tries_with_scheme(credential, other, scheme),
    }
}

/// The last-tries rule: refuse a command where it would spend the
/// credential's last try, or where the counter cannot be read and so a
/// last try might be spent unknowingly. At no tries left or blocked the
/// command goes to the card: it answers for itself and spends nothing,
/// and which code the holder has in hand is inferred, never known, so
/// the software does not close a recovery the card would allow. A
/// credential reported verified is served here; [`check_retry_floor`]
/// refuses that reading for the PUK first, as it carries no count.
///
/// # Errors
///
/// [`RetryFloorRefusal::TriesBelowFloor`] at one try left;
/// [`RetryFloorRefusal::CounterUnreadable`] at a count above five or a
/// status that carries no counter.
#[cfg(test)]
pub(crate) const fn check_last_tries(
    credential: FlooredCredential,
    status: PinStatus,
) -> Result<(), RetryFloorRefusal> {
    check_last_tries_with_scheme(credential, status, PinReferenceScheme::Citizen)
}

/// [`check_last_tries`] evaluated on `scheme`'s retry scale, rejecting
/// counts above `scheme.pin_retry_limit()` as unreadable.
///
/// # Errors
///
/// [`RetryFloorRefusal::TriesBelowFloor`] at one try left;
/// [`RetryFloorRefusal::CounterUnreadable`] at a count above `scheme`'s
/// limit or a status that carries no counter.
pub(crate) const fn check_last_tries_with_scheme(
    credential: FlooredCredential,
    status: PinStatus,
    scheme: PinReferenceScheme,
) -> Result<(), RetryFloorRefusal> {
    match status {
        PinStatus::Remaining(remaining) => match PinRetryRisk::from_retries(remaining, scheme) {
            Some(risk) if risk.spends_a_last_try() => Err(RetryFloorRefusal::TriesBelowFloor {
                credential,
                remaining,
            }),
            Some(_) => Ok(()),
            None => Err(RetryFloorRefusal::CounterUnreadable { credential }),
        },
        PinStatus::Verified | PinStatus::Locked => Ok(()),
        PinStatus::NoInfo | PinStatus::Other(_) => {
            Err(RetryFloorRefusal::CounterUnreadable { credential })
        }
    }
}

/// Whether the PIN1 retry state the card reports permits holding PIN1 for
/// reuse: the profile's full counter, or PIN1 standing verified.
///
/// A VERIFY the card accepts sets the try counter to its limit and the
/// verified flag, and one it refuses decrements the counter and clears
/// the flag (FINEID S1 v4.2 section 3.5). No other command leaves the
/// flag set beside a lower counter: a refused CHANGE REFERENCE DATA
/// decrements the counter and clears the flag, and an accepted one, or
/// RESET RETRY COUNTER, sets the counter to its limit with the flag
/// cleared (sections 3.11 and 3.12). The limit is five on the FINEID
/// profiles and three on the Estonian eID profile. A verified answer
/// therefore proves a full counter, and any count below the profile's
/// limit means the card refused a PIN since it last accepted one.
#[must_use]
pub const fn pin1_status_permits_reusable_cache(
    pin1: PinStatus,
    scheme: PinReferenceScheme,
) -> bool {
    match pin1 {
        PinStatus::Verified => true,
        PinStatus::Remaining(retries) => match PinRetryRisk::from_retries(retries, scheme) {
            Some(risk) => risk.permits_reusable_cache(),
            None => false,
        },
        PinStatus::Locked | PinStatus::NoInfo | PinStatus::Other(_) => false,
    }
}

/// Whether `status` reports zero tries left or a blocked PIN on `scheme`'s
/// retry scale.
#[must_use]
pub const fn reports_no_tries_left(status: PinStatus, scheme: PinReferenceScheme) -> bool {
    match status {
        PinStatus::Locked => true,
        PinStatus::Remaining(remaining) => matches!(
            PinRetryRisk::from_retries(remaining, scheme),
            Some(PinRetryRisk::DefencesFallen)
        ),
        PinStatus::Verified | PinStatus::NoInfo | PinStatus::Other(_) => false,
    }
}

#[cfg(test)]
mod tests;
