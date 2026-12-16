// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Retry-counter state transitions for PACE channels.

use crate::manage::ManageOutcome;
use crate::verify::{AuthError, PinStatus, VerifyOutcome};

/// Whether `error` is a transport failure or state transition from a
/// command exchange (rather than a pre-send refusal), leaving the card's
/// answer unknown.
pub(super) const fn exchange_unanswered<E>(error: &AuthError<E>) -> bool {
    matches!(error, AuthError::Transport(_) | AuthError::Outcome(_))
}

/// The counter `record` after a credential presentation received no
/// authenticated answer from the card.
///
/// Once a credential command has gone out without an authenticated
/// response, whether the card spent a try or changed the credential cannot
/// be told on this channel: a blocked record stays blocked, and any other
/// state becomes unknown ([`PinStatus::NoInfo`]), which the retry floor
/// refuses.
#[must_use]
pub const fn counter_after_unanswered(record: PinStatus) -> PinStatus {
    match record {
        PinStatus::Locked => PinStatus::Locked,
        PinStatus::Verified | PinStatus::Remaining(_) | PinStatus::NoInfo | PinStatus::Other(_) => {
            PinStatus::NoInfo
        }
    }
}

/// The counter `record` after the card answered a VERIFY with `answer`.
///
/// An accepted VERIFY sets the counter to its limit and the verified
/// flag (FINEID S1 v4.2 section 3.5), so the record reads verified
/// whatever it held. Every other answer lowers the record as
/// [`lowered_counter`] does: a wrong PIN to the tries the card reports,
/// or blocked at none; a blocked answer to blocked; an unknown answer to
/// unknown, which the floor refuses.
#[must_use]
pub const fn counter_after_verify(record: PinStatus, answer: VerifyOutcome) -> PinStatus {
    match answer {
        VerifyOutcome::Ok => PinStatus::Verified,
        VerifyOutcome::WrongPin { retries_left } => {
            lowered_counter(record, ManageOutcome::WrongCredential { retries_left })
        }
        VerifyOutcome::Locked => lowered_counter(record, ManageOutcome::Locked),
        VerifyOutcome::Other(sw) => lowered_counter(record, ManageOutcome::Other(sw)),
    }
}

/// The counter `record` after the card answered a presentation with
/// `answer`, never higher than `record`.
///
/// An accepted presentation leaves the record as it stands: success
/// cannot lower the counter, and the record keeps the count the floor
/// last decided on. A wrong credential sets it to the tries the card
/// reports, or to blocked at none, unless the record is already lower.
/// A blocked answer sets it to blocked; any other answer leaves the
/// count unknown, which the floor refuses. Once blocked or unknown, the
/// record stays so for the channel's life.
#[must_use]
pub const fn lowered_counter(record: PinStatus, answer: ManageOutcome) -> PinStatus {
    match (record, answer) {
        (_, ManageOutcome::Ok)
        | (PinStatus::Locked | PinStatus::NoInfo | PinStatus::Other(_), _) => record,
        (_, ManageOutcome::Locked) => PinStatus::Locked,
        (_, ManageOutcome::Other(_)) => PinStatus::NoInfo,
        (PinStatus::Remaining(held), ManageOutcome::WrongCredential { retries_left })
            if held.get() < retries_left.get() =>
        {
            record
        }
        (_, ManageOutcome::WrongCredential { retries_left }) if retries_left.is_exhausted() => {
            PinStatus::Locked
        }
        (_, ManageOutcome::WrongCredential { retries_left }) => PinStatus::Remaining(retries_left),
    }
}
