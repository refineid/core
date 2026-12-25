// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Verification outcomes, status classifiers, credential block assembly,
//! and APDU exchange helpers.

use refineid_apdu::{
    ApduClass, CREDENTIAL_BODY_MAX, CardTransport, CommandApdu, CommandHeader, CredentialBody,
    CredentialBodyError, CredentialCommand, PinRetries, StatusWord, TransportOutcome,
    UnvalidatedCredentialBlock,
};

use crate::pin_lengths::PinLengthRefusal;
use crate::retry_risk::{RetryFloorRefusal, check_retry_floor_with_scheme};

#[cfg(test)]
use super::scheme::{PIN_STORED_LENGTH, TWO_CREDENTIAL_BLOCKS};
use super::scheme::{
    PinBlockEncoding, PinPadByte, PinReferenceScheme, PinSlot, VERIFY_INS, VERIFY_P1,
    scheme_encoding,
};

/// Outcome of a VERIFY round trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The PIN was accepted; the card stays authenticated until a
    /// selection or reset clears the state.
    Ok,
    /// The PIN was wrong; `retries_left` attempts remain before the slot
    /// locks. One means the next failure locks it; zero means no attempts
    /// remain.
    WrongPin {
        /// Attempts remaining before the slot locks.
        retries_left: PinRetries,
    },
    /// The authentication method is blocked; only an unblock recovers
    /// it.
    Locked,
    /// Any other status word, surfaced as-is for the caller to map.
    Other(StatusWord),
}

/// Outcome of a counter-safe status probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinStatus {
    /// The PIN is already verified in this card session.
    Verified,
    /// The PIN is not verified; `retries` attempts remain.
    Remaining(PinRetries),
    /// Verification failed with no retry information.
    NoInfo,
    /// The PIN method is blocked or its usage counter is exhausted.
    Locked,
    /// Any other status word, surfaced as-is for the caller.
    Other(StatusWord),
}

/// A VERIFY-path failure.
#[derive(Debug)]
pub enum AuthError<E> {
    /// An adapter-level transport failure.
    Transport(E),
    /// A transport-level state transition instead of a response.
    Outcome(TransportOutcome),
    /// The credential command could not be assembled; unreachable for a
    /// validated PIN, kept fail-closed.
    Command(CredentialBodyError),
    /// The retry floor refused the credential before any command that
    /// carries it was sent. Every operation that presents a PIN, the
    /// PUK or an activation code reads that credential's counter itself
    /// and returns this at one try left or an unreadable counter.
    RetryFloor(RetryFloorRefusal),
    /// The card in session does not accept an entry's length; refused
    /// before any command that carries it was sent. Returned by the
    /// operations that take the card's
    /// [`crate::pin_lengths::CardPinLengths`].
    PinLength(PinLengthRefusal),
    /// The card requires changing its initial Signature PIN 2 before
    /// qualified signing is allowed (EstEID 2025, `GED24035_015`
    /// sections 3.1, 7.8.1 and 8.3.4); refused before any VERIFY
    /// carrying PIN 2 was sent.
    Pin2ChangeRequired,
    /// The requested PIN slot or operation is not supported in this
    /// application context under `scheme`; refused before any command
    /// that carries a credential was sent.
    UnsupportedSlot {
        /// Credential numbering resolved for the card.
        scheme: PinReferenceScheme,
        /// The PIN slot that cannot be addressed in this context.
        slot: PinSlot,
    },
    /// The caller supplied a new PIN during card activation for a slot that
    /// is not awaiting activation; refused rather than silently skipping
    /// the caller's PIN.
    PinNotAwaitingActivation(PinSlot),
    /// An ordinary operation was requested before FINEID activation.
    ActivationRequired(PinSlot),
    /// This insertion did not confirm both FINEID PINs have been set.
    ActivationUnconfirmed,
    /// A failed channel cannot supply further activation evidence.
    ActivationChannelRefused,
}

impl<E: core::fmt::Display> core::fmt::Display for AuthError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "auth transport: {e}"),
            Self::Outcome(outcome) => write!(f, "auth transport state: {outcome}"),
            Self::Command(e) => write!(f, "auth command: {e}"),
            Self::RetryFloor(refusal) => write!(f, "{refusal}"),
            Self::PinLength(refusal) => write!(f, "{refusal}"),
            Self::Pin2ChangeRequired => {
                f.write_str("Signature PIN 2 must be changed before signing documents")
            }
            Self::UnsupportedSlot { scheme, slot } => {
                write!(f, "auth: {slot:?} is not supported under {scheme:?}")
            }
            Self::ActivationRequired(slot) => write!(f, "auth: {slot:?} awaits activation"),
            Self::ActivationChannelRefused => f.write_str("auth: channel refused activation check"),
            Self::ActivationUnconfirmed => f.write_str("auth: activation could not be confirmed"),
            Self::PinNotAwaitingActivation(slot) => {
                write!(f, "auth: {slot:?} is not awaiting activation")
            }
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display + 'static> core::error::Error for AuthError<E> {}

/// Decode a VERIFY response status word into an outcome. Public so an
/// unrelated operation can classify a PIN-state status word it receives.
#[must_use]
pub const fn classify_verify_sw(sw: StatusWord) -> VerifyOutcome {
    match sw {
        StatusWord::Success => VerifyOutcome::Ok,
        StatusWord::PinIncorrect { retries } => VerifyOutcome::WrongPin {
            retries_left: retries,
        },
        StatusWord::AuthenticationBlocked | StatusWord::ReferenceDataInvalidated => {
            VerifyOutcome::Locked
        }
        other => VerifyOutcome::Other(other),
    }
}

/// Decode a status-probe response status word.
#[must_use]
pub const fn classify_pin_status_sw(sw: StatusWord) -> PinStatus {
    match sw {
        StatusWord::Success => PinStatus::Verified,
        StatusWord::PinIncorrect { retries } => PinStatus::Remaining(retries),
        StatusWord::AuthenticationFailed => PinStatus::NoInfo,
        StatusWord::AuthenticationBlocked | StatusWord::ReferenceDataInvalidated => {
            PinStatus::Locked
        }
        other => PinStatus::Other(other),
    }
}

/// Write each `(digits, encoding)` group into `out`, failing closed if
/// any padded group exceeds its `stored_length` or if the combined
/// length exceeds [`CREDENTIAL_BODY_MAX`].
pub(crate) fn write_credential_groups(
    groups: &[(&[u8], PinBlockEncoding)],
    out: &mut [u8; CREDENTIAL_BODY_MAX],
) -> Result<usize, CredentialBodyError> {
    out.fill(0);
    let mut total = 0_usize;
    for &(digits, encoding) in groups {
        match encoding {
            PinBlockEncoding::Padded { stored_length, pad } => {
                let block_len = usize::from(stored_length);
                if block_len == 0 {
                    return Err(CredentialBodyError::Empty);
                }
                if digits.len() > block_len {
                    return Err(CredentialBodyError::TooLong);
                }
                let end = total
                    .checked_add(block_len)
                    .filter(|&len| len <= CREDENTIAL_BODY_MAX)
                    .ok_or(CredentialBodyError::TooLong)?;
                out[total..end].fill(pad.octet());
                out[total..total + digits.len()].copy_from_slice(digits);
                total = end;
            }
            PinBlockEncoding::Bare => {
                if digits.is_empty() {
                    return Err(CredentialBodyError::Empty);
                }
                let end = total
                    .checked_add(digits.len())
                    .filter(|&len| len <= CREDENTIAL_BODY_MAX)
                    .ok_or(CredentialBodyError::TooLong)?;
                out[total..end].copy_from_slice(digits);
                total = end;
            }
        }
    }
    Ok(total)
}

/// Largest credential body assembled in unit tests: two stored-length
/// blocks.
#[cfg(test)]
pub(crate) const CREDENTIAL_BODY_SCRATCH: usize = 2 * PIN_STORED_LENGTH;

#[cfg(test)]
pub(crate) fn write_credential_blocks(
    scheme: PinReferenceScheme,
    groups: &[&[u8]],
    pad: PinPadByte,
    out: &mut [u8; CREDENTIAL_BODY_MAX],
) -> Result<usize, CredentialBodyError> {
    const { assert!(CREDENTIAL_BODY_SCRATCH <= CREDENTIAL_BODY_MAX) };
    if groups.len() > TWO_CREDENTIAL_BLOCKS {
        return Err(CredentialBodyError::TooLong);
    }
    let encoding = scheme_encoding(scheme, pad);
    let mut pairs: [(&[u8], PinBlockEncoding); TWO_CREDENTIAL_BLOCKS] =
        [(&[], encoding), (&[], encoding)];
    for (slot, &group) in pairs.iter_mut().zip(groups.iter()) {
        *slot = (group, encoding);
    }
    write_credential_groups(&pairs[..groups.len()], out)
}

/// Assemble `(digits, encoding)` groups into one credential command
/// under `header`, transmit it once, and return the card's status word.
///
/// # Errors
///
/// [`AuthError`] on a command-assembly failure, a transport failure, or
/// a transport state transition.
pub(crate) fn credential_exchange_groups<T: CardTransport + ?Sized>(
    transport: &mut T,
    header: CommandHeader,
    groups: &[(&[u8], PinBlockEncoding)],
) -> Result<StatusWord, AuthError<T::Error>> {
    let mut block = UnvalidatedCredentialBlock::zeroed();
    let total = write_credential_groups(groups, block.buffer()).map_err(AuthError::Command)?;
    block.set_filled(total);
    let body = match CredentialBody::from_block(block) {
        Ok(body) => body,
        Err(error) => return Err(AuthError::Command(error)),
    };
    let command = CredentialCommand::assemble(header, body);
    let response = transport
        .transmit_credential(command)
        .map_err(AuthError::Transport)?
        .into_response()
        .map_err(AuthError::Outcome)?;
    Ok(response.status_word())
}

/// Assemble the credential blocks for `groups` into one credential
/// command under `header` and `scheme`, transmit it once, and return the
/// card's status word for the caller to classify.
///
/// # Errors
///
/// [`AuthError`] on a command-assembly failure, a transport failure, or
/// a transport state transition.
pub(crate) fn credential_exchange<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    pad: PinPadByte,
    header: CommandHeader,
    groups: &[&[u8]],
) -> Result<StatusWord, AuthError<T::Error>> {
    let encoding = scheme_encoding(scheme, pad);
    let mut pairs: Vec<(&[u8], PinBlockEncoding)> = Vec::with_capacity(groups.len());
    for &group in groups {
        pairs.push((group, encoding));
    }
    credential_exchange_groups(transport, header, &pairs)
}

/// Apply the retry floor to `status`, the counter-safe reading of `slot`,
/// then assemble and send the VERIFY credential command for `slot` under
/// `scheme`, classifying the card's status word.
///
/// Crate-private on purpose: the only entries to a VERIFY are the typed
/// [`crate::verify::PinOps::verify_pin1`] and
/// [`crate::verify::PinOps::verify_pin2`] family, which take a
/// validated [`crate::credentials::Pin1`] or [`crate::credentials::Pin2`]
/// and read the counter first. There is no public raw-digit VERIFY, so
/// no caller outside this crate can present arbitrary bytes as a PIN and
/// spend a retry on them.
///
/// # Errors
///
/// [`AuthError::RetryFloor`] when `status` is one try left or carries no
/// readable counter; nothing is sent. [`AuthError`] on a command-assembly
/// failure, a transport failure, or a transport state transition.
pub(crate) fn verify_under_floor<T: CardTransport>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
    status: PinStatus,
    digits: &[u8],
) -> Result<VerifyOutcome, AuthError<T::Error>> {
    check_retry_floor_with_scheme(slot.into(), status, scheme).map_err(AuthError::RetryFloor)?;
    crate::activation::require_activated(transport, scheme, None, Some((slot, status)))?;
    let pin_is_blocked = matches!(status, PinStatus::Locked)
        || matches!(status, PinStatus::Remaining(retries) if retries.is_exhausted());
    if scheme == PinReferenceScheme::Estonian && slot == PinSlot::Pin2 && !pin_is_blocked {
        let record = crate::activation::read_pin_change_record_with_scheme(
            transport,
            scheme,
            PinSlot::Pin2,
        )?;
        if record == crate::activation::PinChangeRecord::Unchanged {
            return Err(AuthError::Pin2ChangeRequired);
        }
    }
    verify_digits(transport, scheme, slot, digits)
}

/// Assemble and send the VERIFY credential command for `slot` under
/// `scheme`, classifying the card's status word. The caller has applied
/// the retry floor to the slot's counter: [`verify_under_floor`] to the
/// probe's answer on a plain transport, the PIN 2 channel operation to
/// the channel's own record.
///
/// # Errors
///
/// [`AuthError`] on a command-assembly failure, a transport failure, or
/// a transport state transition.
pub(crate) fn verify_digits<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
    digits: &[u8],
) -> Result<VerifyOutcome, AuthError<T::Error>> {
    let header = CommandHeader {
        class: ApduClass::Plain,
        instruction: VERIFY_INS,
        p1: VERIFY_P1,
        p2: scheme.reference(slot),
    };
    let status = credential_exchange(transport, scheme, scheme.pad(), header, &[digits])?;
    Ok(classify_verify_sw(status))
}

/// Send the counter-safe VERIFY status probe for a validated credential
/// reference byte and return the raw status word.
///
/// Crate-private so public callers reach status probes only through
/// typed [`PinReferenceScheme`]/[`PinSlot`] or
/// [`crate::verify::CardPinParameters`] borders.
pub(crate) fn probe_status_word_for_reference<T: CardTransport + ?Sized>(
    transport: &mut T,
    reference: u8,
) -> Result<StatusWord, AuthError<T::Error>> {
    let command = CommandApdu::case_1(CommandHeader {
        class: ApduClass::Plain,
        instruction: VERIFY_INS,
        p1: VERIFY_P1,
        p2: reference,
    });
    let response = transport
        .transmit(&command)
        .map_err(AuthError::Transport)?
        .into_response()
        .map_err(AuthError::Outcome)?;
    Ok(response.status_word())
}
