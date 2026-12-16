// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PIN policy length ranges (`DF 3F`) and usage/unblocking counters (`DF 21`)
//! from the card's PIN container (FINEID S1 v4.2 section 3.15.3 Table 19).

use refineid_apdu::{CardTransport, StatusWord};
use refineid_ber::BerTlvAny;
use refineid_pkcs15::PasswordLengthRange;

use crate::verify::{AuthError, PinReferenceScheme, PinSlot};

use super::container::{
    PIN_ATTRIBUTES_LEN, PIN_ATTRIBUTES_TAG, PIN_CONTAINER_TEMPLATE_TAG, find_pin_container_tag,
    pin_container_query,
};

/// Offset of the usage counter in `DF 21` (field 2, 1 byte).
const PIN_ATTRIBUTES_USAGE_OFFSET: usize = 1;
/// Offset of the unblocking counter in `DF 21` (field 3, 1 byte).
const PIN_ATTRIBUTES_UNBLOCKING_OFFSET: usize = 2;
/// `DF 21` usage-counter sentinel meaning no usage limit.
const USAGE_COUNTER_NO_LIMIT: u8 = u8::MAX;
/// `DF 21` unblocking-counter sentinel meaning unlimited unblocks (FINEID S1
/// v4.2 section 3.15.3 Table 19).
const UNBLOCKING_COUNTER_NO_LIMIT: u8 = 0xA5;
/// Maximum finite unblocking-counter value in `DF 21`.
const UNBLOCKING_COUNTER_FINITE_MAX: u8 = 0x0F;

/// PIN policy tag (DF 3F, FINEID S1 v4.2 section 3.15.3 Table 19;
/// GED24035_015 section 7.13).
pub(crate) const PIN_POLICY_TAG: u16 = 0xDF3F;
/// Value length of the PIN policy.
pub(crate) const PIN_POLICY_LEN: usize = 20;
/// Offset of the PIN minimum length in the PIN policy value, after the
/// maximum try limit.
pub(crate) const PIN_POLICY_MIN_LENGTH_OFFSET: usize = 1;
/// Offset of the PIN maximum length in the PIN policy value.
pub(crate) const PIN_POLICY_MAX_LENGTH_OFFSET: usize = 2;
/// Lowest PIN length the PIN policy can state (FINEID S1 v4.2 section
/// 3.15.3).
const PIN_POLICY_LENGTH_FLOOR: u8 = 4;
/// Highest PIN length the PIN policy can state.
const PIN_POLICY_LENGTH_CEILING: u8 = 64;

/// Read the length range of the PIN policy in the PIN container of
/// `reference` (FINEID S1 v4.2 section 3.15.3, Table 19): the policy's
/// second octet is the minimum length and its third the maximum, each in
/// the range the specification gives. `None` when the card refuses the
/// read, the container echoes a different reference, carries no policy,
/// or the policy's lengths fall outside that range or admit nothing.
///
/// # Errors
///
/// Returns [`AuthError`] on transport failure or state transition.
pub(crate) fn read_pin_policy_lengths<T: CardTransport + ?Sized>(
    transport: &mut T,
    reference: u8,
) -> Result<Option<PasswordLengthRange>, AuthError<T::Error>> {
    let Some(apdu) = pin_container_query(reference) else {
        return Ok(None);
    };
    let outcome = transport.transmit(&apdu).map_err(AuthError::Transport)?;
    let response = outcome.into_response().map_err(AuthError::Outcome)?;
    if response.status_word() != StatusWord::Success {
        return Ok(None);
    }
    let Ok(template) = BerTlvAny::parse(&response.body) else {
        return Ok(None);
    };
    if template.tag() != u16::from(PIN_CONTAINER_TEMPLATE_TAG)
        || template.size() != response.body.len()
    {
        return Ok(None);
    }
    let elements = template.value();
    let Some(value) = find_pin_container_tag(elements, reference, PIN_POLICY_TAG, PIN_POLICY_LEN)
    else {
        return Ok(None);
    };
    let (Some(&min), Some(&max)) = (
        value.get(PIN_POLICY_MIN_LENGTH_OFFSET),
        value.get(PIN_POLICY_MAX_LENGTH_OFFSET),
    ) else {
        return Ok(None);
    };
    let in_specified_range =
        |length: u8| (PIN_POLICY_LENGTH_FLOOR..=PIN_POLICY_LENGTH_CEILING).contains(&length);
    if !in_specified_range(min) || !in_specified_range(max) {
        return Ok(None);
    }
    Ok(PasswordLengthRange::new(min, max))
}

/// Remaining use allowance for a PIN from `DF 21` field 2 (FINEID S1 v4.2
/// section 3.15.3 Table 19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageCounter {
    /// No finite usage limit (encoded as the FINEID no-limit sentinel).
    NoLimit,
    /// Remaining finite uses.
    Limited(core::num::NonZeroU8),
    /// Usage allowance exhausted (zero remaining uses).
    Exhausted,
}

/// Remaining unblock allowance for a PIN from `DF 21` field 3 (FINEID S1
/// v4.2 section 3.15.3 Table 19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnblockingCounter {
    /// Unlimited unblocks (encoded as the FINEID no-limit sentinel).
    NoLimit,
    /// Remaining finite unblocks (within the FINEID finite ceiling).
    Limited(core::num::NonZeroU8),
    /// Unblock allowance exhausted (zero remaining unblocks).
    Exhausted,
}

/// Usage and unblocking policy counters extracted from `DF 21`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialPolicyCounters {
    /// Remaining use allowance (`DF 21` byte 2).
    pub usage: UsageCounter,
    /// Remaining unblock allowance (`DF 21` byte 3).
    pub unblocking: UnblockingCounter,
}

/// Parse usage and unblocking allowances from a `GET DATA` PIN-container
/// response body (`DF 21`).
#[must_use]
pub fn parse_policy_counters(body: &[u8], reference: u8) -> Option<CredentialPolicyCounters> {
    let attrs = find_pin_container_tag(
        body,
        reference,
        PIN_ATTRIBUTES_TAG,
        usize::from(PIN_ATTRIBUTES_LEN),
    )?;
    let usage = match *attrs.get(PIN_ATTRIBUTES_USAGE_OFFSET)? {
        0 => UsageCounter::Exhausted,
        USAGE_COUNTER_NO_LIMIT => UsageCounter::NoLimit,
        finite => UsageCounter::Limited(core::num::NonZeroU8::new(finite)?),
    };
    let unblocking = match *attrs.get(PIN_ATTRIBUTES_UNBLOCKING_OFFSET)? {
        0 => UnblockingCounter::Exhausted,
        UNBLOCKING_COUNTER_NO_LIMIT => UnblockingCounter::NoLimit,
        finite if finite <= UNBLOCKING_COUNTER_FINITE_MAX => {
            UnblockingCounter::Limited(core::num::NonZeroU8::new(finite)?)
        }
        _ => return None,
    };
    Some(CredentialPolicyCounters { usage, unblocking })
}

fn read_policy_counters_for_reference<T: CardTransport + ?Sized>(
    transport: &mut T,
    reference: u8,
) -> Result<Option<CredentialPolicyCounters>, AuthError<T::Error>> {
    let Some(apdu) = pin_container_query(reference) else {
        return Ok(None);
    };
    let outcome = transport.transmit(&apdu).map_err(AuthError::Transport)?;
    let response = outcome.into_response().map_err(AuthError::Outcome)?;
    if !response.is_ok() {
        return Ok(None);
    }
    Ok(parse_policy_counters(&response.body, reference))
}

/// Read the usage and unblocking policy counters for `slot` under `scheme`
/// (`GET DATA` PIN container `DF 21`). Organizational cards expose no PIN
/// container and return `Ok(None)` without transmitting.
///
/// # Errors
/// Returns [`AuthError`] on transport failure or state transition.
pub fn read_pin_policy_counters_with_scheme<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
) -> Result<Option<CredentialPolicyCounters>, AuthError<T::Error>> {
    if scheme == PinReferenceScheme::Organizational {
        return Ok(None);
    }
    read_policy_counters_for_reference(transport, scheme.reference(slot))
}

/// Read the usage and unblocking policy counters for the PUK under `scheme`.
/// Organizational cards expose no PIN container and return `Ok(None)`.
///
/// # Errors
/// Returns [`AuthError`] on transport failure or state transition.
pub fn read_puk_policy_counters_with_scheme<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
) -> Result<Option<CredentialPolicyCounters>, AuthError<T::Error>> {
    if scheme == PinReferenceScheme::Organizational {
        return Ok(None);
    }
    read_policy_counters_for_reference(transport, scheme.puk_reference())
}
