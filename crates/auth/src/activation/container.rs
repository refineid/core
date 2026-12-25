// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PIN container `GET DATA` queries, BER-TLV parsing, change records, and
//! PUK status readers (FINEID S1 v4.2 section 3.15).

use refineid_apdu::{ApduClass, CardTransport, CommandApdu, CommandHeader, PinRetries, StatusWord};
use refineid_ber::BerTlvIter;

use crate::verify::{AuthError, PinReferenceScheme, PinSlot, PinStatus};

use super::scheme::PinChangeRecord;

/// GET DATA instruction byte, odd variant carrying a command data field
/// (ISO 7816-4:2020 section 11.4.2; FINEID S1 v4.2 section 3.15.2 Table 16).
pub(crate) const GET_DATA_INS: u8 = 0xCB;
/// GET DATA P1 for PIN container query (FINEID S1 v4.2 section 3.15.2).
pub(super) const GET_DATA_P1: u8 = 0x00;
/// GET DATA P2 for PIN container query (FINEID S1 v4.2 section 3.15.2).
pub(super) const GET_DATA_P2: u8 = 0xFF;
/// Expected response length (Le) for GET DATA.
pub(super) const GET_DATA_LE: u8 = 0x00;

/// Constructed template tag in PIN container request (FINEID S1 v4.2 section 3.15.2).
pub(crate) const PIN_CONTAINER_TEMPLATE_TAG: u8 = 0xA0;
/// Template length in PIN container request.
pub(super) const PIN_CONTAINER_TEMPLATE_LEN: u8 = 3;
/// PIN reference tag inside request template.
pub(crate) const PIN_CONTAINER_REF_TAG: u8 = 0x83;
/// PIN reference value length.
pub(crate) const PIN_CONTAINER_REF_LEN: u8 = 1;

/// PIN changed tag (DF 2F, FINEID S1 v4.2 section 3.15.3; GED24035_015
/// section 8.3.4).
pub(crate) const PIN_CHANGED_TAG: u16 = 0xDF2F;
/// High byte of PIN changed tag (DF 2F, FINEID S1 v4.2 section 3.15.3).
#[cfg(any(test, feature = "testkit"))]
pub(crate) const PIN_CHANGED_TAG_HIGH: u8 = 0xDF;
/// Low byte of PIN changed tag (DF 2F, FINEID S1 v4.2 section 3.15.3).
#[cfg(any(test, feature = "testkit"))]
pub(crate) const PIN_CHANGED_TAG_LOW: u8 = 0x2F;
/// Value length for PIN changed tag.
pub(crate) const PIN_CHANGED_LEN: u8 = 1;
/// Flag indicating PIN has not been changed since manufacture.
pub(crate) const PIN_CHANGED_FLAG_UNCHANGED: u8 = 0x00;
/// Flag indicating PIN has been changed since manufacture.
pub(crate) const PIN_CHANGED_FLAG_CHANGED: u8 = 0x01;

/// PIN attributes tag (DF 21, FINEID S1 v4.2 section 3.15.3; GED24035_015
/// section 7.13).
pub(super) const PIN_ATTRIBUTES_TAG: u16 = 0xDF21;
/// High byte of PIN attributes tag (DF 21, FINEID S1 v4.2 section 3.15.3).
#[cfg(test)]
pub(super) const PIN_ATTRIBUTES_TAG_HIGH: u8 = 0xDF;
/// Low byte of PIN attributes tag (DF 21, FINEID S1 v4.2 section 3.15.3).
#[cfg(test)]
pub(super) const PIN_ATTRIBUTES_TAG_LOW: u8 = 0x21;
/// Value length for PIN attributes tag.
pub(super) const PIN_ATTRIBUTES_LEN: u8 = 4;
/// Offset of the PIN Try Counter (field 1 of `DF 21`, 1 byte: remaining
/// tries before blocked; followed by usage counter, unblocking counter, and
/// unblocking PIN method; FINEID S1 v4.2 section 3.15.3 Table 19; EstEID
/// 2025 `GED24035_015` section 7.13.3 Table 58).
const PIN_ATTRIBUTES_TRIES_VALUE_OFFSET: usize = 0;

/// The GET DATA command that reads the PIN container of `reference`
/// (FINEID S1 v4.2 section 3.15.2), or `None` if it does not assemble.
pub(super) fn pin_container_query(reference: u8) -> Option<CommandApdu> {
    let header = CommandHeader {
        class: ApduClass::Plain,
        instruction: GET_DATA_INS,
        p1: GET_DATA_P1,
        p2: GET_DATA_P2,
    };
    let data = [
        PIN_CONTAINER_TEMPLATE_TAG,
        PIN_CONTAINER_TEMPLATE_LEN,
        PIN_CONTAINER_REF_TAG,
        PIN_CONTAINER_REF_LEN,
        reference,
    ];
    CommandApdu::case_4(header, &data, GET_DATA_LE).ok()
}

/// Scan every TLV inside a PIN-container response body, descending into any
/// `A0` template even when trailing outer TLVs follow it. Fails closed
/// (`None`) on any malformed BER-TLV framing, on any echoed PIN reference
/// (`83`) that differs from `expected_reference` (responses that omit `83`
/// remain accepted for FINEID compatibility), or on duplicate or
/// wrong-length occurrences of `target_tag`.
pub(super) fn find_pin_container_tag(
    body: &[u8],
    expected_reference: u8,
    target_tag: u16,
    expected_len: usize,
) -> Option<&[u8]> {
    let mut found = None;
    for outer_entry in BerTlvIter::new(body) {
        let Ok(outer) = outer_entry else {
            return None;
        };
        if outer.tag() == u16::from(PIN_CONTAINER_TEMPLATE_TAG) {
            for inner_entry in BerTlvIter::new(outer.value()) {
                let Ok(inner) = inner_entry else {
                    return None;
                };
                if inner.tag() == u16::from(PIN_CONTAINER_REF_TAG)
                    && inner.value() != [expected_reference]
                {
                    return None;
                }
                if inner.tag() == target_tag {
                    if found.is_some() || inner.value().len() != expected_len {
                        return None;
                    }
                    found = Some(inner.value());
                }
            }
        } else {
            if outer.tag() == u16::from(PIN_CONTAINER_REF_TAG)
                && outer.value() != [expected_reference]
            {
                return None;
            }
            if outer.tag() == target_tag {
                if found.is_some() || outer.value().len() != expected_len {
                    return None;
                }
                found = Some(outer.value());
            }
        }
    }
    found
}

/// Read a PIN's changed-since-manufacture record from the card's PIN
/// container under `scheme` (FINEID S1 v4.2 section 3.15.3; EstEID 2025
/// `GED24035_015` section 8.3.4).
///
/// Organizational cards expose no PIN container, so
/// [`PinReferenceScheme::Organizational`] returns
/// [`PinChangeRecord::Unreadable`] without sending any APDU.
///
/// # Errors
///
/// Returns [`AuthError`] on transport failure or state transition.
pub fn read_pin_change_record_with_scheme<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
) -> Result<PinChangeRecord, AuthError<T::Error>> {
    Ok(
        match probe_pin_change_record_with_scheme(transport, scheme, slot)? {
            PinChangeProbe::Record(record) => record,
            PinChangeProbe::Refused(_) => PinChangeRecord::Unreadable,
        },
    )
}

/// A missing flag and a refusal of the command have different implications
/// for certificate publication.
pub enum PinChangeProbe {
    /// Result of reading the flag, including profiles with no flag.
    Record(PinChangeRecord),
    /// The card rejected GET DATA with this status.
    Refused(StatusWord),
}

/// Query the change record without losing the card's refusal status.
///
/// # Errors
/// A transport failure or card state transition ends the probe.
pub fn probe_pin_change_record_with_scheme<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
) -> Result<PinChangeProbe, AuthError<T::Error>> {
    if scheme == PinReferenceScheme::Organizational {
        return Ok(PinChangeProbe::Record(PinChangeRecord::Unreadable));
    }
    let reference = scheme.reference(slot);
    let Some(apdu) = pin_container_query(reference) else {
        return Ok(PinChangeProbe::Record(PinChangeRecord::Unreadable));
    };
    let outcome = transport.transmit(&apdu).map_err(AuthError::Transport)?;
    let response = outcome.into_response().map_err(AuthError::Outcome)?;
    if response.status_word() != StatusWord::Success {
        return Ok(PinChangeProbe::Refused(response.status_word()));
    }
    let flag = find_pin_container_tag(
        &response.body,
        reference,
        PIN_CHANGED_TAG,
        usize::from(PIN_CHANGED_LEN),
    )
    .and_then(|value| value.first().copied());
    Ok(PinChangeProbe::Record(match flag {
        Some(PIN_CHANGED_FLAG_UNCHANGED) => PinChangeRecord::Unchanged,
        Some(PIN_CHANGED_FLAG_CHANGED) => PinChangeRecord::Changed,
        _ => PinChangeRecord::Unreadable,
    }))
}

/// Read a PIN's changed-since-manufacture record from the citizen card's
/// PIN container.
///
/// # Errors
///
/// Returns [`AuthError`] on transport failure or state transition.
pub fn read_pin_change_record<T: CardTransport + ?Sized>(
    transport: &mut T,
    slot: PinSlot,
) -> Result<PinChangeRecord, AuthError<T::Error>> {
    read_pin_change_record_with_scheme(transport, PinReferenceScheme::Citizen, slot)
}

/// Read the PUK retry counter from the card's PIN container under
/// `scheme` (FINEID S1 v4.2 section 3.15.2; EstEID 2025 `GED24035_015`
/// section 7.13).
///
/// Organizational cards expose no PIN container, so
/// [`PinReferenceScheme::Organizational`] returns [`PinStatus::NoInfo`]
/// without sending any APDU.
///
/// # Errors
///
/// Returns [`AuthError`] on transport failure or state transition.
pub fn read_puk_status_from_container_with_scheme<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
) -> Result<PinStatus, AuthError<T::Error>> {
    if scheme == PinReferenceScheme::Organizational {
        return Ok(PinStatus::NoInfo);
    }
    let reference = scheme.puk_reference();
    let Some(apdu) = pin_container_query(reference) else {
        return Ok(PinStatus::NoInfo);
    };
    let outcome = transport.transmit(&apdu).map_err(AuthError::Transport)?;
    let response = outcome.into_response().map_err(AuthError::Outcome)?;
    match response.status_word() {
        StatusWord::Success => {
            let tries = find_pin_container_tag(
                &response.body,
                reference,
                PIN_ATTRIBUTES_TAG,
                usize::from(PIN_ATTRIBUTES_LEN),
            )
            .and_then(|value| value.get(PIN_ATTRIBUTES_TRIES_VALUE_OFFSET).copied())
            .and_then(PinRetries::from_nibble);
            Ok(match tries {
                Some(retries) => PinStatus::Remaining(retries),
                None => PinStatus::NoInfo,
            })
        }
        StatusWord::AuthenticationBlocked | StatusWord::ReferenceDataInvalidated
            if scheme == PinReferenceScheme::Citizen =>
        {
            Ok(PinStatus::Locked)
        }
        other => Ok(PinStatus::Other(other)),
    }
}

/// Read the PUK retry counter from the citizen card's PIN container.
///
/// # Errors
///
/// Returns [`AuthError`] on transport failure or state transition.
pub fn read_puk_status_from_container<T: CardTransport + ?Sized>(
    transport: &mut T,
) -> Result<PinStatus, AuthError<T::Error>> {
    read_puk_status_from_container_with_scheme(transport, PinReferenceScheme::Citizen)
}
