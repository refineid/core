// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card activation and PIN change records (FINEID S4-1 section 4.6).
//!
//! Decides a card's activation scheme, evaluates whether each PIN awaits
//! activation, and performs the initial PIN configuration. Under section
//! 4.6.1 the PUK is the activation PIN that unblocks both PINs; it
//! applies to organization cards and to citizen cards whose
//! authentication certificate is valid from before 13 January 2026.
//! Under section 4.6.2 both PINs ship set to one 7-digit preset
//! activation PIN that each PIN is changed from; it applies to citizen
//! cards whose authentication certificate is valid from that date.

mod container;
mod gate;
mod policy;
mod scheme;

pub(crate) use gate::checked_record;
pub use gate::{require_activated, require_recovery, require_recovery_for_slot};

#[cfg(test)]
pub(crate) use container::{
    GET_DATA_INS, PIN_CHANGED_FLAG_CHANGED, PIN_CHANGED_FLAG_UNCHANGED, PIN_CHANGED_LEN,
    PIN_CHANGED_TAG, PIN_CHANGED_TAG_HIGH, PIN_CHANGED_TAG_LOW, PIN_CONTAINER_REF_LEN,
    PIN_CONTAINER_REF_TAG, PIN_CONTAINER_TEMPLATE_TAG,
};
#[cfg(test)]
use container::{
    GET_DATA_LE, GET_DATA_P1, GET_DATA_P2, PIN_ATTRIBUTES_LEN, PIN_ATTRIBUTES_TAG,
    PIN_ATTRIBUTES_TAG_HIGH, PIN_ATTRIBUTES_TAG_LOW, PIN_CONTAINER_TEMPLATE_LEN,
};
pub use container::{
    PinChangeProbe, probe_pin_change_record_with_scheme, read_pin_change_record,
    read_pin_change_record_with_scheme, read_puk_status_from_container,
    read_puk_status_from_container_with_scheme,
};

pub(crate) use policy::read_pin_policy_lengths;
pub use policy::{
    CredentialPolicyCounters, UnblockingCounter, UsageCounter, parse_policy_counters,
    read_pin_policy_counters_with_scheme, read_puk_policy_counters_with_scheme,
};
#[cfg(test)]
pub(crate) use policy::{
    PIN_POLICY_LEN, PIN_POLICY_MAX_LENGTH_OFFSET, PIN_POLICY_MIN_LENGTH_OFFSET, PIN_POLICY_TAG,
};

#[cfg(test)]
use scheme::DVV_PRESET_PIN_CUTOVER_EPOCH_SECONDS;
pub use scheme::{
    ActivationCode, ActivationInput, ActivationReport, ActivationScheme, CardActivationNeeds,
    CredentialHealthReport, PinChangeRecord, pin_awaits_activation,
};

#[cfg(test)]
mod tests;

/// Answer only the two citizen PIN container requests on a configured test card.
#[cfg(any(test, feature = "testkit"))]
#[must_use]
pub fn configured_response(
    command: &refineid_apdu::CommandApdu,
) -> Option<refineid_apdu::TransportOutcome> {
    use crate::verify::{PinReferenceScheme, PinSlot};
    use refineid_apdu::{ResponseApdu, StatusWord, TransportOutcome};
    if ![PinSlot::Pin1, PinSlot::Pin2].into_iter().any(|slot| {
        container::pin_container_query(PinReferenceScheme::Citizen.reference(slot))
            .is_some_and(|query| query.as_bytes() == command.as_bytes())
    }) {
        return None;
    }
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    Some(TransportOutcome::Response(ResponseApdu {
        body: vec![
            container::PIN_CHANGED_TAG_HIGH,
            container::PIN_CHANGED_TAG_LOW,
            container::PIN_CHANGED_LEN,
            container::PIN_CHANGED_FLAG_CHANGED,
        ],
        sw1,
        sw2,
    }))
}
