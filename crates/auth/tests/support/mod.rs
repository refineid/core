// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Citizen PIN change record fixture for the public entry points.

use refineid_apdu::{CommandApdu, ResponseApdu, StatusWord, TransportOutcome};
use refineid_auth::{PIN1_REFERENCE, PIN2_REFERENCE};

/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const INS_INDEX: usize = 1;
/// ISO/IEC 7816-4 GET DATA.
const GET_DATA_INS: u8 = 0xCB;
const CONTAINER_REFERENCE: usize = 9;
const PIN_CHANGED_TAG: u16 = 0xDF2F;

pub(super) fn configured(command: &CommandApdu) -> Option<TransportOutcome> {
    let wire = command.as_bytes();
    if wire.get(INS_INDEX) != Some(&GET_DATA_INS)
        || !matches!(
            wire.get(CONTAINER_REFERENCE).copied(),
            Some(PIN1_REFERENCE | PIN2_REFERENCE)
        )
    {
        return None;
    }
    let mut body = refineid_ber::BerEncoder::default();
    body.push_tlv_tag2(PIN_CHANGED_TAG, &[u8::from(true)])
        .ok()?;
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    Some(TransportOutcome::Response(ResponseApdu {
        body: body.finish(),
        sw1,
        sw2,
    }))
}
