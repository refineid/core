// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{MessageError, close_reason_name, parse_close_reason, require_version, version_value};
use crate::CloseReason;
use crate::{WIRE_VERSION, WireValue};
use std::collections::BTreeMap;

/// Named so the test states which version is being refused. This constant is
/// test-only: nothing on a runtime path may admit it.
const REFUSED_LEGACY_VERSION: (u16, u16, u16) = (26, 10, 10);
const UNKNOWN_FUTURE_VERSION: (u16, u16, u16) = (27, 0, 0);

fn version_triple((major, minor, patch): (u16, u16, u16)) -> WireValue {
    WireValue::Array(vec![
        WireValue::Unsigned(u64::from(major)),
        WireValue::Unsigned(u64::from(minor)),
        WireValue::Unsigned(u64::from(patch)),
    ])
}

fn map_with(version: WireValue) -> BTreeMap<String, WireValue> {
    BTreeMap::from([("version".to_owned(), version)])
}

#[test]
fn card_unavailable_close_reason_round_trips() {
    assert_eq!(
        close_reason_name(CloseReason::CardUnavailable),
        "card_unavailable"
    );
    assert_eq!(
        parse_close_reason("card_unavailable"),
        Ok(CloseReason::CardUnavailable)
    );
}

#[test]
fn service_withdrawn_close_reason_round_trips() {
    assert_eq!(
        close_reason_name(CloseReason::ServiceWithdrawn),
        "service_withdrawn"
    );
    assert_eq!(
        parse_close_reason("service_withdrawn"),
        Ok(CloseReason::ServiceWithdrawn)
    );
}

#[test]
fn current_version_is_accepted() {
    assert_eq!(require_version(&mut map_with(version_value())), Ok(()));
}

#[test]
fn legacy_wire_version_is_refused() {
    assert_eq!(
        require_version(&mut map_with(version_triple(REFUSED_LEGACY_VERSION))),
        Err(MessageError::InvalidField("version"))
    );
}

#[test]
fn unknown_version_is_refused() {
    assert_eq!(
        require_version(&mut map_with(version_triple(UNKNOWN_FUTURE_VERSION))),
        Err(MessageError::InvalidField("version"))
    );
}

#[test]
fn absent_version_is_refused() {
    assert_eq!(
        require_version(&mut BTreeMap::new()),
        Err(MessageError::InvalidField("version"))
    );
}

#[test]
fn scalar_version_is_refused() {
    assert_eq!(
        require_version(&mut map_with(WireValue::Unsigned(u64::from(
            WIRE_VERSION.0
        )))),
        Err(MessageError::InvalidField("version"))
    );
}
