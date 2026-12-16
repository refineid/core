// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CardOperationError, OperationProgressMessage, ProgressEvent};
use crate::{OPERATION_ID_SIZE, OperationId, WireValue};

const TEST_OPERATION_ID_FILL: u8 = 0x42;
const TEST_OPERATION_ID_BYTES: [u8; OPERATION_ID_SIZE] =
    [TEST_OPERATION_ID_FILL; OPERATION_ID_SIZE];
const NON_TEXT_EVENT_WIRE_VALUE: u64 = 123;

const EVENTS: &[(ProgressEvent, &str)] = &[
    (ProgressEvent::Queued, "queued"),
    (ProgressEvent::ConsentShown, "consent_shown"),
    (ProgressEvent::WaitingForCard, "waiting_for_card"),
    (ProgressEvent::CardWaitEnded, "card_wait_ended"),
    (ProgressEvent::WaitingForUnlock, "waiting_for_unlock"),
];

#[test]
fn progress_event_round_trip() {
    for &(event, name) in EVENTS {
        assert_eq!(event.as_str(), name);
        assert_eq!(ProgressEvent::parse(name), Ok(event));
    }
}

#[test]
fn an_unregistered_progress_event_is_malformed() {
    assert_eq!(
        ProgressEvent::parse("future_extension"),
        Err(CardOperationError::InvalidField("event"))
    );
}

#[test]
fn operation_progress_message_round_trip() {
    for &(event, _) in EVENTS {
        let message = OperationProgressMessage {
            operation_id: OperationId::from_array(TEST_OPERATION_ID_BYTES),
            event,
        };
        assert_eq!(
            OperationProgressMessage::from_wire_body(message.to_wire_body()),
            Ok(message)
        );
    }
}

#[test]
fn operation_progress_message_adversarial_decoding() {
    let message = OperationProgressMessage {
        operation_id: OperationId::from_array(TEST_OPERATION_ID_BYTES),
        event: ProgressEvent::WaitingForCard,
    };

    let mut body = message.to_wire_body();
    body.remove("event");
    assert_eq!(
        OperationProgressMessage::from_wire_body(body),
        Err(CardOperationError::InvalidField("event"))
    );

    let mut body = message.to_wire_body();
    body.insert(
        "event".into(),
        WireValue::Unsigned(NON_TEXT_EVENT_WIRE_VALUE),
    );
    assert_eq!(
        OperationProgressMessage::from_wire_body(body),
        Err(CardOperationError::InvalidField("event"))
    );

    let mut body = message.to_wire_body();
    body.insert(
        "extra_bogus_field".into(),
        WireValue::Text("malicious".into()),
    );
    assert_eq!(
        OperationProgressMessage::from_wire_body(body),
        Err(CardOperationError::UnexpectedField)
    );
}
