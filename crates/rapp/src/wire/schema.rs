// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Message-body schema validation for registered RAPP [`MessageType`]s.

use std::collections::BTreeMap;

use super::types::{MessageType, WireError, WireValue};

#[derive(Clone, Copy)]
enum FieldType {
    Unsigned,
    Bytes(usize),
    Chunk,
    Text,
    Array,
    Map,
    Bool,
}

struct FieldSpec {
    name: &'static str,
    field_type: FieldType,
    optional: bool,
}

const OPERATION_ID: FieldType = FieldType::Bytes(16);
const PAIR_ID: FieldType = FieldType::Bytes(16);
const CERTIFICATE_FINGERPRINT: FieldType = FieldType::Bytes(32);
/// Byte-length bounds of the error body's `error_name` (section 10.3).
const ERROR_NAME_LENGTHS: core::ops::RangeInclusive<usize> = 1..=64;
/// Byte-length bounds of the error body's `message` (section 10.3).
const ERROR_MESSAGE_LENGTHS: core::ops::RangeInclusive<usize> = 1..=512;

#[allow(
    clippy::too_many_lines,
    reason = "the match is the complete field-spec table for every message type; splitting it would scatter the wire schema"
)]
pub(super) fn validate_body(
    message_type: MessageType,
    body: &BTreeMap<String, WireValue>,
) -> Result<(), WireError> {
    use FieldType as F;
    use MessageType as M;
    let specs: &[FieldSpec] = match message_type {
        M::PairingHello => &[
            FieldSpec {
                name: "parameters",
                field_type: F::Map,
                optional: false,
            },
            FieldSpec {
                name: "display_name",
                field_type: F::Text,
                optional: false,
            },
            FieldSpec {
                name: "platform",
                field_type: F::Text,
                optional: false,
            },
            FieldSpec {
                name: "requested_profiles",
                field_type: F::Array,
                optional: true,
            },
        ],
        M::PairingConfirm => &[FieldSpec {
            name: "granted_profiles",
            field_type: F::Array,
            optional: false,
        }],
        M::PairingAbort => &[FieldSpec {
            name: "reason",
            field_type: F::Text,
            optional: false,
        }],
        M::PairingStored => &[FieldSpec {
            name: "pair_id",
            field_type: PAIR_ID,
            optional: false,
        }],
        M::CardStatus => &[
            FieldSpec {
                name: "travel",
                field_type: F::Bool,
                optional: false,
            },
            FieldSpec {
                name: "card_travel",
                field_type: F::Bool,
                optional: false,
            },
            FieldSpec {
                name: "card_present",
                field_type: F::Bool,
                optional: false,
            },
            FieldSpec {
                name: "signing",
                field_type: F::Text,
                optional: false,
            },
            FieldSpec {
                name: "reader_attached",
                field_type: F::Bool,
                optional: false,
            },
            FieldSpec {
                name: "certificate_fingerprint",
                field_type: CERTIFICATE_FINGERPRINT,
                optional: false,
            },
        ],
        M::SessionReady => &[
            FieldSpec {
                name: "parameters",
                field_type: F::Map,
                optional: false,
            },
            FieldSpec {
                name: "nonce",
                field_type: F::Bytes(crate::SESSION_READY_NONCE_SIZE),
                optional: false,
            },
            FieldSpec {
                name: "display_name",
                field_type: F::Text,
                optional: false,
            },
        ],
        M::SessionHello => &[FieldSpec {
            name: "display_name",
            field_type: F::Text,
            optional: false,
        }],
        M::SessionClose => &[FieldSpec {
            name: "reason",
            field_type: F::Text,
            optional: false,
        }],
        M::LivenessPing | M::LivenessPong => &[FieldSpec {
            name: "challenge",
            field_type: F::Bytes(crate::LIVENESS_CHALLENGE_SIZE),
            optional: false,
        }],
        M::OperationRequest => &[
            FieldSpec {
                name: "operation_id",
                field_type: OPERATION_ID,
                optional: false,
            },
            FieldSpec {
                name: "profile",
                field_type: F::Text,
                optional: false,
            },
            FieldSpec {
                name: "action",
                field_type: F::Text,
                optional: false,
            },
            FieldSpec {
                name: "context",
                field_type: F::Map,
                optional: false,
            },
            FieldSpec {
                name: "payload",
                field_type: F::Map,
                optional: false,
            },
            FieldSpec {
                name: "expires_after_ms",
                field_type: F::Unsigned,
                optional: true,
            },
        ],
        M::OperationResult => &[
            FieldSpec {
                name: "operation_id",
                field_type: OPERATION_ID,
                optional: false,
            },
            FieldSpec {
                name: "status",
                field_type: F::Text,
                optional: false,
            },
            FieldSpec {
                name: "response",
                field_type: F::Map,
                optional: true,
            },
            FieldSpec {
                name: "error",
                field_type: F::Text,
                optional: true,
            },
        ],
        M::TravelChunk => &[
            FieldSpec {
                name: "operation_id",
                field_type: OPERATION_ID,
                optional: false,
            },
            FieldSpec {
                name: "field",
                field_type: F::Text,
                optional: false,
            },
            FieldSpec {
                name: "offset",
                field_type: F::Unsigned,
                optional: false,
            },
            FieldSpec {
                name: "total",
                field_type: F::Unsigned,
                optional: false,
            },
            FieldSpec {
                name: "data",
                field_type: F::Chunk,
                optional: false,
            },
        ],
        M::OperationProgress => &[
            FieldSpec {
                name: "accepted",
                field_type: F::Unsigned,
                optional: true,
            },
            FieldSpec {
                name: "total",
                field_type: F::Unsigned,
                optional: true,
            },
            FieldSpec {
                name: "operation_id",
                field_type: OPERATION_ID,
                optional: false,
            },
            FieldSpec {
                name: "event",
                field_type: F::Text,
                optional: false,
            },
        ],
        M::Error => &[
            FieldSpec {
                name: "error_name",
                field_type: F::Text,
                optional: false,
            },
            FieldSpec {
                name: "message",
                field_type: F::Text,
                optional: false,
            },
            FieldSpec {
                name: "operation_id",
                field_type: OPERATION_ID,
                optional: true,
            },
        ],
    };

    if body
        .keys()
        .any(|key| !specs.iter().any(|spec| spec.name == key))
    {
        return Err(WireError::UnknownField);
    }
    for spec in specs {
        let Some(value) = body.get(spec.name) else {
            if spec.optional {
                continue;
            }
            return Err(WireError::MissingField { field: spec.name });
        };
        validate_field(spec, value)?;
    }
    validate_discriminants(message_type, body)
}

const fn validate_field(spec: &FieldSpec, value: &WireValue) -> Result<(), WireError> {
    let valid = match spec.field_type {
        FieldType::Chunk => matches!(value, WireValue::Bytes(_)),
        FieldType::Unsigned => matches!(value, WireValue::Unsigned(_)),
        FieldType::Bytes(length) => {
            matches!(value, WireValue::Bytes(bytes) if bytes.len() == length)
        }
        FieldType::Text => matches!(value, WireValue::Text(_)),
        FieldType::Array => matches!(value, WireValue::Array(_)),
        FieldType::Map => matches!(value, WireValue::Map(_)),
        FieldType::Bool => matches!(value, WireValue::Bool(_)),
    };
    if valid {
        Ok(())
    } else {
        Err(WireError::WrongType { field: spec.name })
    }
}

fn validate_discriminants(
    message_type: MessageType,
    body: &BTreeMap<String, WireValue>,
) -> Result<(), WireError> {
    let text = |field| match body.get(field) {
        Some(WireValue::Text(value)) => Some(value.as_str()),
        _ => None,
    };
    match message_type {
        MessageType::SessionClose => {
            if !matches!(
                text("reason"),
                Some(
                    "normal"
                        | "complete"
                        | "user_disconnect"
                        | "policy"
                        | "protocol_violation"
                        | "pairing_revoked"
                        | "shutdown"
                        | "card_unavailable"
                        | "service_withdrawn"
                )
            ) {
                return Err(WireError::InvalidValue { field: "reason" });
            }
        }
        MessageType::OperationResult => {
            if !matches!(text("status"), Some("completed" | "rejected" | "cancelled")) {
                return Err(WireError::InvalidValue { field: "status" });
            }
        }
        // The message layer reads the name against section 10.3.
        MessageType::Error => {
            if !text("error_name").is_some_and(|name| ERROR_NAME_LENGTHS.contains(&name.len())) {
                return Err(WireError::InvalidValue {
                    field: "error_name",
                });
            }
            if !text("message")
                .is_some_and(|message| ERROR_MESSAGE_LENGTHS.contains(&message.len()))
            {
                return Err(WireError::InvalidValue { field: "message" });
            }
        }
        _ => {}
    }
    Ok(())
}
