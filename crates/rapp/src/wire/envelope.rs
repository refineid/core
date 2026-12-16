// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Authenticated wire [`Envelope`] framing and [`SequenceGuard`] enforcement.

use std::collections::BTreeMap;

use super::cbor::{decode_deterministic_cbor, encode_deterministic_cbor};
use super::schema::validate_body;
use super::types::{MessageType, WireError, WireValue};
use crate::{MAX_FRAME_PLAINTEXT, SESSION_ID_SIZE, SessionId, WIRE_VERSION};

/// One decrypted RAPP envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// Registered message discriminant.
    pub message_type: MessageType,
    /// Derived identifier of this authenticated channel.
    pub session_id: SessionId,
    /// Strictly increasing directional sequence.
    pub sequence: u64,
    /// Message-specific, schema-validated body.
    pub body: BTreeMap<String, WireValue>,
}

impl Envelope {
    /// Construct and validate an outgoing envelope.
    ///
    /// # Errors
    /// [`WireError`] when the body violates the registered schema.
    pub fn reconstruct(
        message_type: MessageType,
        session_id: SessionId,
        sequence: u64,
        body: BTreeMap<String, WireValue>,
    ) -> Result<Self, WireError> {
        validate_body(message_type, &body)?;
        Ok(Self {
            message_type,
            session_id,
            sequence,
            body,
        })
    }

    /// Encode this envelope using strict deterministic CBOR.
    ///
    /// # Errors
    /// [`WireError`] on an unencodable value or a plaintext above the
    /// single-frame limit.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut map = BTreeMap::new();
        map.insert(
            "version".to_owned(),
            WireValue::Array(vec![
                WireValue::Unsigned(u64::from(WIRE_VERSION.0)),
                WireValue::Unsigned(u64::from(WIRE_VERSION.1)),
                WireValue::Unsigned(u64::from(WIRE_VERSION.2)),
            ]),
        );
        map.insert(
            "type".to_owned(),
            WireValue::Text(self.message_type.as_str().to_owned()),
        );
        map.insert(
            "session_id".to_owned(),
            WireValue::Bytes(self.session_id.as_bytes().to_vec()),
        );
        map.insert("sequence".to_owned(), WireValue::Unsigned(self.sequence));
        map.insert("body".to_owned(), WireValue::Map(self.body.clone()));
        let encoded = encode_deterministic_cbor(&WireValue::Map(map))?;
        if encoded.len() > MAX_FRAME_PLAINTEXT {
            return Err(WireError::OversizedPlaintext { got: encoded.len() });
        }
        Ok(encoded)
    }

    /// Decode and fully validate a decrypted envelope.
    ///
    /// # Errors
    /// [`WireError`] on non-deterministic CBOR, a schema violation, or an
    /// unsupported version or message type.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() > MAX_FRAME_PLAINTEXT {
            return Err(WireError::OversizedPlaintext { got: bytes.len() });
        }
        let WireValue::Map(mut map) = decode_deterministic_cbor(bytes)? else {
            return Err(WireError::WrongType { field: "envelope" });
        };
        reject_unknown_fields(&map, &["version", "type", "session_id", "sequence", "body"])?;

        let version = take_array(&mut map, "version")?;
        if version.as_slice()
            != [
                WireValue::Unsigned(u64::from(WIRE_VERSION.0)),
                WireValue::Unsigned(u64::from(WIRE_VERSION.1)),
                WireValue::Unsigned(u64::from(WIRE_VERSION.2)),
            ]
        {
            return Err(WireError::UnsupportedVersion);
        }
        let message_type = MessageType::parse(&take_text(&mut map, "type")?)?;
        let session_bytes = take_bytes(&mut map, "session_id")?;
        let session_id =
            SessionId::reconstruct(&session_bytes).map_err(|_| WireError::WrongLength {
                field: "session_id",
                expected: SESSION_ID_SIZE,
                got: session_bytes.len(),
            })?;
        let sequence = take_unsigned(&mut map, "sequence")?;
        let body = take_map(&mut map, "body")?;
        validate_body(message_type, &body)?;
        Ok(Self {
            message_type,
            session_id,
            sequence,
            body,
        })
    }
}

/// Independent directional envelope-sequence enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceGuard {
    session_id: SessionId,
    next_send: u64,
    next_receive: u64,
}

impl SequenceGuard {
    /// Start both directions at zero for a fresh authenticated channel.
    #[must_use]
    pub const fn new(session_id: SessionId) -> Self {
        Self {
            session_id,
            next_send: 0,
            next_receive: 0,
        }
    }

    /// Build the next outgoing message at the only legal sequence, encode it
    /// within one frame, and hand the plaintext to `seal`. The counter
    /// advances only when `seal` succeeds, so a refused body or a failed
    /// encryption leaves the next sequence equal to the Noise nonce
    /// (section 7.2 item 3).
    ///
    /// # Errors
    /// [`WireError::SequenceWrapped`] on sequence exhaustion, [`WireError`]
    /// on an invalid body or one that does not fit a frame, or the error of
    /// `seal`.
    pub fn seal_next<T, E: From<WireError>>(
        &mut self,
        message_type: MessageType,
        body: BTreeMap<String, WireValue>,
        seal: impl FnOnce(&[u8]) -> Result<T, E>,
    ) -> Result<T, E> {
        let following = self
            .next_send
            .checked_add(1)
            .ok_or(WireError::SequenceWrapped)?;
        let plaintext =
            Envelope::reconstruct(message_type, self.session_id, self.next_send, body)?.encode()?;
        let sealed = seal(&plaintext)?;
        self.next_send = following;
        Ok(sealed)
    }

    /// Verify session binding and exact next sequence after decryption.
    ///
    /// # Errors
    /// [`WireError`] on a wrong session, a sequence violation, or sequence
    /// exhaustion.
    pub fn accept_incoming(&mut self, envelope: &Envelope) -> Result<(), WireError> {
        if envelope.session_id != self.session_id {
            return Err(WireError::WrongSession);
        }
        if envelope.sequence != self.next_receive {
            return Err(WireError::WrongSequence {
                expected: self.next_receive,
                got: envelope.sequence,
            });
        }
        self.next_receive = self
            .next_receive
            .checked_add(1)
            .ok_or(WireError::SequenceWrapped)?;
        Ok(())
    }
}

fn reject_unknown_fields(
    map: &BTreeMap<String, WireValue>,
    known: &[&str],
) -> Result<(), WireError> {
    if map.keys().any(|key| !known.contains(&key.as_str())) {
        Err(WireError::UnknownField)
    } else {
        Ok(())
    }
}

fn take_unsigned(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<u64, WireError> {
    match map.remove(field).ok_or(WireError::MissingField { field })? {
        WireValue::Unsigned(value) => Ok(value),
        _ => Err(WireError::WrongType { field }),
    }
}

fn take_text(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<String, WireError> {
    match map.remove(field).ok_or(WireError::MissingField { field })? {
        WireValue::Text(value) => Ok(value),
        _ => Err(WireError::WrongType { field }),
    }
}

fn take_bytes(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Vec<u8>, WireError> {
    match map.remove(field).ok_or(WireError::MissingField { field })? {
        WireValue::Bytes(value) => Ok(value),
        _ => Err(WireError::WrongType { field }),
    }
}

fn take_array(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Vec<WireValue>, WireError> {
    match map.remove(field).ok_or(WireError::MissingField { field })? {
        WireValue::Array(value) => Ok(value),
        _ => Err(WireError::WrongType { field }),
    }
}

fn take_map(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<BTreeMap<String, WireValue>, WireError> {
    match map.remove(field).ok_or(WireError::MissingField { field })? {
        WireValue::Map(value) => Ok(value),
        _ => Err(WireError::WrongType { field }),
    }
}
