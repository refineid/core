// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The routing preamble every connection opens with, on both transport
//! profiles (RAPP v26.12.26 §2.2.1), and the stream profile's name.
//!
//! The stream profile (§2.2.2) carries RAPP frames over one reliable ordered
//! byte stream, each frame behind a 2-byte big-endian length. Socket I/O and
//! the length-prefix framing live in platform adapters, never here.

use super::{
    SESSION_ROUTING_SIZE, SessionRouting, TransportProfile, WireValue, decode_deterministic_cbor,
    encode_deterministic_cbor,
};

/// Registered transport profile name for the stream profile.
pub const STREAM_PROFILE: &str = "fi.refineid.stream";

/// Preamble purpose naming a pairing attempt.
const PURPOSE_PAIRING: &str = "pairing";

/// Preamble purpose naming a session attempt for a stored pairing.
const PURPOSE_SESSION: &str = "session";

/// Upper bound on an encoded routing preamble frame. The accepting
/// endpoint rejects a longer preamble before parsing it.
pub const MAX_ROUTING_PREAMBLE_FRAME: usize = 64;

/// One plaintext routing preamble, the first frame the requester sends on
/// a fresh connection.
///
/// The preamble is unauthenticated routing metadata: it selects whether the
/// custodian serves its offer or opens a session, and enables nothing else.
/// A session preamble's routing value is fresh per dial and keyed by the
/// pairing's static agreement, so it names the pairing only to its custodian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingPreamble {
    /// Connect to the custodian's currently active pairing offer.
    Pairing,
    /// Connect for a fresh session with the stored pairing that keyed this
    /// routing value.
    Session(SessionRouting),
}

impl RoutingPreamble {
    /// Encode the preamble frame payload for `profile`.
    ///
    /// # Errors
    /// [`PreambleError::Malformed`] when deterministic encoding fails.
    pub fn encode(&self, profile: TransportProfile) -> Result<Vec<u8>, PreambleError> {
        let (purpose, routing) = match self {
            Self::Pairing => (PURPOSE_PAIRING, Vec::new()),
            Self::Session(routing) => (PURPOSE_SESSION, routing.to_bytes().to_vec()),
        };
        encode_deterministic_cbor(&WireValue::Array(vec![
            WireValue::Text(profile.preamble_domain().to_owned()),
            WireValue::Text(purpose.to_owned()),
            WireValue::Bytes(routing),
        ]))
        .map_err(|_| PreambleError::Malformed)
    }

    /// Decode and validate one preamble frame payload received on `profile`.
    ///
    /// Every failure is pre-authentication invalid input (§10.1, class 1):
    /// the caller closes the connection and changes no stored state.
    ///
    /// # Errors
    /// [`PreambleError`] on an oversized frame, a malformed preamble, another
    /// profile's domain, or an unregistered purpose.
    pub fn decode(profile: TransportProfile, bytes: &[u8]) -> Result<Self, PreambleError> {
        if bytes.len() > MAX_ROUTING_PREAMBLE_FRAME {
            return Err(PreambleError::Oversized);
        }
        let WireValue::Array(elements) =
            decode_deterministic_cbor(bytes).map_err(|_| PreambleError::Malformed)?
        else {
            return Err(PreambleError::Malformed);
        };
        let [
            WireValue::Text(domain),
            WireValue::Text(purpose),
            WireValue::Bytes(routing),
        ] = elements.as_slice()
        else {
            return Err(PreambleError::Malformed);
        };
        if domain != profile.preamble_domain() {
            return Err(PreambleError::Malformed);
        }
        match purpose.as_str() {
            PURPOSE_PAIRING => {
                if routing.is_empty() {
                    Ok(Self::Pairing)
                } else {
                    Err(PreambleError::Malformed)
                }
            }
            PURPOSE_SESSION => SessionRouting::from_bytes(routing)
                .filter(|_| routing.len() == SESSION_ROUTING_SIZE)
                .map(Self::Session)
                .ok_or(PreambleError::Malformed),
            _ => Err(PreambleError::UnknownPurpose),
        }
    }
}

/// Rejected routing preamble bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreambleError {
    /// Structure, domain, type, or routing length was not exactly as specified.
    Malformed,
    /// Preamble frame exceeded [`MAX_ROUTING_PREAMBLE_FRAME`].
    Oversized,
    /// Purpose string is not registered; the connection closes unanswered.
    UnknownPurpose,
}

impl core::fmt::Display for PreambleError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl core::error::Error for PreambleError {}

#[cfg(test)]
mod tests;
