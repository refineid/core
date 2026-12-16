// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::error::BleSarError;
use super::header::{
    FragmentFlags, FragmentHeader, FragmentSequence, MessageLength, PayloadCapacity,
};

/// The uniform fragment payload capacity,
/// `min(negotiated_att_mtu - 3, 512) - 6`, also bounded by any smaller value
/// limit the platform reports.
///
/// # Errors
/// [`BleSarError::AttMtuTooSmall`] below an MTU of 512, and
/// [`BleSarError::InvalidCapacity`] when the platform limit leaves no room
/// for a non-final fragment.
pub fn payload_capacity(
    negotiated_att_mtu: usize,
    platform_value_limit: Option<usize>,
) -> Result<usize, BleSarError> {
    PayloadCapacity::from_att_mtu(negotiated_att_mtu, platform_value_limit)
        .map(PayloadCapacity::get)
}

/// Split one message into the fragments that carry it, in order.
///
/// A message that fits one fragment travels as SINGLE; a longer one as
/// FIRST, CONT ... and LAST, each non-final fragment filled to capacity.
///
/// # Errors
/// [`BleSarError::InvalidCapacity`] for a capacity outside the profile's
/// range, and [`BleSarError::InvalidMessageLength`] for an empty message or
/// one longer than 65,535 bytes.
pub fn segment(message: &[u8], capacity: usize) -> Result<Vec<Vec<u8>>, BleSarError> {
    let capacity = PayloadCapacity::try_from_bytes(capacity)?;
    let total = MessageLength::try_from_len(message.len())?;
    if message.len() <= capacity.get() {
        let header = FragmentHeader {
            total,
            sequence: FragmentSequence::INITIAL,
            flags: FragmentFlags::Single,
        };
        return Ok(vec![header.encode(message)]);
    }
    let chunks: Vec<&[u8]> = message.chunks(capacity.get()).collect();
    let last_index = chunks.len() - 1;
    let mut fragments = Vec::with_capacity(chunks.len());
    for (index, payload) in chunks.into_iter().enumerate() {
        let flags = match index {
            0 => FragmentFlags::First,
            i if i == last_index => FragmentFlags::Last,
            _ => FragmentFlags::Cont,
        };
        let header = FragmentHeader {
            total,
            sequence: FragmentSequence::try_from_index(index)?,
            flags,
        };
        fragments.push(header.encode(payload));
    }
    Ok(fragments)
}
