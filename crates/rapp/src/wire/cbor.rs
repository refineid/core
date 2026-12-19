// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! RFC 8949 strict deterministic-CBOR codec for [`WireValue`].

use std::collections::BTreeMap;

use zeroize::{Zeroize, Zeroizing};

use super::types::{WireError, WireValue};
use crate::MAX_FRAME_PLAINTEXT;

const MAX_NESTING_DEPTH: usize = 8;
const MAX_TEXT_SIZE: usize = 4_096;

/// CBOR additional-information values selecting the argument width (RFC 8949 section 3).
const ARGUMENT_IMMEDIATE_MAX: u8 = 23;
const ARGUMENT_ONE_BYTE: u8 = 24;
const ARGUMENT_TWO_BYTES: u8 = 25;
const ARGUMENT_FOUR_BYTES: u8 = 26;
const ARGUMENT_EIGHT_BYTES: u8 = 27;
/// CBOR major types (RFC 8949 section 3.1).
const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_SIMPLE: u8 = 7;
/// Bit shift of the major-type field in the initial byte (RFC 8949 section 3).
const MAJOR_TYPE_SHIFT: u8 = 5;
/// Bit mask selecting the 5-bit additional-info field (RFC 8949 section 3).
const ADDITIONAL_INFO_MASK: u8 = 0x1F;
/// Simple-value codes for `false`, `true`, and `null` (RFC 8949 section 3.3).
const SIMPLE_FALSE_VALUE: u8 = 20;
const SIMPLE_TRUE_VALUE: u8 = 21;
const SIMPLE_NULL_VALUE: u8 = 22;
/// Full initial bytes for `false`, `true`, and `null` (RFC 8949 section 3.3).
const INITIAL_FALSE: u8 = (MAJOR_SIMPLE << MAJOR_TYPE_SHIFT) | SIMPLE_FALSE_VALUE;
const INITIAL_TRUE: u8 = (MAJOR_SIMPLE << MAJOR_TYPE_SHIFT) | SIMPLE_TRUE_VALUE;
const INITIAL_NULL: u8 = (MAJOR_SIMPLE << MAJOR_TYPE_SHIFT) | SIMPLE_NULL_VALUE;
/// Argument range boundaries for deterministic CBOR widths (RFC 8949 section 4.2.1).
const ARGUMENT_ONE_BYTE_MAX: u64 = 0xFF;
const ARGUMENT_TWO_BYTES_MIN: u64 = 0x100;
const ARGUMENT_TWO_BYTES_MAX: u64 = 0xFFFF;
const ARGUMENT_FOUR_BYTES_MIN: u64 = 0x1_0000;
const ARGUMENT_FOUR_BYTES_MAX: u64 = 0xFFFF_FFFF;
/// Byte widths of multi-byte CBOR arguments (RFC 8949 section 3).
const ARGUMENT_LEN_TWO: usize = 2;
const ARGUMENT_LEN_FOUR: usize = 4;
const ARGUMENT_LEN_EIGHT: usize = 8;
/// Minimum encoded bytes per array element or map entry (RFC 8949 section 3.2.2).
const MIN_MAP_ENTRY_BYTES: usize = 2;

/// Encode a restricted value using RFC 8949 core deterministic encoding.
///
/// # Errors
/// [`WireError`] on excessive nesting, an oversized text, or an unencodable
/// integer.
pub fn encode_deterministic_cbor(value: &WireValue) -> Result<Vec<u8>, WireError> {
    let mut output = Vec::new();
    encode_deterministic_cbor_into(value, &mut output)?;
    Ok(output)
}

/// Append the deterministic CBOR encoding of `value` to `output`. An
/// `output` reserved for the whole encoding is never reallocated, so a
/// secret-bearing encoding leaves no copy behind in freed memory.
pub(crate) fn encode_deterministic_cbor_into(
    value: &WireValue,
    output: &mut Vec<u8>,
) -> Result<(), WireError> {
    encode_value(value, output, 0)
}

/// Decode a complete, strictly deterministic RAPP CBOR value.
///
/// # Errors
/// [`WireError`] on truncated, trailing, forbidden, oversized, or
/// non-canonical input.
pub fn decode_deterministic_cbor(bytes: &[u8]) -> Result<WireValue, WireError> {
    if bytes.len() > MAX_FRAME_PLAINTEXT {
        return Err(WireError::OversizedPlaintext { got: bytes.len() });
    }
    let mut decoder = Decoder { bytes, offset: 0 };
    // A refused value is zeroized when it drops, and so is the canonical
    // re-encoding, reserved at the input's length: the input may be a
    // stored pair record carrying its private key.
    let mut value = Zeroizing::new(decoder.value(0)?);
    if decoder.offset != bytes.len() {
        return Err(WireError::TrailingData);
    }
    let mut canonical = Zeroizing::new(Vec::with_capacity(bytes.len()));
    encode_deterministic_cbor_into(&value, &mut canonical)?;
    if canonical.as_slice() != bytes {
        return Err(WireError::NonCanonical);
    }
    Ok(core::mem::replace(&mut *value, WireValue::Null))
}

fn encode_value(value: &WireValue, output: &mut Vec<u8>, depth: usize) -> Result<(), WireError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(WireError::NestingTooDeep);
    }
    match value {
        WireValue::Unsigned(value) => encode_argument(MAJOR_UNSIGNED, *value, output),
        WireValue::Negative(value) if *value < 0 => {
            let encoded = u64::try_from(-1_i128 - i128::from(*value))
                .map_err(|_| WireError::IntegerOverflow)?;
            encode_argument(MAJOR_NEGATIVE, encoded, output);
        }
        WireValue::Negative(_) => {
            return Err(WireError::InvalidValue { field: "integer" });
        }
        WireValue::Bytes(bytes) => {
            encode_argument(MAJOR_BYTES, bytes.len() as u64, output);
            output.extend_from_slice(bytes);
        }
        WireValue::Text(text) => {
            if text.len() > MAX_TEXT_SIZE {
                return Err(WireError::TextTooLong { got: text.len() });
            }
            encode_argument(MAJOR_TEXT, text.len() as u64, output);
            output.extend_from_slice(text.as_bytes());
        }
        WireValue::Array(values) => {
            encode_argument(MAJOR_ARRAY, values.len() as u64, output);
            for value in values {
                encode_value(value, output, depth + 1)?;
            }
        }
        WireValue::Map(values) => {
            encode_argument(MAJOR_MAP, values.len() as u64, output);
            let mut ordered = values
                .iter()
                .map(|(key, value)| {
                    let encoded = encode_deterministic_cbor(&WireValue::Text(key.clone()))?;
                    Ok((encoded, value))
                })
                .collect::<Result<Vec<_>, WireError>>()?;
            ordered.sort_by(|left, right| {
                left.0
                    .len()
                    .cmp(&right.0.len())
                    .then_with(|| left.0.cmp(&right.0))
            });
            for (key, value) in ordered {
                output.extend_from_slice(&key);
                encode_value(value, output, depth + 1)?;
            }
        }
        WireValue::Bool(false) => output.push(INITIAL_FALSE),
        WireValue::Bool(true) => output.push(INITIAL_TRUE),
        WireValue::Null => output.push(INITIAL_NULL),
    }
    Ok(())
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "each arm's range bounds the value to the cast width"
)]
fn encode_argument(major: u8, value: u64, output: &mut Vec<u8>) {
    let prefix = major << MAJOR_TYPE_SHIFT;
    const IMMEDIATE_MAX_U64: u64 = ARGUMENT_IMMEDIATE_MAX as u64;
    const ONE_BYTE_MIN: u64 = ARGUMENT_ONE_BYTE as u64;
    match value {
        0..=IMMEDIATE_MAX_U64 => output.push(prefix | value as u8),
        ONE_BYTE_MIN..=ARGUMENT_ONE_BYTE_MAX => {
            output.extend_from_slice(&[prefix | ARGUMENT_ONE_BYTE, value as u8]);
        }
        ARGUMENT_TWO_BYTES_MIN..=ARGUMENT_TWO_BYTES_MAX => {
            output.push(prefix | ARGUMENT_TWO_BYTES);
            output.extend_from_slice(&(value as u16).to_be_bytes());
        }
        ARGUMENT_FOUR_BYTES_MIN..=ARGUMENT_FOUR_BYTES_MAX => {
            output.push(prefix | ARGUMENT_FOUR_BYTES);
            output.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            output.push(prefix | ARGUMENT_EIGHT_BYTES);
            output.extend_from_slice(&value.to_be_bytes());
        }
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Decoder<'_> {
    fn value(&mut self, depth: usize) -> Result<WireValue, WireError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(WireError::NestingTooDeep);
        }
        let initial = self.byte()?;
        let major = initial >> MAJOR_TYPE_SHIFT;
        let additional = initial & ADDITIONAL_INFO_MASK;
        match major {
            MAJOR_UNSIGNED => Ok(WireValue::Unsigned(self.argument(additional)?)),
            MAJOR_NEGATIVE => {
                let argument = self.argument(additional)?;
                let value = -1_i128 - i128::from(argument);
                let value = i64::try_from(value).map_err(|_| WireError::IntegerOverflow)?;
                Ok(WireValue::Negative(value))
            }
            MAJOR_BYTES => {
                let length = self.length(additional)?;
                Ok(WireValue::Bytes(self.take(length)?.to_vec()))
            }
            MAJOR_TEXT => {
                let length = self.length(additional)?;
                if length > MAX_TEXT_SIZE {
                    return Err(WireError::TextTooLong { got: length });
                }
                let value =
                    core::str::from_utf8(self.take(length)?).map_err(|_| WireError::InvalidUtf8)?;
                Ok(WireValue::Text(value.to_owned()))
            }
            MAJOR_ARRAY => {
                const MAX_INITIAL_ARRAY_CAPACITY: usize = 256;
                let length = self.bounded_collection_length(additional, 1)?;
                let mut values = Vec::with_capacity(length.min(MAX_INITIAL_ARRAY_CAPACITY));
                if let Err(error) = self.fill_array(&mut values, length, depth) {
                    values.iter_mut().for_each(Zeroize::zeroize);
                    return Err(error);
                }
                Ok(WireValue::Array(values))
            }
            MAJOR_MAP => {
                let length = self.bounded_collection_length(additional, MIN_MAP_ENTRY_BYTES)?;
                let mut values = BTreeMap::new();
                if let Err(error) = self.fill_map(&mut values, length, depth) {
                    values.values_mut().for_each(Zeroize::zeroize);
                    return Err(error);
                }
                Ok(WireValue::Map(values))
            }
            MAJOR_SIMPLE if additional == SIMPLE_FALSE_VALUE => Ok(WireValue::Bool(false)),
            MAJOR_SIMPLE if additional == SIMPLE_TRUE_VALUE => Ok(WireValue::Bool(true)),
            MAJOR_SIMPLE if additional == SIMPLE_NULL_VALUE => Ok(WireValue::Null),
            _ => Err(WireError::ForbiddenCborType),
        }
    }

    /// Decode `length` array elements into `values`, which was reserved
    /// for them. On an error the caller zeroizes what was decoded.
    fn fill_array(
        &mut self,
        values: &mut Vec<WireValue>,
        length: usize,
        depth: usize,
    ) -> Result<(), WireError> {
        for _ in 0..length {
            values.push(self.value(depth + 1)?);
        }
        Ok(())
    }

    /// Decode `length` map entries into `values`. A refused key or a
    /// displaced duplicate is zeroized here; on an error the caller
    /// zeroizes what was decoded.
    fn fill_map(
        &mut self,
        values: &mut BTreeMap<String, WireValue>,
        length: usize,
        depth: usize,
    ) -> Result<(), WireError> {
        for _ in 0..length {
            let key = match self.value(depth + 1)? {
                WireValue::Text(key) => key,
                mut other => {
                    other.zeroize();
                    return Err(WireError::NonTextMapKey);
                }
            };
            let value = self.value(depth + 1)?;
            if let Some(mut displaced) = values.insert(key, value) {
                displaced.zeroize();
                return Err(WireError::DuplicateMapKey);
            }
        }
        Ok(())
    }

    fn byte(&mut self) -> Result<u8, WireError> {
        let byte = *self.bytes.get(self.offset).ok_or(WireError::Truncated)?;
        self.offset += 1;
        Ok(byte)
    }

    fn take(&mut self, length: usize) -> Result<&[u8], WireError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(WireError::IntegerOverflow)?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(WireError::Truncated)?;
        self.offset = end;
        Ok(bytes)
    }

    fn length(&mut self, additional: u8) -> Result<usize, WireError> {
        usize::try_from(self.argument(additional)?).map_err(|_| WireError::IntegerOverflow)
    }

    /// Decode a collection length only after proving that its minimum encoded
    /// representation fits in the bytes still available. Every array item
    /// occupies at least one byte; every map entry has at least a one-byte key
    /// and a one-byte value. This check prevents an attacker-controlled length
    /// from reaching `Vec::with_capacity` or a long decode loop.
    fn bounded_collection_length(
        &mut self,
        additional: u8,
        minimum_bytes_per_entry: usize,
    ) -> Result<usize, WireError> {
        let length = self.length(additional)?;
        let minimum_bytes = length
            .checked_mul(minimum_bytes_per_entry)
            .ok_or(WireError::CollectionTooLarge { got: length })?;
        let remaining = self.bytes.len().saturating_sub(self.offset);
        if minimum_bytes > remaining {
            return Err(WireError::CollectionTooLarge { got: length });
        }
        Ok(length)
    }

    fn argument(&mut self, additional: u8) -> Result<u64, WireError> {
        let value = match additional {
            value @ 0..=ARGUMENT_IMMEDIATE_MAX => u64::from(value),
            ARGUMENT_ONE_BYTE => u64::from(self.byte()?),
            ARGUMENT_TWO_BYTES => u64::from(u16::from_be_bytes(
                self.take(ARGUMENT_LEN_TWO)?
                    .try_into()
                    .map_err(|_| WireError::Truncated)?,
            )),
            ARGUMENT_FOUR_BYTES => u64::from(u32::from_be_bytes(
                self.take(ARGUMENT_LEN_FOUR)?
                    .try_into()
                    .map_err(|_| WireError::Truncated)?,
            )),
            ARGUMENT_EIGHT_BYTES => u64::from_be_bytes(
                self.take(ARGUMENT_LEN_EIGHT)?
                    .try_into()
                    .map_err(|_| WireError::Truncated)?,
            ),
            _ => return Err(WireError::ForbiddenCborType),
        };
        let non_minimal = matches!(additional, ARGUMENT_ONE_BYTE)
            && value <= u64::from(ARGUMENT_IMMEDIATE_MAX)
            || matches!(additional, ARGUMENT_TWO_BYTES) && value <= ARGUMENT_ONE_BYTE_MAX
            || matches!(additional, ARGUMENT_FOUR_BYTES) && value <= ARGUMENT_TWO_BYTES_MAX
            || matches!(additional, ARGUMENT_EIGHT_BYTES) && value <= ARGUMENT_FOUR_BYTES_MAX;
        if non_minimal {
            return Err(WireError::NonCanonical);
        }
        Ok(value)
    }
}
