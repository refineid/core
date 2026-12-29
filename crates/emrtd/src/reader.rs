// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Binary reading of eMRTD elementary files.

use core::cmp::min;

use refineid_apdu::iso7816::{DirectOffset15, ReadBinary, ReadBinaryOffset};
use refineid_apdu::{ApduClass, CardTransport, StatusWord, TransportOutcome};

use crate::error::EmrtdError;
use crate::sfi::Sfi;

/// Initial offset for an SFI-form `READ BINARY` header probe (ISO/IEC 7816-4
/// section 7.2.2).
const HEADER_PROBE_OFFSET: u8 = 0x00;
/// Probe length capturing tag plus short or two-octet long-form BER-TLV length.
const HEADER_PROBE_LENGTH: u8 = 0x04;
/// Bytes requested per READ BINARY chunk: the largest span whose
/// secure-messaging response still fits one short-APDU response, so
/// protected reads never fragment.
const READ_CHUNK_MAX_LENGTH: u8 = 0xDF;

const MULTI_BYTE_TAG_FLAG: u8 = 0x1F;
const HIGH_BIT_SET_FLAG: u8 = 0x80;
const LONG_FORM_LENGTH_FLAG: u8 = 0x80;
const LENGTH_COUNT_MASK: u8 = 0x7F;
const MIN_HEADER_BYTES_FOR_LENGTH: usize = 2;
/// Most length octets a long-form outer length may carry here (X.690
/// section 8.1.3.5); two octets already reach past
/// [`MAX_EMRTD_FILE_BYTES`].
const MAX_LENGTH_OCTETS: usize = 2;
/// Largest elementary file this reader assembles: every byte lies within
/// the fifteen-bit direct-offset range of the even-INS READ BINARY.
/// Offsets above [`DirectOffset15::MAX`] need the odd-INS READ BINARY with
/// an offset data object (ICAO Doc 9303 Part 10), which this reader does
/// not issue. An announced length above the ceiling is refused before any
/// chunk is read.
pub const MAX_EMRTD_FILE_BYTES: usize = DirectOffset15::MAX as usize + 1;

/// Reads an entire elementary file by its Short File Identifier.
///
/// The header probe selects the file by SFI; every following chunk reads
/// by direct offset, which addresses at most [`DirectOffset15::MAX`]
/// (FINEID S1 v4.2 section 3.4.2).
///
/// # Errors
///
/// Returns an [`EmrtdError`] on transport faults or if reading is rejected
/// by the card; [`EmrtdError::MalformedData`] when the probe answers fewer
/// bytes than a BER-TLV header or more bytes than requested, the outer
/// length does not decode, the file exceeds [`MAX_EMRTD_FILE_BYTES`], a
/// chunk answers more bytes than requested, or the card stops returning
/// bytes before the announced length is reached.
pub fn read_emrtd_file<T: CardTransport + ?Sized>(
    transport: &mut T,
    sfi: Sfi,
) -> Result<Vec<u8>, EmrtdError<T::Error>> {
    let file = probe(transport, sfi)?;
    finish(transport, file, false, |_| true)
}

/// The retained beginning of one file in a secure channel.
pub(super) struct ProbedFile {
    sfi: Sfi,
    pub(super) total: usize,
    pub(super) prefix: Vec<u8>,
}

pub(super) fn probe<T: CardTransport + ?Sized>(
    transport: &mut T,
    sfi: Sfi,
) -> Result<ProbedFile, EmrtdError<T::Error>> {
    let header_cmd = ReadBinary {
        class: ApduClass::Plain,
        offset: ReadBinaryOffset::BySfi {
            sfi,
            offset: HEADER_PROBE_OFFSET,
        },
        le: HEADER_PROBE_LENGTH,
    }
    .into_apdu();

    let (header, eof) = match transport
        .transmit(&header_cmd)
        .map_err(EmrtdError::Transport)?
    {
        TransportOutcome::Response(response) => {
            if !response.is_ok() && response.status_word() != StatusWord::EndOfFile {
                return Err(EmrtdError::Status {
                    operation: "READ BINARY by SFI header probe",
                    sw: response.status_word(),
                });
            }
            let eof = response.status_word() == StatusWord::EndOfFile;
            (response.body, eof)
        }
        non_response => return Err(EmrtdError::from(non_response)),
    };

    if header.is_empty() {
        return Err(EmrtdError::EmptyFile);
    }
    if header.len() > usize::from(HEADER_PROBE_LENGTH) {
        return Err(EmrtdError::MalformedData);
    }
    if header.len() < MIN_HEADER_BYTES_FOR_LENGTH {
        return Err(EmrtdError::MalformedData);
    }

    let total_expected_length =
        decode_outer_total_length(&header).ok_or(EmrtdError::MalformedData)?;
    let mut buffer = header;
    buffer.truncate(total_expected_length);

    if eof && buffer.len() < total_expected_length {
        return Err(EmrtdError::MalformedData);
    }
    Ok(ProbedFile {
        sfi,
        total: total_expected_length,
        prefix: buffer,
    })
}

/// When another probe selected a different file, the first chunk both
/// reselects this SFI and resumes after the retained prefix. ISO/IEC
/// 7816-4 section 11.2.3 permits a one-octet offset in this form.
pub(super) fn finish<T: CardTransport + ?Sized>(
    transport: &mut T,
    file: ProbedFile,
    reselect: bool,
    accept: impl FnMut(usize) -> bool,
) -> Result<Vec<u8>, EmrtdError<T::Error>> {
    finish_with(transport, file, reselect, accept, short_read)
}

pub(super) fn short_read<T: CardTransport + ?Sized>(
    transport: &mut T,
    offset: ReadBinaryOffset,
    remaining: usize,
) -> Result<(usize, TransportOutcome), EmrtdError<T::Error>> {
    let le = u8::try_from(min(usize::from(READ_CHUNK_MAX_LENGTH), remaining))
        .map_err(|_| EmrtdError::MalformedData)?;
    let command = ReadBinary {
        class: ApduClass::Plain,
        offset,
        le,
    }
    .into_apdu();
    let outcome = transport
        .transmit(&command)
        .map_err(EmrtdError::Transport)?;
    Ok((usize::from(le), outcome))
}

/// Keep offset checks, SFI resumption and byte accounting independent
/// of the transport's choice of short or extended commands.
pub(super) fn finish_with<T: CardTransport + ?Sized>(
    transport: &mut T,
    file: ProbedFile,
    mut reselect: bool,
    mut accept: impl FnMut(usize) -> bool,
    mut read: impl FnMut(
        &mut T,
        ReadBinaryOffset,
        usize,
    ) -> Result<(usize, TransportOutcome), EmrtdError<T::Error>>,
) -> Result<Vec<u8>, EmrtdError<T::Error>> {
    let ProbedFile {
        sfi,
        total: total_expected_length,
        prefix: mut buffer,
    } = file;
    while buffer.len() < total_expected_length {
        let remaining = total_expected_length - buffer.len();
        let offset = u16::try_from(buffer.len())
            .ok()
            .and_then(|offset| DirectOffset15::try_new(offset).ok())
            .ok_or(EmrtdError::MalformedData)?;

        let address = if reselect {
            reselect = false;
            ReadBinaryOffset::BySfi {
                sfi,
                offset: u8::try_from(buffer.len()).map_err(|_| EmrtdError::MalformedData)?,
            }
        } else {
            ReadBinaryOffset::Direct(offset)
        };
        let (want, outcome) = read(transport, address, remaining)?;
        let chunk_response = match outcome {
            TransportOutcome::Response(response) => response,
            non_response => return Err(EmrtdError::from(non_response)),
        };

        let sw = chunk_response.status_word();
        if !chunk_response.is_ok() && sw != StatusWord::EndOfFile {
            return Err(EmrtdError::Status {
                operation: "READ BINARY by offset chunk",
                sw,
            });
        }
        if chunk_response.body.is_empty() {
            break;
        }

        if chunk_response.body.len() > want || want > remaining {
            return Err(EmrtdError::MalformedData);
        }
        buffer.extend_from_slice(&chunk_response.body);

        if !accept(chunk_response.body.len()) {
            return Err(EmrtdError::Cancelled);
        }
        if sw == StatusWord::EndOfFile {
            break;
        }
    }

    if buffer.len() != total_expected_length {
        return Err(EmrtdError::MalformedData);
    }

    Ok(buffer)
}

/// Decodes the total length of an outer BER-TLV object -- tag, length
/// octets and content -- from its initial header bytes (X.690 section
/// 8.1).
///
/// `None` when the header is truncated before the length is complete,
/// the long form is indefinite or carries more than two length octets,
/// or the total exceeds [`MAX_EMRTD_FILE_BYTES`].
#[must_use]
pub fn decode_outer_total_length(header: &[u8]) -> Option<usize> {
    let (&first_tag_byte, rest) = header.split_first()?;
    let mut index = 1_usize;
    if first_tag_byte & MULTI_BYTE_TAG_FLAG == MULTI_BYTE_TAG_FLAG {
        let continuation = rest
            .iter()
            .take_while(|byte| **byte & HIGH_BIT_SET_FLAG != 0)
            .count();
        index = index.checked_add(continuation)?.checked_add(1)?;
    }
    let length_first_byte = *header.get(index)?;
    index = index.checked_add(1)?;
    let content_length = if length_first_byte < LONG_FORM_LENGTH_FLAG {
        usize::from(length_first_byte)
    } else {
        let count = usize::from(length_first_byte & LENGTH_COUNT_MASK);
        if count == 0 || count > MAX_LENGTH_OCTETS {
            return None;
        }
        let octets = header.get(index..index.checked_add(count)?)?;
        index = index.checked_add(count)?;
        octets.iter().try_fold(0_usize, |value, &octet| {
            value
                .checked_shl(u8::BITS)
                .and_then(|shifted| shifted.checked_add(usize::from(octet)))
        })?
    };
    let total = index.checked_add(content_length)?;
    (total <= MAX_EMRTD_FILE_BYTES).then_some(total)
}

#[cfg(test)]
mod tests;
