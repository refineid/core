// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Chunked READ BINARY loops, DER length framing, and EOF binary search.

use refineid_apdu::iso7816::{DirectOffset15, ReadBinary, ReadBinaryOffset};
use refineid_apdu::{ApduClass, CardTransport, ResponseApdu, StatusWord};

use crate::directory::{FileContent, FileEnd};

use super::types::{MAX_OBJECT_BYTES, Pkcs15Error, exchange};

/// Bytes requested per READ BINARY. Short-APDU responses top out at
/// 256 bytes and CCID readers move at most their declared message
/// length, so 223 leaves headroom for status words and transport
/// framing on every reader while nearly halving round trips against
/// the 128-byte FINEID published examples. The same ceiling keeps a
/// secure-messaging span inside one short-APDU response, so protected
/// reads never fragment. Cards that honor less answer short reads or
/// wrong-Le, which the read loops and the transport already absorb.
const READ_CHUNK: u8 = 0xDF;
/// `Le = 0` asks for the full 256-byte short-response window; some cards
/// answer a shorter request over a small EF with end-of-file and no data.
const READ_LE_256: u8 = 0x00;
/// Single-octet READ BINARY probe used at [`MAX_OBJECT_BYTES`] to
/// distinguish an exact-cap file from an incomplete read.
const ONE_BYTE_EOF_PROBE: u8 = 1;
/// Minimum short-APDU READ BINARY length probed during EOF binary search.
const MIN_EXACT_READ_LEN: u8 = 1;
/// Maximum short-APDU READ BINARY length strictly below `Le=00` (256 bytes).
const MAX_EXACT_READ_LEN: u8 = u8::MAX;
/// Divisor for binary-search midpoint calculation.
const BINARY_SEARCH_DIVISOR: u8 = 2;

/// One chunk read together with whether the EOF binary search inferred
/// end-of-file after a short `9000` response was not directly emitted by
/// the card.
struct ReadChunk {
    response: ResponseApdu,
    inferred_eof: bool,
}

/// The DER length field was malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MalformedDerLength;

/// Total encoded length of the single-byte-tag DER object at the start
/// of `prefix`, once its complete length field is present. `Ok(None)`
/// means the header is not complete yet.
fn der_object_total_length(prefix: &[u8]) -> Result<Option<usize>, MalformedDerLength> {
    /// Tag byte plus the first length octet.
    const TAG_AND_FIRST_LENGTH_OCTET: usize = 2;
    /// Long-form length octets supported here, matching the bounded
    /// subset FINEID objects use.
    const MAXIMUM_LENGTH_OCTETS: usize = 2;
    /// Bit distinguishing the long form in the first length octet.
    const LONG_FORM_MASK: u8 = 0x80;
    /// Low bits of the first length octet carrying the octet count.
    const LENGTH_COUNT_MASK: u8 = 0x7F;

    if prefix.len() < TAG_AND_FIRST_LENGTH_OCTET {
        return Ok(None);
    }
    let first = prefix[1];
    if first & LONG_FORM_MASK == 0 {
        return TAG_AND_FIRST_LENGTH_OCTET
            .checked_add(usize::from(first))
            .map(Some)
            .ok_or(MalformedDerLength);
    }

    let octet_count = usize::from(first & LENGTH_COUNT_MASK);
    if octet_count == 0 || octet_count > MAXIMUM_LENGTH_OCTETS {
        return Err(MalformedDerLength);
    }
    let header_len = TAG_AND_FIRST_LENGTH_OCTET
        .checked_add(octet_count)
        .ok_or(MalformedDerLength)?;
    if prefix.len() < header_len {
        return Ok(None);
    }

    let mut content_len = 0_usize;
    for byte in &prefix[TAG_AND_FIRST_LENGTH_OCTET..header_len] {
        content_len = content_len
            .checked_shl(u8::BITS)
            .and_then(|length| length.checked_add(usize::from(*byte)))
            .ok_or(MalformedDerLength)?;
    }
    header_len
        .checked_add(content_len)
        .map(Some)
        .ok_or(MalformedDerLength)
}

/// READ BINARY the currently selected EF in chunks until the end
/// marker, a short read, or the cap.
pub(super) fn read_binary_to_end<T: CardTransport + ?Sized>(
    transport: &mut T,
    expected_size: Option<usize>,
) -> Result<Vec<u8>, Pkcs15Error<T::Error>> {
    let cap = expected_size
        .unwrap_or(MAX_OBJECT_BYTES)
        .min(MAX_OBJECT_BYTES);
    let mut collected = Vec::with_capacity(cap);
    let mut offset: usize = 0;
    while offset < cap {
        let remaining = cap.checked_sub(offset).ok_or(Pkcs15Error::TooLarge)?;
        let want_usize = remaining.min(usize::from(READ_CHUNK));
        let want = u8::try_from(want_usize).map_err(|_| Pkcs15Error::TooLarge)?;
        let chunk = read_chunk_with_eof_retry(transport, offset, want)?;
        let end_of_file = matches!(chunk.response.status_word(), StatusWord::EndOfFile);
        if matches!(
            chunk.response.status_word(),
            StatusWord::WrongParametersP1P2
        ) && chunk.response.body.is_empty()
            && offset > 0
        {
            break;
        }
        if !chunk.response.is_ok() && !end_of_file {
            return Err(Pkcs15Error::Status(chunk.response.status_word()));
        }
        let body_len = chunk.response.body.len();
        if body_len == 0 {
            break;
        }
        let take = body_len.min(remaining);
        collected.extend_from_slice(&chunk.response.body[..take]);
        if collected.len() >= cap || end_of_file {
            break;
        }
        offset = offset.checked_add(take).ok_or(Pkcs15Error::TooLarge)?;
    }
    if collected.is_empty() {
        return Err(Pkcs15Error::Empty);
    }
    if collected.len() > MAX_OBJECT_BYTES {
        return Err(Pkcs15Error::TooLarge);
    }
    Ok(collected)
}

/// Transfer counts for a single bounded DER certificate file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CertificateProgress {
    accepted: usize,
    total: usize,
}

impl CertificateProgress {
    /// Bytes retained so far, excluding file padding.
    #[must_use]
    pub const fn accepted(self) -> usize {
        self.accepted
    }

    /// Encoded length of the complete DER object, including its header.
    #[must_use]
    pub const fn total(self) -> usize {
        self.total
    }
}

/// Read exactly one DER object from the currently selected EF.
///
/// The first chunk supplies the DER header; once the declared total
/// length is known, the final read requests exactly the remaining
/// bytes. This avoids both trailing EF padding and cards that reject an
/// overlong final read instead of returning a partial body.
///
/// A chunk may also carry more bytes than requested: the T=0 layer
/// answers a 61xx status by fetching the card's pending count, which
/// under secure messaging accounts the protected framing and can exceed
/// the requested length. The loop advances by the actual body length
/// and truncates at the declared DER total, so the surplus is consumed,
/// never skipped or re-read.
pub(super) fn read_binary_der_object<T: CardTransport + ?Sized>(
    transport: &mut T,
    what: &'static str,
    mut progress: impl FnMut(CertificateProgress),
) -> Result<Vec<u8>, Pkcs15Error<T::Error>> {
    let mut collected: Vec<u8> = Vec::new();
    let mut total_length: Option<usize> = None;

    loop {
        let cap = total_length.unwrap_or(MAX_OBJECT_BYTES);
        if collected.len() >= cap {
            collected.truncate(cap);
            return Ok(collected);
        }

        let remaining = cap
            .checked_sub(collected.len())
            .ok_or(Pkcs15Error::TooLarge)?;
        let want_usize = remaining.min(usize::from(READ_CHUNK));
        let want = u8::try_from(want_usize).map_err(|_| Pkcs15Error::TooLarge)?;
        let chunk = read_chunk_with_eof_retry(transport, collected.len(), want)?;
        let end_of_file = matches!(chunk.response.status_word(), StatusWord::EndOfFile);
        if !chunk.response.is_ok() && !end_of_file {
            return Err(Pkcs15Error::Status(chunk.response.status_word()));
        }
        if chunk.response.body.is_empty() {
            return if collected.is_empty() {
                Err(Pkcs15Error::Empty)
            } else {
                Err(Pkcs15Error::InvalidData(what))
            };
        }

        let take = chunk.response.body.len().min(remaining);
        collected.extend_from_slice(&chunk.response.body[..take]);

        if total_length.is_none() {
            let parsed = der_object_total_length(&collected)
                .map_err(|MalformedDerLength| Pkcs15Error::InvalidData(what))?;
            if let Some(total) = parsed {
                if total > MAX_OBJECT_BYTES {
                    return Err(Pkcs15Error::TooLarge);
                }
                total_length = Some(total);
            }
        }

        if let Some(total) = total_length {
            collected.truncate(total);
            progress(CertificateProgress {
                accepted: collected.len(),
                total,
            });
            if collected.len() == total {
                return Ok(collected);
            }
        }

        if end_of_file {
            return Err(Pkcs15Error::InvalidData(what));
        }
    }
}

/// READ BINARY the currently selected EF until the card confirms end
/// of file or [`MAX_OBJECT_BYTES`] is reached.
pub(super) fn read_binary_confirmed<T: CardTransport + ?Sized>(
    transport: &mut T,
) -> Result<FileContent, Pkcs15Error<T::Error>> {
    let mut collected = Vec::new();
    while collected.len() < MAX_OBJECT_BYTES {
        let remaining = MAX_OBJECT_BYTES
            .checked_sub(collected.len())
            .ok_or(Pkcs15Error::TooLarge)?;
        let want_usize = remaining.min(usize::from(READ_CHUNK));
        let want = u8::try_from(want_usize).map_err(|_| Pkcs15Error::TooLarge)?;
        let chunk = read_chunk_with_eof_retry(transport, collected.len(), want)?;
        let status = if chunk.inferred_eof {
            StatusWord::EndOfFile
        } else {
            chunk.response.status_word()
        };
        match status {
            StatusWord::EndOfFile => {
                if collected.len().saturating_add(chunk.response.body.len()) > MAX_OBJECT_BYTES {
                    let take = MAX_OBJECT_BYTES.saturating_sub(collected.len());
                    collected.extend_from_slice(&chunk.response.body[..take]);
                    return Ok(FileContent::from_read(collected, FileEnd::Incomplete));
                }
                collected.extend_from_slice(&chunk.response.body);
                if chunk.inferred_eof {
                    // A binary-search hit infers EOF from larger reads failing;
                    // confirm at the next offset before certifying completeness.
                    let probe = read_chunk(transport, collected.len(), ONE_BYTE_EOF_PROBE)?;
                    return match probe.status_word() {
                        StatusWord::EndOfFile
                        | StatusWord::WrongParametersP1P2
                        | StatusWord::Success
                            if probe.body.is_empty() =>
                        {
                            Ok(FileContent::from_read(collected, FileEnd::Confirmed))
                        }
                        StatusWord::EndOfFile | StatusWord::Success => {
                            Ok(FileContent::from_read(collected, FileEnd::Incomplete))
                        }
                        other => Err(Pkcs15Error::Status(other)),
                    };
                }
                return Ok(FileContent::from_read(collected, FileEnd::Confirmed));
            }
            StatusWord::WrongParametersP1P2 if chunk.response.body.is_empty() => {
                return Ok(FileContent::from_read(collected, FileEnd::Confirmed));
            }
            StatusWord::Success => {
                if chunk.response.body.is_empty() {
                    return Ok(FileContent::from_read(collected, FileEnd::Confirmed));
                }
                if collected.len().saturating_add(chunk.response.body.len()) > MAX_OBJECT_BYTES {
                    let take = MAX_OBJECT_BYTES.saturating_sub(collected.len());
                    collected.extend_from_slice(&chunk.response.body[..take]);
                    return Ok(FileContent::from_read(collected, FileEnd::Incomplete));
                }
                collected.extend_from_slice(&chunk.response.body);
            }
            other => return Err(Pkcs15Error::Status(other)),
        }
    }
    let probe = read_chunk(transport, MAX_OBJECT_BYTES, ONE_BYTE_EOF_PROBE)?;
    match probe.status_word() {
        StatusWord::WrongParametersP1P2 if probe.body.is_empty() => {
            Ok(FileContent::from_read(collected, FileEnd::Confirmed))
        }
        StatusWord::EndOfFile | StatusWord::Success if probe.body.is_empty() => {
            Ok(FileContent::from_read(collected, FileEnd::Confirmed))
        }
        StatusWord::EndOfFile | StatusWord::Success => {
            Ok(FileContent::from_read(collected, FileEnd::Incomplete))
        }
        other => Err(Pkcs15Error::Status(other)),
    }
}

/// One bounded TokenInfo read. A refusal or a partial serial is terminal.
pub(super) fn token_serial<T: CardTransport + ?Sized>(
    transport: &mut T,
) -> Result<crate::TokenSerial, Pkcs15Error<T::Error>> {
    let response = read_chunk(transport, 0, crate::TokenSerial::WINDOW)?;
    crate::TokenSerial::from_reply(response)
}

/// Issue one READ BINARY at `offset` for `want` bytes.
///
/// If the card answers a specific-length request (`want != 00`) with
/// [`StatusWord::EndOfFile`] and no body -- as observed on 2025
/// Estonian eID cards whenever fewer than `want` bytes remain at any
/// offset -- retry once at the same offset with [`READ_LE_256`], the
/// full short-response window.
///
/// Over PACE secure messaging (`CLA=0C`), Thales MultiApp v5.1 (EstEID
/// 2025) also answers `Le=00` (`DO'97' = 00`, 256 bytes) with empty
/// `6282` whenever fewer than 256 bytes remain. When both probes return
/// empty `6282`, binary-search the exact remaining length in
/// `1..upper_bound` (at most 8 short reads) and return the final bytes
/// with `6282` when exact EOF is confirmed.
fn read_chunk_with_eof_retry<T: CardTransport + ?Sized>(
    transport: &mut T,
    offset: usize,
    want: u8,
) -> Result<ReadChunk, Pkcs15Error<T::Error>> {
    let response = read_chunk(transport, offset, want)?;
    if !(response.body.is_empty() && matches!(response.status_word(), StatusWord::EndOfFile)) {
        return Ok(ReadChunk {
            response,
            inferred_eof: false,
        });
    }
    if want != READ_LE_256 {
        let retry = read_chunk(transport, offset, READ_LE_256)?;
        if !(retry.body.is_empty() && matches!(retry.status_word(), StatusWord::EndOfFile)) {
            return Ok(ReadChunk {
                response: retry,
                inferred_eof: false,
            });
        }
    }
    let upper_bound = if want == READ_LE_256 {
        MAX_EXACT_READ_LEN
    } else if want <= MIN_EXACT_READ_LEN {
        return Ok(ReadChunk {
            response,
            inferred_eof: false,
        });
    } else {
        want - 1
    };
    read_exact_remaining_by_binary_search(transport, offset, upper_bound, response)
}

/// Binary-search the exact remaining length at `offset` in `1..=upper_bound`
/// after both `want` and `Le=00` returned empty `6282`.
fn read_exact_remaining_by_binary_search<T: CardTransport + ?Sized>(
    transport: &mut T,
    offset: usize,
    upper_bound: u8,
    empty_eof: ResponseApdu,
) -> Result<ReadChunk, Pkcs15Error<T::Error>> {
    let mut lo = MIN_EXACT_READ_LEN;
    let mut hi = upper_bound;
    let mut best: Option<(u8, ResponseApdu, bool)> = None;
    let mut saw_eof_above_best = false;

    while lo <= hi {
        let mid = lo + (hi - lo) / BINARY_SEARCH_DIVISOR;
        let probe = read_chunk(transport, offset, mid)?;
        match probe.status_word() {
            StatusWord::Success => {
                if probe.body.is_empty() {
                    if let Some((_, found, _)) = best {
                        return Ok(ReadChunk {
                            response: found,
                            inferred_eof: false,
                        });
                    }
                    return Ok(ReadChunk {
                        response: probe,
                        inferred_eof: false,
                    });
                }
                let got_short = probe.body.len() < usize::from(mid);
                best = Some((mid, probe, got_short));
                if got_short || mid == hi {
                    break;
                }
                lo = mid + 1;
            }
            StatusWord::EndOfFile if probe.body.is_empty() => {
                saw_eof_above_best = true;
                if mid <= MIN_EXACT_READ_LEN {
                    break;
                }
                hi = mid - 1;
            }
            _ => {
                return Ok(ReadChunk {
                    response: probe,
                    inferred_eof: false,
                });
            }
        }
    }

    match best {
        Some((best_mid, found, got_short)) => Ok(ReadChunk {
            response: found,
            inferred_eof: !got_short && (saw_eof_above_best || best_mid == upper_bound),
        }),
        None => Ok(ReadChunk {
            response: empty_eof,
            inferred_eof: false,
        }),
    }
}

/// Issue one READ BINARY at `offset` for `want` bytes.
fn read_chunk<T: CardTransport + ?Sized>(
    transport: &mut T,
    offset: usize,
    want: u8,
) -> Result<ResponseApdu, Pkcs15Error<T::Error>> {
    let offset_wire = u16::try_from(offset).map_err(|_| Pkcs15Error::TooLarge)?;
    let direct = DirectOffset15::try_new(offset_wire).map_err(|_| Pkcs15Error::TooLarge)?;
    let command = ReadBinary {
        class: ApduClass::Plain,
        offset: ReadBinaryOffset::Direct(direct),
        le: want,
    }
    .into_apdu();
    exchange(transport, &command)
}
