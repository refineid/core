// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local travel images on an extended-capable NFC connection.

use refineid_apdu::iso7816::ExtendedReadBinary;
use refineid_apdu::{CardTransport, StatusWord, TransportOutcome};
use refineid_pace::{OpenedByCan, SmError, SmTransport};

use super::{
    TravelDocument, TravelProgress, TravelSelection, basic_inventory, checked_document, image,
};
use crate::reader::{finish_with, probe, short_read};
use crate::{
    DataGroupNumber, EmrtdError, MrzFormat, ParsedMrz, SFI_EF_DG2, SFI_EF_DG7,
    select_emrtd_application, verify_sod_hashes,
};

/// Bound the time between foreground progress reports during NFC image transfer.
const IMAGE_CHUNK_BYTES: usize = 4096;
/// ISO/IEC 7816-4 section 5.1, maximum short Le.
const SHORT_MAX: usize = 256;

/// Document the holder chose to read locally. The caller establishes the
/// appropriate precondition on the same live NFC channel before the read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForegroundDocument {
    /// A passport scan found no eID application.
    Passport,
    /// The holder opened travel details and the live authentication leaf
    /// matches the selected identity card's fingerprint.
    IdentityCard,
}

impl ForegroundDocument {
    fn permits_images(self, mrz: &ParsedMrz) -> bool {
        let (format, initial) = match self {
            Self::Passport => (MrzFormat::Td3, 'P'),
            Self::IdentityCard => (MrzFormat::Td1, 'I'),
        };
        mrz.issuing_country.as_str() == "FIN"
            && mrz.format() == format
            && mrz.document_type().starts_with(initial)
    }
}

/// Read a local travel document in the foreground.
/// Only call on an extended-capable local NFC connection, guarded for liveness
/// before each exchange. Remote requests use [`super::read_travel_document`].
///
/// The ordinary EF.SOD and DG1 checks precede any optional file selection.
/// Only a Finnish TD3 passport or TD1 identity card matching the chosen
/// workflow qualifies for images. Other documents yield only the basic
/// result. Every retained image must match the same inventory and pass
/// the ICAO record and image wrapper checks. Android separately bounds
/// and decodes each image before display. A failed optional transfer stops
/// further reads and preserves previously verified data only while the
/// foreground scan is live. Discard the channel after this operation.
///
/// Progress starts once the file lengths are known. It counts the retained
/// basic read, the image headers and each subsequent accepted chunk once.
/// The caller's `live` check distinguishes a cancelled scan from a card
/// that left the field during an optional read.
///
/// # Errors
/// Returns an error on cancellation or failure to read or validate the basic
/// document. The caller still checks the document type before publishing it.
pub fn read_foreground_document<T: CardTransport>(
    channel: &mut SmTransport<T, OpenedByCan>,
    expected: ForegroundDocument,
    progress: impl FnMut(TravelProgress) -> bool,
    live: impl Fn() -> bool,
) -> Result<TravelDocument, EmrtdError<SmError<T::Error>>> {
    read(
        IMAGE_CHUNK_BYTES,
        channel,
        expected,
        progress,
        SmTransport::read_binary_extended,
        live,
    )
}

/// Read both images of a local Finnish identity card over a PC/SC channel
/// supporting extended responses. The caller has already checked the chip
/// serial inside this CAN session. One header and one bounded body per image.
/// Unlike a phone scan, the cache must never retain a partial document.
///
/// # Errors
/// Rejects cancellation, missing required images or inconsistent data.
pub fn read_local_identity<T: CardTransport>(
    channel: &mut SmTransport<T, OpenedByCan>,
    live: impl Fn() -> bool,
) -> Result<TravelDocument, EmrtdError<SmError<T::Error>>> {
    let document = read(
        crate::reader::MAX_EMRTD_FILE_BYTES,
        channel,
        ForegroundDocument::IdentityCard,
        |_| true,
        SmTransport::read_binary_extended,
        live,
    )?;
    if document.portrait().is_none()
        || (document.signature_listed() && document.signature().is_none())
    {
        return Err(EmrtdError::MalformedData);
    }
    Ok(document)
}

fn read<T: CardTransport>(
    chunk_limit: usize,
    transport: &mut T,
    expected: ForegroundDocument,
    progress: impl FnMut(TravelProgress) -> bool,
    extended: impl FnMut(&mut T, ExtendedReadBinary) -> Result<TransportOutcome, T::Error>,
    live: impl Fn() -> bool,
) -> Result<TravelDocument, EmrtdError<T::Error>> {
    if !live() {
        return Err(EmrtdError::Cancelled);
    }
    let result = read_current(chunk_limit, transport, expected, progress, extended, &live);
    // A guarded exchange can signal NoCard for either cancellation or field
    // loss. Check the scan owner on every exit, including partial results.
    if !live() {
        return Err(EmrtdError::Cancelled);
    }
    result
}

fn read_current<T: CardTransport>(
    chunk_limit: usize,
    transport: &mut T,
    expected: ForegroundDocument,
    mut progress: impl FnMut(TravelProgress) -> bool,
    mut extended: impl FnMut(&mut T, ExtendedReadBinary) -> Result<TransportOutcome, T::Error>,
    live: &impl Fn() -> bool,
) -> Result<TravelDocument, EmrtdError<T::Error>> {
    select_emrtd_application(transport)?;
    let (sod, header) = basic_inventory(transport, &mut |_| live())?;
    let basic = TravelSelection {
        portrait: false,
        signature: false,
    };
    let (mut document, lds) = checked_document(transport, basic, &sod, Some(header), |_| live())?;
    let mut counts = TravelProgress {
        accepted: document.verified_bytes(),
        total: document.verified_bytes(),
    };
    let mut files = Vec::new();
    if expected.permits_images(document.mrz()) {
        // Probe the portrait last so its large reads resume by direct
        // offset. The signature resumes once by SFI after the portrait.
        for (group, sfi) in [
            (DataGroupNumber::Dg7, SFI_EF_DG7),
            (DataGroupNumber::Dg2, SFI_EF_DG2),
        ] {
            if !lds.data_group_hashes.iter().any(|(dg, _)| *dg == group) {
                continue;
            }
            if !live() {
                return Err(EmrtdError::Cancelled);
            }
            let Ok(file) = probe(transport, sfi) else {
                return Ok(document);
            };
            // The common probe accepts EOF only for a complete file. No
            // valid image group fits in the header, so stop in that case too.
            if file.prefix.len() == file.total {
                return Ok(document);
            }
            counts.accepted += file.prefix.len();
            counts.total += file.total;
            files.push((group, file));
        }
    }
    if !live() || !progress(counts) {
        return Err(EmrtdError::Cancelled);
    }
    let mut extended_available = true;
    for (index, (group, file)) in files.into_iter().rev().enumerate() {
        let result = finish_with(
            transport,
            file,
            index != 0,
            |added| {
                counts.accepted += added;
                live() && progress(counts)
            },
            |transport, address, remaining| {
                if !live() {
                    return Err(EmrtdError::Cancelled);
                }
                let (want, outcome) = if remaining <= SHORT_MAX || !extended_available {
                    short_read(transport, address, remaining)?
                } else {
                    let want = remaining.min(chunk_limit);
                    let length = u16::try_from(want).map_err(|_| EmrtdError::MalformedData)?;
                    let command = ExtendedReadBinary::new(address, length)
                        .ok_or(EmrtdError::MalformedData)?;
                    let outcome = extended(transport, command).map_err(EmrtdError::Transport)?;
                    // Only a protected length rejection leaves a usable channel.
                    // Never replay PACE, retry a transport error or ignore a bad MAC.
                    if chunk_limit == crate::reader::MAX_EMRTD_FILE_BYTES
                        && matches!(&outcome, TransportOutcome::Response(reply) if reply.status_word()==StatusWord::WrongLength)
                    {
                        extended_available = false;
                        short_read(transport, address, remaining)?
                    } else {
                        (want, outcome)
                    }
                };
                if let TransportOutcome::Response(reply) = &outcome {
                    if !reply.is_ok() {
                        return Err(EmrtdError::Status {
                            operation: "READ BINARY travel image",
                            sw: reply.status_word(),
                        });
                    }
                    if reply.body.len() != want {
                        return Err(EmrtdError::MalformedData);
                    }
                }
                Ok((want, outcome))
            },
        );
        let bytes = match result {
            Ok(bytes) => bytes,
            Err(EmrtdError::Cancelled) => return Err(EmrtdError::Cancelled),
            Err(_) => break,
        };
        let verified = verify_sod_hashes(&lds, &[(group, bytes.as_slice())]);
        if !verified.all_read_matched() || verified.matched_count() != 1 {
            continue;
        }
        let (target, parsed) = match group {
            DataGroupNumber::Dg2 => (&mut document.portrait, image::portrait(&bytes)),
            DataGroupNumber::Dg7 => (&mut document.signature, image::signature(&bytes)),
            _ => continue,
        };
        if let Some(valid) = parsed {
            *target = Some(valid);
            document.verified_bytes += bytes.len();
        }
    }
    Ok(document)
}

#[cfg(test)]
mod tests;
