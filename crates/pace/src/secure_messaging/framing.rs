// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO 7816-4 secure-messaging wire constants, padding, APDU decoding,
//! and READ BINARY fragmentation.

use refineid_apdu::iso7816::ReadBinary;

use crate::crypto::symmetric::AES_BLOCK;

use super::error::SmError;

/// Cryptogram object tag: the encrypted, padded command or response
/// body. The first value byte is the padding-content indicator.
pub(crate) const TAG_CRYPTOGRAM: u8 = 0x87;
/// Cryptogram object tag for odd instructions (ISO 7816-4:2020 section 6.2.3.1):
/// ciphertext directly without padding-content indicator.
pub(crate) const TAG_CRYPTOGRAM_ODD: u8 = 0x85;
/// Bit indicating an odd instruction code in ISO/IEC 7816-4 (least significant bit of INS).
pub(super) const INS_ODD_MASK: u8 = 0x01;
/// Protected expected-length object tag.
pub(crate) const TAG_PROTECTED_LE: u8 = 0x97;
/// Protected status-word object tag.
pub(crate) const TAG_PROTECTED_STATUS: u8 = 0x99;
/// Message-authentication object tag.
pub(crate) const TAG_MAC: u8 = 0x8E;

/// Padding-content indicator for ISO 7816-4 padding.
pub(crate) const PADDING_INDICATOR: u8 = 0x01;
/// ISO 7816-4 padding marker byte.
pub(super) const PAD_MARKER: u8 = 0x80;
/// ISO 7816-4 padding filler byte.
const PAD_FILLER: u8 = 0x00;

/// Expected-length byte requesting every available response byte.
pub(super) const SM_LE_ANY: u8 = 0x00;

/// Largest protected READ BINARY length for one short-form exchange.
/// A wrapped response carries the cryptogram object, the
/// two-byte protected status, and the eight-byte authentication tag,
/// so a 224-byte span wraps to 258 response bytes: more than one
/// short-APDU response holds. The card answers 61F2 and the recovered
/// span fails framing, observed on production hardware. At 223 bytes
/// the wrapped response is 242 bytes, inside both the 256-byte
/// short-APDU response and the smallest CCID payload ceilings, so
/// every span completes in one staging exchange plus one GET RESPONSE.
/// Plain transports are unaffected and keep their own chunk sizes;
/// only the wrapped command fragments here.
pub(super) const SM_READ_BINARY_MAX_LE: u8 = 0xDF;
/// READ BINARY lengths are case-2 commands: the four header bytes
/// plus the Le byte.
pub(super) const CASE2_COMMAND_LEN: usize = 5;
/// Class index in a raw command. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const CLA_INDEX: usize = 0;
/// Instruction index in a raw command. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const INS_INDEX: usize = 1;
/// P1 index in a raw command. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P1_INDEX: usize = 2;
/// P2 index in a raw command. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P2_INDEX: usize = 3;
/// Le index in a case-2 command.
const LE_INDEX: usize = 4;
/// P1 flag selecting the short-file-identifier offset form (ISO/IEC 7816-4
/// section 11.2.3). Bits 4..0 hold the 5-bit SFI and P2 holds the 8-bit offset.
const P1_SFI_FORM_FLAG: u8 = 0x80;
/// Short-form Le byte meaning "all", 256 bytes (ISO/IEC 7816-4 section 5.1).
pub(super) const LE_ALL_BYTES: usize = 256;
/// Largest direct-form offset: fifteen bits (ISO/IEC 7816-4 section 11.2.3).
const DIRECT_OFFSET_MAX: u16 = 0x7FFF;
/// Largest SFI-form offset: eight bits in P2 (ISO/IEC 7816-4 section 11.2.3).
const SFI_P2_OFFSET_MAX: u16 = u8::MAX as u16;

/// The command-header length in bytes.
pub(crate) const HEADER_LEN: usize = 4;
/// Length of a protected status word, in bytes.
pub(super) const STATUS_LEN: usize = 2;
/// Length of the truncated message-authentication tag, in bytes.
pub(super) const MAC_LEN: usize = 8;

/// Two case-2 wire reads covering one overlong READ BINARY span.
pub(super) type FragmentPair = ([u8; CASE2_COMMAND_LEN], [u8; CASE2_COMMAND_LEN]);

/// Split a case-2 READ BINARY whose Le exceeds
/// [`SM_READ_BINARY_MAX_LE`] into two wire reads covering the same
/// span: a full first fragment plus the remainder. Every other
/// command transmits as one exchange. An Le of zero reads all 256
/// short-form bytes as a full fragment plus a 33-byte remainder.
pub(super) fn split_protected_read<E>(command: &[u8]) -> Result<Option<FragmentPair>, SmError<E>> {
    if command.len() != CASE2_COMMAND_LEN || command[INS_INDEX] != ReadBinary::INS {
        return Ok(None);
    }
    let le = command[LE_INDEX];
    let total = if le == SM_LE_ANY {
        LE_ALL_BYTES
    } else {
        usize::from(le)
    };
    let first_len = usize::from(SM_READ_BINARY_MAX_LE);
    if total <= first_len {
        return Ok(None);
    }
    let p1 = command[P1_INDEX];
    let p2 = command[P2_INDEX];
    let is_sfi_form = p1 & P1_SFI_FORM_FLAG != 0;
    let offset = if is_sfi_form {
        u16::from(p2)
    } else {
        u16::from_be_bytes([p1, p2])
    };
    let ceiling = if is_sfi_form {
        SFI_P2_OFFSET_MAX
    } else {
        DIRECT_OFFSET_MAX
    };
    let second_offset = offset
        .checked_add(u16::from(SM_READ_BINARY_MAX_LE))
        .filter(|advanced| *advanced <= ceiling)
        .ok_or(SmError::Malformed("fragmented read offset out of form"))?;
    let second_le =
        u8::try_from(total - first_len).map_err(|_| SmError::Malformed("fragment too long"))?;
    let (second_p1, second_p2) = if is_sfi_form {
        let next_p2 = u8::try_from(second_offset)
            .map_err(|_| SmError::Malformed("fragmented read offset out of form"))?;
        (p1, next_p2)
    } else {
        let [next_p1, next_p2] = second_offset.to_be_bytes();
        (next_p1, next_p2)
    };
    let class = command[CLA_INDEX];
    Ok(Some((
        [class, ReadBinary::INS, p1, p2, SM_READ_BINARY_MAX_LE],
        [class, ReadBinary::INS, second_p1, second_p2, second_le],
    )))
}

/// ISO 7816-4 padding: append the marker, then filler to the next block
/// boundary. Padding is never empty.
pub(crate) fn iso7816_4_pad(data: &[u8]) -> Vec<u8> {
    let full_blocks = data.len().div_euclid(AES_BLOCK);
    let capacity = full_blocks.saturating_add(1).saturating_mul(AES_BLOCK);
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(data);
    out.push(PAD_MARKER);
    while !out.len().is_multiple_of(AES_BLOCK) {
        out.push(PAD_FILLER);
    }
    out
}

/// Inverse of [`iso7816_4_pad`]: strip trailing [`PAD_FILLER`] octets
/// and the mandatory [`PAD_MARKER`], borrowing directly from `data` so
/// decrypted plaintext stays in a single zeroizing buffer. Returns
/// `None` on empty input, non-block length, missing marker, or padding
/// exceeding one cipher block.
pub(crate) fn iso7816_4_unpad(data: &[u8]) -> Option<&[u8]> {
    if data.is_empty() || !data.len().is_multiple_of(AES_BLOCK) {
        return None;
    }
    let trailing_filler = data
        .iter()
        .rev()
        .take_while(|&&byte| byte == PAD_FILLER)
        .count();
    let pad_len = trailing_filler.checked_add(1)?;
    if pad_len > AES_BLOCK {
        return None;
    }
    let marker_pos = data.len().checked_sub(pad_len)?;
    if data.get(marker_pos) != Some(&PAD_MARKER) {
        return None;
    }
    data.get(..marker_pos)
}

/// Decode a short-form APDU into its data field and optional
/// expected-length byte. `None` when the length does not match a
/// short-form case.
pub(super) fn decode_short_apdu(apdu: &[u8]) -> Option<(&[u8], Option<u8>)> {
    let case_1_len = HEADER_LEN;
    let case_2_len = HEADER_LEN + 1;
    if apdu.len() == case_1_len {
        return Some((&[], None));
    }
    if apdu.len() == case_2_len {
        return apdu.get(HEADER_LEN).map(|&le| (&[][..], Some(le)));
    }
    let lc = usize::from(*apdu.get(HEADER_LEN)?);
    let body_start = HEADER_LEN + 1;
    let body_end = body_start.checked_add(lc)?;
    let data = apdu.get(body_start..body_end)?;
    if apdu.len() == body_end {
        Some((data, None))
    } else if apdu.len() == body_end.checked_add(1)? {
        let le = *apdu.get(body_end)?;
        Some((data, Some(le)))
    } else {
        None
    }
}
