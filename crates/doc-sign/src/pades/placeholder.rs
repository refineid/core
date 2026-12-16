// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signature metadata, reserved `/Contents` placeholder, and `/ByteRange` patching.

use crate::cades::DigestAlgorithm;

use super::appearance::VisibleSignature;
use super::error::PdfError;

/// Default space reserved for the signature, in bytes.
///
/// A `CAdES` `SignedData` carrying an RSA-3072 signature and a `FINEID`
/// certificate chain lands near 6 KiB. The rest is headroom for
/// timestamp tokens, which a B-T upgrade adds without the file being
/// re-signed from scratch -- and there is room for several, because
/// several is what a signature that wants to outlive one authority's
/// standing asks for.
///
/// 16 KiB was the figure while a signature carried one token. Measured
/// 2026-08-03, a signature over four qualified timestamps with
/// long-term validation material needed 23 500 bytes, so 16 KiB failed
/// at the last step of signing -- after the card operation, after every
/// round trip. A fifth token puts it near 29 KiB. 48 KiB leaves room
/// for a sixth and for an authority whose chain is larger than the ones
/// measured.
///
/// The cost is padding: the hole is written as hex, so this is 96 KiB
/// in the file whether or not it is used. A caller who knows it wants
/// no timestamps can pass less -- [`prepare`](super::prepare) takes the capacity, and
/// this is only the default. Sizing it from the number of authorities
/// requested would be better than either, and wants the count plumbed
/// down to here.
pub const DEFAULT_SIGNATURE_CAPACITY: usize = 49_152;

/// Width of each `/ByteRange` number, in decimal digits.
///
/// Fixed so the array can be patched without moving anything after it.
/// Ten digits addresses just under 10 GB, past any PDF that exists.
pub(super) const BYTE_RANGE_DIGITS: usize = 10;

/// What to record about the signature in the document.
#[derive(Debug, Clone, Default)]
pub struct SignatureMetadata {
    /// `/Reason`, why the document was signed.
    pub reason: Option<String>,
    /// `/Location`, where it was signed.
    pub location: Option<String>,
    /// `/ContactInfo`, how to reach the signer.
    pub contact: Option<String>,
    /// `/Name`, the signer as displayed. Readers prefer the
    /// certificate's subject when this is absent, which is usually
    /// better than a self-asserted string.
    pub name: Option<String>,
    /// `/M`, the claimed signing time as a PDF date string.
    pub signing_time: Option<String>,
    /// Visible widget appearance authenticated by this signature.
    ///
    /// `None` retains the standard invisible signature field.
    pub visible_signature: Option<VisibleSignature>,
}

/// A PDF with the signature update written and the hole still empty.
#[derive(Debug, Clone)]
pub struct Placeholder {
    /// Whole document, placeholders patched, signature hole zeroed.
    pub(super) document: Vec<u8>,
    /// `[start1, len1, start2, len2]`, as written into `/ByteRange`.
    pub(super) byte_range: [usize; 4],
    /// Offset of the `<` that opens `/Contents`.
    pub(super) contents_open: usize,
    /// Signature capacity in bytes (half the hex characters).
    capacity: usize,
}

impl Placeholder {
    /// The octets the signature is computed over.
    ///
    /// The two `/ByteRange` spans concatenated, in order -- everything
    /// except the signature's own hex string. This is what gets hashed
    /// and becomes the `CAdES` `message-digest`.
    #[must_use]
    pub fn signed_octets(&self) -> Vec<u8> {
        let [start1, len1, start2, len2] = self.byte_range;
        let mut out = Vec::with_capacity(len1.saturating_add(len2));
        if let Some(span1) = self.document.get(start1..start1.saturating_add(len1)) {
            out.extend_from_slice(span1);
        }
        if let Some(span2) = self.document.get(start2..start2.saturating_add(len2)) {
            out.extend_from_slice(span2);
        }
        out
    }

    /// Digest of [`Self::signed_octets`] under `algorithm`.
    #[must_use]
    pub fn digest(&self, algorithm: DigestAlgorithm) -> Vec<u8> {
        algorithm.digest(&self.signed_octets())
    }

    /// The placeholder with the last occurrence of `old`, the one in
    /// the dictionary this placeholder adds, replaced by `new` of the
    /// same length, so every offset stays true: a test writes a
    /// dictionary entry the writer does not.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn respelled(mut self, old: &[u8], new: &[u8]) -> Self {
        assert_eq!(old.len(), new.len(), "a respelling keeps every offset");
        let at = self
            .document
            .windows(old.len())
            .rposition(|window| window == old)
            .expect("the placeholder carries the text");
        self.document
            .get_mut(at..at.saturating_add(old.len()))
            .expect("in range")
            .copy_from_slice(new);
        self
    }

    /// Splice the CMS into the reserved hole.
    ///
    /// Nothing moves: the DER is hex-encoded into the placeholder and
    /// the remaining space stays as zero padding, which is what the
    /// reserved length is for. Every offset written earlier stays true.
    ///
    /// # Errors
    /// [`PdfError::SignatureTooLarge`] if the CMS exceeds the capacity
    /// reserved by [`prepare`](super::prepare). Raise the capacity and prepare again --
    /// the signature cannot be trimmed to fit.
    pub fn finish(mut self, cms_der: &[u8]) -> Result<Vec<u8>, PdfError> {
        if cms_der.len() > self.capacity {
            return Err(PdfError::SignatureTooLarge {
                needed: u32::try_from(cms_der.len()).unwrap_or(u32::MAX),
                capacity: u32::try_from(self.capacity).unwrap_or(u32::MAX),
            });
        }
        // The hex field starts one byte past the opening '<'.
        let mut cursor = self.contents_open.saturating_add(1);
        for byte in cms_der {
            let (high, low) = hex_pair(*byte);
            let high_slot = self.document.get_mut(cursor).ok_or(PdfError::Corrupt)?;
            *high_slot = high;
            let low_slot = self
                .document
                .get_mut(cursor.saturating_add(1))
                .ok_or(PdfError::Corrupt)?;
            *low_slot = low;
            cursor = cursor.saturating_add(2);
        }
        Ok(self.document)
    }
}

/// Uppercase hex digits of one byte.
fn hex_pair(byte: u8) -> (u8, u8) {
    /// Digits used for the hex string.
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    /// Bits in a hex digit.
    const NIBBLE: usize = 4;
    /// Mask for the low nibble.
    const LOW_MASK: usize = 0x0F;
    let value = usize::from(byte);
    (DIGITS[value >> NIBBLE], DIGITS[value & LOW_MASK])
}

/// Patch `/ByteRange` now that every offset is final, and hand back the
/// placeholder.
///
/// The two spans can only be written once the whole update is in place,
/// because the second runs to the end of the file.
pub(super) fn finish_placeholder(
    mut out: Vec<u8>,
    byte_range_at: usize,
    contents_open: usize,
    capacity: usize,
) -> Placeholder {
    let contents_close = contents_open
        .saturating_add(1)
        .saturating_add(capacity.saturating_mul(2));
    let start2 = contents_close.saturating_add(1);
    let byte_range = [
        0_usize,
        contents_open,
        start2,
        out.len().saturating_sub(start2),
    ];
    write_byte_range(&mut out, byte_range_at, byte_range);
    debug_assert_eq!(out[contents_open], b'<');
    debug_assert_eq!(out[contents_close], b'>');
    Placeholder {
        document: out,
        byte_range,
        contents_open,
        capacity,
    }
}

/// Write the four `/ByteRange` values into their reserved fields.
///
/// Each is right-aligned in [`BYTE_RANGE_DIGITS`] characters and
/// preceded by the space written during reservation, so the array's
/// length is identical before and after.
fn write_byte_range(document: &mut [u8], at: usize, values: [usize; 4]) {
    /// One space plus the digits, per field.
    const FIELD_STRIDE: usize = BYTE_RANGE_DIGITS + 1;
    for (index, value) in values.iter().enumerate() {
        let text = format!("{value:>BYTE_RANGE_DIGITS$}");
        let start = at
            .saturating_add(index.saturating_mul(FIELD_STRIDE))
            .saturating_add(1);
        let end = start.saturating_add(BYTE_RANGE_DIGITS);
        if let Some(slot) = document.get_mut(start..end) {
            slot.copy_from_slice(text.as_bytes());
        }
    }
}
