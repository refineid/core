// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Minimal stored-only ZIP writer and IEEE 802.3 CRC-32.

/// Local file header signature.
pub(crate) const SIGNATURE_LOCAL_HEADER: u32 = 0x0403_4B50;

/// Central directory file header signature.
pub(crate) const SIGNATURE_CENTRAL_HEADER: u32 = 0x0201_4B50;

/// End of central directory signature.
pub(crate) const SIGNATURE_END_OF_DIRECTORY: u32 = 0x0605_4B50;

/// Minimum version needed to extract: 2.0, meaning stored or deflated.
const VERSION_NEEDED: u16 = 20;

/// Version made by: Unix (3 in the high byte) and specification 2.0 (APPNOTE 4.4.2.2).
const VERSION_MADE_BY: u16 = 0x0314;

/// External attributes for regular files with standard permissions (0100644 << 16).
const REGULAR_FILE_EXTERNAL_ATTRIBUTES: u32 = 0x81A4_0000;

/// Compression method 0: stored.
pub(crate) const METHOD_STORED: u16 = 0;

/// General-purpose bit 11: the entry name is UTF-8 (APPNOTE 4.4.4).
const UTF8_NAME_FLAG: u16 = 0x0800;

/// A minimal ZIP writer: stored entries only.
///
/// The workspace carries no ZIP crate and this needs one method of one
/// compression mode. Stored entries also mean the archive can be read
/// with nothing but an offset table, which is the property `ASiC` leans
/// on for the mimetype entry.
#[derive(Debug, Default)]
pub(super) struct ZipWriter {
    /// Bytes written so far: local headers and entry data.
    out: Vec<u8>,
    /// Central-directory records, emitted at the end.
    directory: Vec<u8>,
    /// Number of entries added.
    pub(super) count: u16,
    /// Set when an entry could not be described by the 32-bit fields.
    ///
    /// Sticky: once true the archive is unusable, so `finish` refuses
    /// rather than returning something that looks like a container.
    overflowed: bool,
}

impl ZipWriter {
    /// A writer with nothing in it.
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Append one stored entry.
    ///
    /// Returns false when the entry cannot be described by the 32-bit
    /// ZIP fields. Clamping instead would write a length that does not
    /// match the data and call it a success.
    pub(super) fn add(&mut self, name: &str, content: &[u8]) -> bool {
        let (Ok(offset), Ok(size), Ok(name_length)) = (
            u32::try_from(self.out.len()),
            u32::try_from(content.len()),
            u16::try_from(name.len()),
        ) else {
            self.overflowed = true;
            return false;
        };
        let Some(next_count) = self.count.checked_add(1) else {
            self.overflowed = true;
            return false;
        };
        let crc = crc32(content);

        self.out
            .extend_from_slice(&SIGNATURE_LOCAL_HEADER.to_le_bytes());
        self.out.extend_from_slice(&VERSION_NEEDED.to_le_bytes());
        // Bit 11 declares the name UTF-8. Without it a reader falls
        // back to CP437 and "resume.txt" with accents comes out as
        // mojibake -- a data object whose name no longer matches the
        // one the manifest signed. No other flag: no encryption, no
        // data descriptor.
        let flags = if name.is_ascii() {
            0_u16
        } else {
            UTF8_NAME_FLAG
        };
        self.out.extend_from_slice(&flags.to_le_bytes());
        self.out.extend_from_slice(&METHOD_STORED.to_le_bytes());
        // Zero timestamps rather than a clock read: a container that is
        // byte-identical for identical inputs is worth more than a
        // modification time nobody consults.
        self.out.extend_from_slice(&0_u16.to_le_bytes());
        self.out.extend_from_slice(&0_u16.to_le_bytes());
        self.out.extend_from_slice(&crc.to_le_bytes());
        self.out.extend_from_slice(&size.to_le_bytes());
        self.out.extend_from_slice(&size.to_le_bytes());
        self.out.extend_from_slice(&name_length.to_le_bytes());
        self.out.extend_from_slice(&0_u16.to_le_bytes());
        self.out.extend_from_slice(name.as_bytes());
        self.out.extend_from_slice(content);

        self.directory
            .extend_from_slice(&SIGNATURE_CENTRAL_HEADER.to_le_bytes());
        // Version made by, then version needed.
        self.directory
            .extend_from_slice(&VERSION_MADE_BY.to_le_bytes());
        self.directory
            .extend_from_slice(&VERSION_NEEDED.to_le_bytes());
        self.directory.extend_from_slice(&flags.to_le_bytes());
        self.directory
            .extend_from_slice(&METHOD_STORED.to_le_bytes());
        self.directory.extend_from_slice(&0_u16.to_le_bytes());
        self.directory.extend_from_slice(&0_u16.to_le_bytes());
        self.directory.extend_from_slice(&crc.to_le_bytes());
        self.directory.extend_from_slice(&size.to_le_bytes());
        self.directory.extend_from_slice(&size.to_le_bytes());
        self.directory.extend_from_slice(&name_length.to_le_bytes());
        // APPNOTE section 4.3.12. This single-disk archive has no
        // extra data or comments and does not set internal attributes.
        self.directory.extend_from_slice(&0_u16.to_le_bytes()); // extra field length
        self.directory.extend_from_slice(&0_u16.to_le_bytes()); // file comment length
        self.directory.extend_from_slice(&0_u16.to_le_bytes()); // disk number start
        self.directory.extend_from_slice(&0_u16.to_le_bytes()); // internal attributes
        self.directory
            .extend_from_slice(&REGULAR_FILE_EXTERNAL_ATTRIBUTES.to_le_bytes());
        self.directory.extend_from_slice(&offset.to_le_bytes());
        self.directory.extend_from_slice(name.as_bytes());

        self.count = next_count;
        true
    }

    /// Close the archive: central directory, then its locator.
    ///
    /// `None` when anything overflowed the 32-bit fields.
    pub(super) fn finish(mut self) -> Option<Vec<u8>> {
        if self.overflowed {
            return None;
        }
        let directory_at = u32::try_from(self.out.len()).ok()?;
        let directory_size = u32::try_from(self.directory.len()).ok()?;
        self.out.extend_from_slice(&self.directory);
        self.out
            .extend_from_slice(&SIGNATURE_END_OF_DIRECTORY.to_le_bytes());
        // Disk numbers: single-volume, as ISO/IEC 21320-1 requires.
        self.out.extend_from_slice(&0_u16.to_le_bytes());
        self.out.extend_from_slice(&0_u16.to_le_bytes());
        self.out.extend_from_slice(&self.count.to_le_bytes());
        self.out.extend_from_slice(&self.count.to_le_bytes());
        self.out.extend_from_slice(&directory_size.to_le_bytes());
        self.out.extend_from_slice(&directory_at.to_le_bytes());
        self.out.extend_from_slice(&0_u16.to_le_bytes());
        Some(self.out)
    }
}

/// CRC-32 as ZIP defines it (IEEE 802.3 polynomial, reflected).
///
/// Table-driven, the table generated from the polynomial at compile
/// time: the reader checks data files measured in gibibytes as they
/// stream past, where a bitwise loop would cost more than the
/// digests beside it.
pub(crate) fn crc32(data: &[u8]) -> u32 {
    !crc32_update(u32::MAX, data)
}

/// Feed `data` into a running CRC-32 whose state starts at
/// `u32::MAX`; the finished value is the bitwise negation of the
/// state after the last chunk, as [`crc32`] computes in one call.
/// Chunked feeding gives the one-shot value, so a reader can check
/// an entry it streams instead of holding.
pub(crate) fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    /// Reflected IEEE 802.3 polynomial.
    const POLYNOMIAL: u32 = 0xEDB8_8320;
    /// Bits per input byte.
    const BITS: u32 = 8;
    /// One table entry per byte value.
    const TABLE_LEN: usize = 256;
    /// The low byte of the running state, which indexes the table.
    const LOW_BYTE: u32 = 0xFF;
    /// `TABLE[i]` is the state a byte `i` leaves from a zero state,
    /// the bitwise loop unrolled over every byte value once.
    const TABLE: [u32; TABLE_LEN] = {
        let mut table = [0_u32; TABLE_LEN];
        let mut index = 0_u32;
        while index < TABLE_LEN as u32 {
            let mut crc = index;
            let mut bit = 0_u32;
            while bit < BITS {
                let carry = crc & 1;
                crc >>= 1;
                if carry != 0 {
                    crc ^= POLYNOMIAL;
                }
                bit += 1;
            }
            table[index as usize] = crc;
            index += 1;
        }
        table
    };
    for byte in data {
        crc = TABLE[((crc ^ u32::from(*byte)) & LOW_BYTE) as usize] ^ (crc >> BITS);
    }
    crc
}
