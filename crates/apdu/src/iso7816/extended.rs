// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO/IEC 7816-4 case 4E for protected READ BINARY only.

use super::{DirectOffset15, ReadBinary, ReadBinaryOffset};
use crate::{ApduClass, CommandApdu, CommandHeader};

/// Short-form Le ceiling, ISO/IEC 7816-4 section 5.1.
const SHORT_MAX: u16 = 256;
/// Extended Lc marker and outer Le requesting all bytes, ISO/IEC 7816-4 section 5.1.
const EXTENDED_LC: u8 = 0;
/// ISO/IEC 7816-4 section 5.1, extended APDU length encoding.
const EXTENDED_LE_ALL: u16 = 0;
/// DO97 with two expected-length octets and DO8E with eight MAC octets,
/// BSI TR-03110-3 Annex F.3.
const DO97: u8 = 0x97;
const LE_OCTETS: u8 = size_of::<u16>() as u8;
/// BSI TR-03110-3 Annex F.3, cryptographic checksum object.
const DO8E: u8 = 0x8E;
/// BSI TR-03110-3 Annex F.3, truncated MAC width.
const MAC_OCTETS: u8 = 8;
// Both short TLVs contain a one-octet tag and a one-octet length.
const TL_HEADER: usize = size_of::<u8>() + size_of::<u8>();
const LE_OBJECT_LENGTH: usize = TL_HEADER + LE_OCTETS as usize;
const MAC_OBJECT_LENGTH: usize = TL_HEADER + MAC_OCTETS as usize;
const OBJECT_LENGTH: u16 = (LE_OBJECT_LENGTH + MAC_OBJECT_LENGTH) as u16;

/// An opt-in extended read on a reader that supports ISO/IEC 7816-4 case 4E.
/// The protected length must exceed short Le and the complete read must fit
/// the fifteen-bit file range. A protected command never opts into replay.
pub struct ExtendedReadBinary {
    offset: ReadBinaryOffset,
    length: u16,
}

impl ExtendedReadBinary {
    /// Validate the requested span. SFI addressing limits the starting
    /// offset to one byte but may read past the first 256 bytes.
    #[must_use]
    pub const fn new(offset: ReadBinaryOffset, length: u16) -> Option<Self> {
        let start = match offset {
            ReadBinaryOffset::Direct(value) => value.as_u16(),
            ReadBinaryOffset::BySfi { offset, .. } => offset as u16,
        };
        if length <= SHORT_MAX || length > DirectOffset15::MAX + 1 - start {
            return None;
        }
        Some(Self { offset, length })
    }

    /// The exact header to authenticate.
    #[must_use]
    pub const fn header(&self) -> CommandHeader {
        CommandHeader {
            class: ApduClass::SecureMessaging,
            instruction: ReadBinary::INS,
            p1: self.offset.as_p1(),
            p2: self.offset.as_p2(),
        }
    }

    /// The exact protected expected-length object to authenticate.
    #[must_use]
    pub const fn protected_le(&self) -> [u8; LE_OBJECT_LENGTH] {
        let [high, low] = self.length.to_be_bytes();
        [DO97, LE_OCTETS, high, low]
    }

    /// Finish the case 4E command with the secure channel's truncated MAC.
    #[must_use]
    pub fn into_apdu(self, mac: [u8; MAC_OCTETS as usize]) -> CommandApdu {
        let mut wire = self.header().to_bytes().to_vec();
        wire.push(EXTENDED_LC);
        wire.extend_from_slice(&OBJECT_LENGTH.to_be_bytes());
        wire.extend_from_slice(&self.protected_le());
        wire.extend_from_slice(&[DO8E, MAC_OCTETS]);
        wire.extend_from_slice(&mac);
        wire.extend_from_slice(&EXTENDED_LE_ALL.to_be_bytes());
        CommandApdu::from_wire(wire)
    }
}
