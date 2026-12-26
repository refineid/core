// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Zeroizing, non-clonable credential command path.

use core::fmt;
use zeroize::ZeroizeOnDrop;

use super::apdu::{APDU_HEADER_LEN, CommandHeader, LC_LEN, LE_LEN};

/// Byte width of one stored FINEID PIN block (FINEID S4-1 v4.2 section 4.1).
const PIN_BLOCK_LEN: usize = 12;

/// Capacity of a credential command's data field: two stored-length
/// credential blocks (old and new).
pub const CREDENTIAL_BODY_MAX: usize = 2 * PIN_BLOCK_LEN;

/// Capacity of a plain, unwrapped credential command: header, Lc, and
/// data field. Credential commands are case 3; they carry no Le.
pub const CREDENTIAL_APDU_MAX: usize = APDU_HEADER_LEN + LC_LEN + CREDENTIAL_BODY_MAX;

/// Storage capacity of a [`CredentialCommand`], sized for the largest
/// form it must hold. A secure-messaging wrap of the largest plain
/// credential command encrypts the padded data field into a `DO87`
/// object and appends a `DO8E` message-authentication object, so the
/// wrapped command is larger than the plain one; this ceiling covers
/// that worst case with headroom, and the fixed array keeps credential
/// wire off the heap where a reallocation could leave a copy.
pub const CREDENTIAL_WIRE_MAX: usize = 64;

// The wrapped-command storage must cover the plain command it may also
// hold; a shrink below that would silently truncate an assembled
// credential command.
const _CREDENTIAL_WIRE_COVERS_PLAIN: () = assert!(CREDENTIAL_WIRE_MAX >= CREDENTIAL_APDU_MAX);
const _CREDENTIAL_WIRE_PREFIX_FITS_U8: () = assert!(APDU_HEADER_LEN + LC_LEN <= u8::MAX as usize);

/// Structural reason credential data was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialBodyError {
    /// No bytes were supplied.
    Empty,
    /// The credential data exceeds [`CREDENTIAL_BODY_MAX`] bytes.
    TooLong,
    /// The assembled wire command exceeds [`CREDENTIAL_WIRE_MAX`] bytes.
    WireTooLong,
    /// A protected credential command was assembled with a class byte
    /// that does not enable ISO/IEC 7816-4 secure messaging.
    UnprotectedHeader,
}

impl fmt::Display for CredentialBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("credential data cannot be empty"),
            Self::TooLong => write!(
                f,
                "credential data exceeds the capacity of {CREDENTIAL_BODY_MAX} bytes"
            ),
            Self::WireTooLong => write!(
                f,
                "credential wire command exceeds the capacity of {CREDENTIAL_WIRE_MAX} bytes"
            ),
            Self::UnprotectedHeader => {
                f.write_str("protected credential command requires a secure-messaging class byte")
            }
        }
    }
}

impl core::error::Error for CredentialBodyError {}

/// Unvalidated credential octets on their way to becoming a
/// [`CredentialBody`], owned in a zeroizing fixed-capacity buffer.
///
/// This is the single nominal border for raw credential bytes: an
/// assembler takes a zeroed block, writes the credential octets into its
/// [`buffer`](Self::buffer), records how many with
/// [`set_filled`](Self::set_filled), and hands the whole block to
/// [`CredentialBody::from_block`], which validates and takes custody. The
/// buffer erases on drop, so a block that is abandoned or rejected leaves
/// no residue, and no `&mut [u8]` seam carries the raw bytes across the
/// validation border. The type is not `Clone`, not `Copy`, and not
/// raw-debuggable.
#[derive(ZeroizeOnDrop)]
pub struct UnvalidatedCredentialBlock {
    /// Fixed-capacity storage; only the first `length` bytes are meant to
    /// be credential data once the assembler has filled them.
    bytes: [u8; CREDENTIAL_BODY_MAX],
    /// Count of leading octets the assembler declared as credential data.
    length: usize,
}

impl Default for UnvalidatedCredentialBlock {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl UnvalidatedCredentialBlock {
    /// A zeroed block for an assembler to fill in place.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0_u8; CREDENTIAL_BODY_MAX],
            length: 0,
        }
    }

    /// The writable octet buffer. The assembler writes the credential
    /// octets from the start and then declares their count with
    /// [`set_filled`](Self::set_filled).
    pub const fn buffer(&mut self) -> &mut [u8; CREDENTIAL_BODY_MAX] {
        &mut self.bytes
    }

    /// Declare how many leading octets are credential data. A count past
    /// the buffer is preserved verbatim and rejected by
    /// [`CredentialBody::from_block`] rather than silently truncated.
    pub const fn set_filled(&mut self, length: usize) {
        self.length = length;
    }
}

impl fmt::Debug for UnvalidatedCredentialBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnvalidatedCredentialBlock([redacted])")
    }
}

/// Validated data field of one credential command.
///
/// Construction takes custody from an [`UnvalidatedCredentialBlock`],
/// which erases its own buffer on drop, so no raw credential representation
/// lingers beside the typed body. The type is not `Clone`, not `Copy`, not
/// raw-debuggable, and zeroizes its own storage on drop.
#[derive(ZeroizeOnDrop)]
pub struct CredentialBody {
    /// Fixed-capacity storage; only the first `length` bytes are wire
    /// data.
    bytes: [u8; CREDENTIAL_BODY_MAX],
    /// Wire data length in bytes.
    length: u8,
}

impl CredentialBody {
    /// Take custody of an assembled credential block. Validates the
    /// declared length and copies the credential octets into fixed-capacity
    /// storage; the block's own buffer erases when it drops at the end of
    /// this call.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialBodyError::Empty`] when the block declares no
    /// octets, or [`CredentialBodyError::TooLong`] when it declares more
    /// than [`CREDENTIAL_BODY_MAX`].
    pub fn from_block(block: UnvalidatedCredentialBlock) -> Result<Self, CredentialBodyError> {
        let declared = block.length;
        if declared == 0 {
            return Err(CredentialBodyError::Empty);
        }
        if declared > CREDENTIAL_BODY_MAX {
            return Err(CredentialBodyError::TooLong);
        }
        // The guard above bounds the conversion and the slice; the fallible
        // form keeps an `as` cast from silently truncating the length.
        let length = u8::try_from(declared).map_err(|_overflow| CredentialBodyError::TooLong)?;
        let mut bytes = [0_u8; CREDENTIAL_BODY_MAX];
        bytes[..declared].copy_from_slice(&block.bytes[..declared]);
        Ok(Self { bytes, length })
    }

    /// Number of wire data bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.length as usize
    }

    /// `false` by construction; retained for idiomatic pairing with
    /// [`CredentialBody::len`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }
}

impl fmt::Debug for CredentialBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialBody([redacted])")
    }
}

/// One credential-bearing command APDU.
///
/// This is the second ownership path mandated by the migration policy: a
/// zeroizing, non-clonable type whose debug rendering is redacted, consumed
/// exactly once by
/// [`CardTransport::transmit_credential`](crate::transport::CardTransport::transmit_credential).
/// It never enters generic tracing before redaction, and no raw-byte
/// accessor exists; the only wire access is the consuming
/// [`CredentialCommand::expose_wire`].
#[derive(ZeroizeOnDrop)]
pub struct CredentialCommand {
    /// Fixed-capacity wire storage; only the first `length` bytes are the
    /// command.
    bytes: [u8; CREDENTIAL_WIRE_MAX],
    /// Wire length in bytes.
    length: u8,
    /// Transmission length before the optional protected Le.
    t0_length: u8,
}

/// Wire bytes preceding the data field of a credential command: the header
/// and the Lc byte.
pub(super) const CREDENTIAL_WIRE_PREFIX: u8 = (APDU_HEADER_LEN + LC_LEN).to_le_bytes()[0];

impl CredentialCommand {
    /// Assemble a case-3 credential command from a header and a validated
    /// data field. The body is consumed; its storage zeroizes on drop.
    #[must_use]
    pub fn assemble(header: CommandHeader, body: CredentialBody) -> Self {
        let mut bytes = [0_u8; CREDENTIAL_WIRE_MAX];
        bytes[..APDU_HEADER_LEN].copy_from_slice(&header.to_bytes());
        bytes[APDU_HEADER_LEN] = body.length;
        let data_len = usize::from(body.length);
        let body_start = APDU_HEADER_LEN + LC_LEN;
        bytes[body_start..body_start + data_len].copy_from_slice(&body.bytes[..data_len]);
        let length = CREDENTIAL_WIRE_PREFIX + body.length;
        Self {
            bytes,
            length,
            t0_length: length,
        }
    }

    /// Assemble the secure-messaging-protected form of a credential
    /// command from the parts its wrap produces: the secure-messaging
    /// header, the protected body objects, and the expected-length byte.
    /// The result is the case-4 wire to send to the card, and it lives
    /// only in this type's zeroizing storage -- the wrapped credential wire
    /// never passes through an ordinary [`CommandApdu`](super::CommandApdu)
    /// or a heap copy on the way here.
    ///
    /// `body` is the already-protected wire (the encrypted, authenticated
    /// objects); it is read, not retained. The caller owns its buffer and
    /// its erasure, holding it in a zeroizing buffer for its lifetime.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialBodyError::UnprotectedHeader`] when `header`
    /// does not enable ISO/IEC 7816-4 secure messaging,
    /// [`CredentialBodyError::Empty`] when `body` is empty, or
    /// [`CredentialBodyError::WireTooLong`] when the assembled wire exceeds
    /// [`CREDENTIAL_WIRE_MAX`] bytes.
    pub fn from_protected_parts(
        header: CommandHeader,
        body: &[u8],
        le: u8,
    ) -> Result<Self, CredentialBodyError> {
        if !header.class.is_secure_messaging() {
            return Err(CredentialBodyError::UnprotectedHeader);
        }
        if body.is_empty() {
            return Err(CredentialBodyError::Empty);
        }
        let total = APDU_HEADER_LEN
            .checked_add(LC_LEN)
            .and_then(|n| n.checked_add(body.len()))
            .and_then(|n| n.checked_add(LE_LEN))
            .filter(|&n| n <= CREDENTIAL_WIRE_MAX)
            .ok_or(CredentialBodyError::WireTooLong)?;
        // The capacity guard above bounds both conversions; they are
        // fallible so no `as` cast can silently truncate the wire.
        let lc = u8::try_from(body.len()).map_err(|_overflow| CredentialBodyError::WireTooLong)?;
        let length = u8::try_from(total).map_err(|_overflow| CredentialBodyError::WireTooLong)?;
        let mut bytes = [0_u8; CREDENTIAL_WIRE_MAX];
        bytes[..APDU_HEADER_LEN].copy_from_slice(&header.to_bytes());
        bytes[APDU_HEADER_LEN] = lc;
        let body_start = APDU_HEADER_LEN + LC_LEN;
        bytes[body_start..body_start + body.len()].copy_from_slice(body);
        bytes[body_start + body.len()] = le;
        Ok(Self {
            bytes,
            length,
            t0_length: CREDENTIAL_WIRE_PREFIX + lc,
        })
    }

    /// Wire length of the assembled command in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.length as usize
    }

    /// `false` by construction; retained for idiomatic pairing with
    /// [`CredentialCommand::len`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Consume a credential for T=0 using its original zeroizing storage.
    /// ISO 7816-4 Annex A omits Le only for the protected short case-4 form.
    /// The same custody rules as [`Self::expose_wire`] apply.
    pub fn expose_t0_wire<R>(self, send: impl FnOnce(&[u8]) -> R) -> R {
        send(&self.bytes[..usize::from(self.t0_length)])
    }

    /// Consume the command and expose its wire bytes to a transport
    /// adapter for one transmission.
    ///
    /// The storage zeroizes when the call returns. The adapter must hand
    /// the bytes to its send path without retaining a copy, must zeroize
    /// any scratch buffer it fills from them, and must never route them
    /// through logging or tracing.
    pub fn expose_wire<R>(self, adapter_send: impl FnOnce(&[u8]) -> R) -> R {
        let wire_len = usize::from(self.length);
        adapter_send(&self.bytes[..wire_len])
    }
}

impl fmt::Debug for CredentialCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialCommand([redacted])")
    }
}
