// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Replay-safe public command APDUs and ISO 7816-4 headers.

use core::fmt;

/// ISO/IEC 7816-4 section 5.1 command header length: CLA, INS, P1, P2.
pub const APDU_HEADER_LEN: usize = 4;

/// Length of the short-form Lc field (ISO/IEC 7816-4 section 5.1).
pub(crate) const LC_LEN: usize = 1;

/// Length of the short-form Le field (ISO/IEC 7816-4 section 5.1).
pub(crate) const LE_LEN: usize = 1;

/// Maximum data-field length of a short-form command APDU
/// (ISO/IEC 7816-4 section 5.1).
pub const SHORT_APDU_DATA_MAX: usize = 255;

const _SHORT_APDU_DATA_MAX_IS_U8_MAX: () = assert!(SHORT_APDU_DATA_MAX == u8::MAX as usize);

/// Command class byte, per FINEID S1 v4.2 section 3 and ISO 7816-4
/// section 5.4.
///
/// The secure-messaging wrap itself is applied by the PACE crate's session
/// layer; this enum picks which class byte goes on the wire before that
/// wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApduClass {
    /// Plain command: no secure messaging, no chaining, logical channel 0.
    Plain,
    /// Secure messaging applies, with the command header authenticated.
    SecureMessaging,
    /// First portion of a command-chained body; the card waits for the
    /// final portion (FINEID S1 v4.2 section 3.6.2).
    ChainedFirst,
    /// Command-chained portion protected by secure messaging, with the
    /// command header authenticated (ISO/IEC 7816-4 section 5.4.1).
    ChainedSecureMessaging,
}

impl ApduClass {
    /// Class byte for [`ApduClass::Plain`] (ISO/IEC 7816-4 section 5.4.1
    /// table 2).
    const CLA_PLAIN: u8 = 0x00;
    /// Class byte for [`ApduClass::SecureMessaging`]: header authenticated
    /// (ISO/IEC 7816-4 section 5.4.1 table 2).
    const CLA_SECURE_MESSAGING: u8 = 0x0C;
    /// Class byte for [`ApduClass::ChainedFirst`] (ISO/IEC 7816-4
    /// section 5.4.1 table 2, FINEID S1 v4.2 section 3.6.2).
    const CLA_CHAINED_FIRST: u8 = 0x10;
    /// Class byte for [`ApduClass::ChainedSecureMessaging`]: combines
    /// command chaining with secure messaging (ISO/IEC 7816-4 section 5.4.1
    /// table 2).
    const CLA_CHAINED_SECURE_MESSAGING: u8 = Self::CLA_CHAINED_FIRST | Self::CLA_SECURE_MESSAGING;

    /// Wire byte for this class.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Plain => Self::CLA_PLAIN,
            Self::SecureMessaging => Self::CLA_SECURE_MESSAGING,
            Self::ChainedFirst => Self::CLA_CHAINED_FIRST,
            Self::ChainedSecureMessaging => Self::CLA_CHAINED_SECURE_MESSAGING,
        }
    }

    /// Promote this class byte into its ISO/IEC 7816-4 secure-messaging
    /// counterpart while preserving the command-chaining bit.
    #[must_use]
    pub const fn with_secure_messaging(self) -> Self {
        match self {
            Self::Plain | Self::SecureMessaging => Self::SecureMessaging,
            Self::ChainedFirst | Self::ChainedSecureMessaging => Self::ChainedSecureMessaging,
        }
    }

    /// Promote this class byte into its ISO/IEC 7816-4 command-chaining
    /// counterpart while preserving the secure-messaging bits.
    #[must_use]
    pub const fn with_chaining(self) -> Self {
        match self {
            Self::Plain | Self::ChainedFirst => Self::ChainedFirst,
            Self::SecureMessaging | Self::ChainedSecureMessaging => Self::ChainedSecureMessaging,
        }
    }

    /// Whether this class byte carries ISO/IEC 7816-4 secure messaging.
    #[must_use]
    pub const fn is_secure_messaging(self) -> bool {
        matches!(self, Self::SecureMessaging | Self::ChainedSecureMessaging)
    }
}

/// The four header bytes of an ISO 7816-4 command.
///
/// Instruction and parameter bytes are protocol-specific; callers name them
/// as constants traced to the governing specification, as this repository's
/// numeric policy enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandHeader {
    /// Command class.
    pub class: ApduClass,
    /// Instruction byte (INS).
    pub instruction: u8,
    /// First parameter byte (P1).
    pub p1: u8,
    /// Second parameter byte (P2).
    pub p2: u8,
}

impl CommandHeader {
    /// The header as its four wire bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; APDU_HEADER_LEN] {
        [self.class.as_byte(), self.instruction, self.p1, self.p2]
    }
}

/// Structural reason a command data field was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandDataError {
    /// The data field was empty; case 1 or case 2 has no data field.
    Empty,
    /// The data field exceeds the short-form capacity of
    /// [`SHORT_APDU_DATA_MAX`] bytes.
    TooLong {
        /// Rejected data length in bytes.
        got: usize,
    },
}

impl fmt::Display for CommandDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("command data field cannot be empty"),
            Self::TooLong { got } => write!(
                f,
                "command data field of {got} bytes exceeds the short-form \
                 capacity of {SHORT_APDU_DATA_MAX} bytes"
            ),
        }
    }
}

impl core::error::Error for CommandDataError {}

/// ISO 7816-4 Annex A. Only short case 4 loses its trailing Le on T=0.
/// The builder knows the case before it serializes the command.
#[derive(Debug, PartialEq, Eq)]
enum Transmission {
    Complete,
    CorrectableRead,
    ShortCase4,
}

/// One outgoing replay-safe command APDU.
///
/// The type deliberately has no constructor from raw bytes and does not
/// implement `Clone`: a command buffer is built once, through a case
/// constructor or a typed builder, and adapters transmit through a borrow.
/// The only sanctioned duplicate is the single corrected command returned
/// by [`CommandApdu::corrected_wrong_le`].
///
/// Credential-bearing commands must never pass through this type; they use
/// [`CredentialCommand`](super::CredentialCommand).
#[derive(Debug, PartialEq, Eq)]
pub struct CommandApdu {
    /// Wire bytes: CLA INS P1 P2, then Lc + data and/or Le by case.
    bytes: Vec<u8>,
    transmission: Transmission,
}

/// Length of a short case-2 command: header plus Le.
const SHORT_CASE_2_LEN: usize = APDU_HEADER_LEN + LE_LEN;

impl CommandApdu {
    /// Case 1: header only; no data field, no response data expected.
    #[must_use]
    pub fn case_1(header: CommandHeader) -> Self {
        Self::from_wire(header.to_bytes().to_vec())
    }

    /// Case 2: header plus Le; response data expected. An Le byte of zero
    /// asks for as many bytes as the card has, up to the short-form
    /// maximum.
    #[must_use]
    pub fn case_2(header: CommandHeader, le: u8) -> Self {
        let mut bytes = header.to_bytes().to_vec();
        bytes.push(le);
        Self::from_wire(bytes)
    }

    /// Case 3: header plus Lc and data; no response data expected.
    ///
    /// # Errors
    ///
    /// Returns [`CommandDataError`] when `data` is empty or exceeds
    /// [`SHORT_APDU_DATA_MAX`] bytes.
    pub fn case_3(header: CommandHeader, data: &[u8]) -> Result<Self, CommandDataError> {
        let lc = Self::short_form_lc(data)?;
        let mut bytes = Vec::with_capacity(APDU_HEADER_LEN + LC_LEN + data.len());
        bytes.extend_from_slice(&header.to_bytes());
        bytes.push(lc);
        bytes.extend_from_slice(data);
        Ok(Self::from_wire(bytes))
    }

    /// Case 4: header plus Lc, data, and Le; response data expected.
    ///
    /// # Errors
    ///
    /// Returns [`CommandDataError`] when `data` is empty or exceeds
    /// [`SHORT_APDU_DATA_MAX`] bytes.
    pub fn case_4(header: CommandHeader, data: &[u8], le: u8) -> Result<Self, CommandDataError> {
        let lc = Self::short_form_lc(data)?;
        let mut bytes = Vec::with_capacity(APDU_HEADER_LEN + LC_LEN + data.len() + LE_LEN);
        bytes.extend_from_slice(&header.to_bytes());
        bytes.push(lc);
        bytes.extend_from_slice(data);
        bytes.push(le);
        Ok(Self::short_case_4(bytes))
    }

    /// Split a large data field into a command-chained sequence under one
    /// instruction (ISO 7816-4 section 5.1.1.1). Every command but the
    /// last sets the chaining class and carries a short-form-sized chunk;
    /// only the last carries `le` and `header`'s own class, so the card
    /// reassembles the chunks and processes the whole. A data field that
    /// already fits the short form yields a single case-4 command.
    ///
    /// The caller transmits the commands in order: each non-final command
    /// draws a success status, and the final one carries the response.
    ///
    /// # Errors
    ///
    /// Returns [`CommandDataError::Empty`] when `data` is empty.
    pub fn command_chain(
        header: CommandHeader,
        data: &[u8],
        le: u8,
    ) -> Result<Vec<Self>, CommandDataError> {
        Self::command_chain_with_max_chunk(header, data, le, SHORT_APDU_DATA_MAX)
    }

    /// Split a large data field into a command-chained sequence whose
    /// chunks never exceed `max_chunk` bytes (`1..=SHORT_APDU_DATA_MAX`).
    ///
    /// Use a chunk ceiling below [`SHORT_APDU_DATA_MAX`] when the commands
    /// may travel over short-form ISO 7816-4 secure messaging so each
    /// encrypted `DO87` + `DO97` + `DO8E` wrapper still fits in one short
    /// `Lc` octet.
    ///
    /// # Errors
    ///
    /// Returns [`CommandDataError::Empty`] when `data` is empty or
    /// `max_chunk` is zero, and [`CommandDataError::TooLong`] when
    /// `max_chunk` exceeds [`SHORT_APDU_DATA_MAX`].
    pub fn command_chain_with_max_chunk(
        header: CommandHeader,
        data: &[u8],
        le: u8,
        max_chunk: usize,
    ) -> Result<Vec<Self>, CommandDataError> {
        if data.is_empty() || max_chunk == 0 {
            return Err(CommandDataError::Empty);
        }
        if max_chunk > SHORT_APDU_DATA_MAX {
            return Err(CommandDataError::TooLong { got: max_chunk });
        }
        let mut commands = Vec::new();
        let mut chunks = data.chunks(max_chunk).peekable();
        while let Some(chunk) = chunks.next() {
            if chunks.peek().is_some() {
                let chained = CommandHeader {
                    class: header.class.with_chaining(),
                    ..header
                };
                commands.push(Self::case_3(chained, chunk)?);
            } else {
                commands.push(Self::case_4(header, chunk, le)?);
            }
        }
        Ok(commands)
    }

    /// Validate a short-form data field and return its Lc byte.
    fn short_form_lc(data: &[u8]) -> Result<u8, CommandDataError> {
        if data.is_empty() {
            return Err(CommandDataError::Empty);
        }
        u8::try_from(data.len()).map_err(|_| CommandDataError::TooLong { got: data.len() })
    }

    /// Wrap wire bytes produced by an in-crate typed builder. The builders
    /// are the boundary that guarantees a well-formed command shape.
    pub(crate) const fn from_wire(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            transmission: Transmission::Complete,
        }
    }

    pub(crate) const fn short_case_4(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            transmission: Transmission::ShortCase4,
        }
    }

    /// Borrow the T=0 command without allocating a second wire buffer.
    #[must_use]
    pub fn as_t0_bytes(&self) -> &[u8] {
        match self.transmission {
            Transmission::ShortCase4 => &self.bytes[..self.bytes.len() - LE_LEN],
            Transmission::Complete | Transmission::CorrectableRead => self.as_bytes(),
        }
    }

    /// Mark a builder-proven short case-2 command as safe for one
    /// corrected-Le retry. Crate-private so callers cannot opt arbitrary
    /// commands into replay; the length check keeps the permission
    /// unreachable for any non-case-2 shape.
    #[must_use]
    pub(crate) fn allow_wrong_le_retry(mut self) -> Self {
        if self.bytes.len() == SHORT_CASE_2_LEN {
            self.transmission = Transmission::CorrectableRead;
        }
        self
    }

    /// The single corrected command permitted after a wrong-Le status.
    /// The returned command cannot be corrected again, so an adapter
    /// cannot replay indefinitely. Returns `None` for every command whose
    /// builder did not opt into the retry.
    #[must_use]
    pub fn corrected_wrong_le(&self, le: u8) -> Option<Self> {
        if self.transmission != Transmission::CorrectableRead {
            return None;
        }
        let mut bytes = self.bytes.clone();
        let last = bytes.last_mut()?;
        *last = le;
        Some(Self {
            bytes,
            transmission: Transmission::Complete,
        })
    }

    /// Borrow the wire bytes for transmission.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
