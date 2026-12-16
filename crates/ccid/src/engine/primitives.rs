// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Strongly typed CCID domain primitives for [`super::CcidEngine`].

/// USB interface number identifying the CCID interface on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct UsbInterface(u8);

impl UsbInterface {
    /// Construct a USB interface identifier.
    #[must_use]
    pub const fn new(number: u8) -> Self {
        Self(number)
    }

    /// Raw USB interface byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    /// Raw USB interface value widened for USB control-transfer `wIndex`.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0 as u16
    }
}

/// Physical CCID slot index (`bSlot`) within a USB CCID interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SlotIndex(u8);

impl SlotIndex {
    /// Primary (first) slot on a single-slot or multi-slot reader.
    pub const PRIMARY: Self = Self(0);

    /// Construct a CCID slot index.
    #[must_use]
    pub const fn new(slot: u8) -> Self {
        Self(slot)
    }

    /// Raw `bSlot` wire byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    /// Raw `bSlot` widened for USB control-transfer `wValue`.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0 as u16
    }
}

/// Monotonically increasing USB connection generation counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionGen(u64);

impl ConnectionGen {
    /// Initial generation assigned when a USB CCID device connects.
    pub const INITIAL: Self = Self(1);

    /// Construct a connection generation from a raw counter value.
    #[must_use]
    pub const fn new(generation: u64) -> Self {
        Self(generation)
    }

    /// Raw generation counter value.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Monotonically increasing card presence generation counter.
///
/// Bumped on every card insertion, removal, or hardware-error revocation so
/// callers can detect a card swap across operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CardGen(u64);

impl CardGen {
    /// Initial generation when an engine is created.
    pub const INITIAL: Self = Self(1);

    /// Advance to the next card generation.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }

    /// Raw generation counter value.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Block waiting integer (`bBWI`) carried in `PC_to_RDR_XfrBlock` and `PC_to_RDR_Secure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct WaitingInteger(u8);

impl WaitingInteger {
    /// Default waiting integer (no extra waiting time extension requested).
    pub const DEFAULT: Self = Self(0);

    /// Construct a waiting integer wire value.
    #[must_use]
    pub const fn new(b_wi: u8) -> Self {
        Self(b_wi)
    }

    /// Raw `bBWI` wire byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

/// Power supply voltage selection for `PC_to_RDR_IccPowerOn` (USB-IF CCID Rev 1.1 §6.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PowerVoltage {
    /// Automatic voltage selection.
    #[default]
    Auto,
    /// 5.0 V supply.
    Volts5,
    /// 3.0 V supply.
    Volts3,
    /// 1.8 V supply.
    Volts1_8,
}

impl PowerVoltage {
    const WIRE_AUTO: u8 = 0;
    const WIRE_VOLTS_5: u8 = 1;
    const WIRE_VOLTS_3: u8 = 2;
    const WIRE_VOLTS_1_8: u8 = 3;

    /// Wire encoding of `bPowerSelect` per USB-IF CCID Rev 1.1 §6.1.1.
    #[must_use]
    pub const fn wire_byte(self) -> u8 {
        match self {
            Self::Auto => Self::WIRE_AUTO,
            Self::Volts5 => Self::WIRE_VOLTS_5,
            Self::Volts3 => Self::WIRE_VOLTS_3,
            Self::Volts1_8 => Self::WIRE_VOLTS_1_8,
        }
    }
}

/// Command chaining parameter (`wLevelParameter`) for `PC_to_RDR_XfrBlock` and
/// `PC_to_RDR_Secure` (USB-IF CCID Rev 1.1 §6.1.4 Table 6-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ChainLevel {
    /// Unfragmented block or default level parameter.
    #[default]
    Single,
    /// Command APDU begins and continues in the next block.
    Begin,
    /// Command APDU ends in this block.
    End,
    /// Command APDU continues and another block follows.
    Continue,
}

impl ChainLevel {
    const WIRE_SINGLE: u16 = 0;
    const WIRE_BEGIN: u16 = 1;
    const WIRE_END: u16 = 2;
    const WIRE_CONTINUE: u16 = 3;

    /// Wire encoding of `wLevelParameter` per USB-IF CCID Rev 1.1 Table 6-4.
    #[must_use]
    pub const fn wire_u16(self) -> u16 {
        match self {
            Self::Single => Self::WIRE_SINGLE,
            Self::Begin => Self::WIRE_BEGIN,
            Self::End => Self::WIRE_END,
            Self::Continue => Self::WIRE_CONTINUE,
        }
    }
}

/// Elapsed duration in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DurationMs(u64);

impl DurationMs {
    /// Zero duration.
    pub const ZERO: Self = Self(0);

    /// Construct a duration from milliseconds.
    #[must_use]
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Raw duration in milliseconds.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Multiply a duration by a scalar factor with saturation.
    #[must_use]
    pub const fn saturating_mul(self, factor: u64) -> Self {
        Self(self.0.saturating_mul(factor))
    }
}

/// Opaque identifier for a logical operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId(pub u64);

impl OperationId {
    /// First logical operation identifier.
    pub const FIRST: Self = Self(1);

    /// Next sequential logical operation identifier.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}

/// Opaque identifier for a deadline timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeadlineId(pub u64);

/// Monotonic timestamp in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct MonotonicTime(pub u64);

impl MonotonicTime {
    /// Monotonic epoch zero.
    pub const ZERO: Self = Self(0);

    /// Construct a monotonic timestamp from milliseconds.
    #[must_use]
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Raw millisecond value.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Advance this timestamp by `delta` with saturation.
    #[must_use]
    pub const fn saturating_add(self, delta: DurationMs) -> Self {
        Self(self.0.saturating_add(delta.as_millis()))
    }

    /// Elapsed duration since `earlier`, saturating at zero.
    #[must_use]
    pub const fn elapsed_since(self, earlier: Self) -> DurationMs {
        DurationMs::from_millis(self.0.saturating_sub(earlier.0))
    }
}

/// Explicit deadline specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    /// Timer identifier.
    pub id: DeadlineId,
    /// Absolute monotonic expiration timestamp.
    pub expires_at: MonotonicTime,
}
