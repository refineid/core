// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CCID card transport session lifecycle, parameter configuration, and direct PIN commands.

use alloc::vec::Vec;
use refineid_apdu::ResponseApdu;
use refineid_atr::Atr;

use super::protocol::{CardProtocol, UsbHostTransport};
use crate::codec::{DEFAULT_T0_FIDI, DEFAULT_T0_WAITING_INTEGER};
use crate::descriptor::{AUTOMATIC_PARAMETER_NEGOTIATION, AUTOMATIC_PPS, CcidFunctionalDescriptor};
use crate::engine::{
    CcidEngine, ConnectionGen, Operation, OperationResult, SlotIndex, UsbInterface,
};
use crate::error::{CcidError, CcidProtocolDesync};

/// Default timeout for CCID transport operations in milliseconds.
const DEFAULT_TRANSPORT_TIMEOUT_MS: u32 = 5000;
/// Length of ISO 7816-4 status word bytes (SW1, SW2).
pub(super) const STATUS_BYTES_LEN: usize = 2;

/// USB resources exist before the card answers. Own their power-down
/// guard here so a failed ATR parse also releases the activated slot.
pub(super) struct ReaderLink<H: UsbHostTransport> {
    pub(super) host: H,
    pub(super) engine: CcidEngine,
    descriptor: CcidFunctionalDescriptor,
    pub(super) bulk_out_endpoint: u8,
    pub(super) bulk_in_endpoint: u8,
    pub(super) next_op_id: u64,
    pub(super) timeout_ms: u32,
}

impl<H: UsbHostTransport> ReaderLink<H> {
    fn new(
        host: H,
        engine: CcidEngine,
        descriptor: CcidFunctionalDescriptor,
        bulk_out_endpoint: u8,
        bulk_in_endpoint: u8,
    ) -> Self {
        Self {
            host,
            engine,
            descriptor,
            bulk_out_endpoint,
            bulk_in_endpoint,
            next_op_id: 1,
            timeout_ms: DEFAULT_TRANSPORT_TIMEOUT_MS,
        }
    }

    fn activate_card(&mut self, atr_bytes: &[u8]) -> Result<(Atr, CardProtocol), CcidError> {
        let configured = Atr::new(atr_bytes)
            .map_err(CcidError::from)
            .and_then(|parsed| {
                let protocol = CardProtocol::for_reader(&parsed, &self.descriptor)?;
                if protocol == CardProtocol::T0
                    && !self.descriptor.automatic_parameter_configuration()
                {
                    self.configure_t0(&parsed)?;
                }
                Ok((parsed, protocol))
            });
        if configured.is_err() {
            // Do not retain a previous slot's framing after a failed reset.
            if self.engine.is_activated() {
                let _ = self.run(Operation::PowerOff);
            }
            self.engine.mark_deactivated();
        }
        configured
    }

    /// Apply communication parameters for T=0 protocol if reader requires manual configuration.
    fn configure_t0(&mut self, parsed: &Atr) -> Result<(), CcidError> {
        // ISO/IEC 7816-3:2006 section 8.3, TA2 b5. Implicit values
        // cannot be inferred from TA1 or the default Fi/Di.
        const IMPLICIT_PARAMETERS: u8 = 0x10;
        let specific = parsed
            .interface_groups()
            .get(1)
            .and_then(|group| group.ta());
        if specific.is_some_and(|ta2| ta2.as_byte() & IMPLICIT_PARAMETERS != 0) {
            return Err(CcidError::UnsupportedProtocol);
        }
        let (fi_di, guard_time, waiting_integer) = if let Some(g1) =
            parsed.interface_groups().first()
        {
            let has_pps =
                self.descriptor.features() & (AUTOMATIC_PARAMETER_NEGOTIATION | AUTOMATIC_PPS) != 0;
            let fi_di = if specific.is_some() || has_pps {
                g1.ta().map_or(DEFAULT_T0_FIDI, |ta| ta.as_byte())
            } else {
                DEFAULT_T0_FIDI
            };
            let guard_time = g1.tc().map_or(0, |tc| tc.as_byte());
            let waiting_integer = parsed
                .interface_groups()
                .get(1)
                .and_then(|g2| g2.tc())
                .map_or(DEFAULT_T0_WAITING_INTEGER, |tc| tc.as_byte());
            (fi_di, guard_time, waiting_integer)
        } else {
            (DEFAULT_T0_FIDI, 0, DEFAULT_T0_WAITING_INTEGER)
        };
        let inverse_convention = parsed.convention() == refineid_atr::Convention::Inverse;

        let result = self.run(Operation::SetParametersT0 {
            fi_di,
            guard_time,
            waiting_integer,
            clock_stop: 0,
            inverse_convention,
        })?;
        if matches!(result, OperationResult::ParametersSet) && self.engine.is_activated() {
            Ok(())
        } else {
            Err(CcidError::UnsupportedProtocol)
        }
    }
}

/// Best-effort card teardown and power-off upon transport disposal (§6.1.2).
///
/// Deterministic teardown should always prefer explicit [`CcidCardTransport::disconnect`].
/// This [`Drop`] implementation provides defensive fallback cleanup to ensure
/// the card is powered down if the transport goes out of scope unexpectedly.
/// Errors during drop are ignored, and USB teardown is skipped during unwinding.
impl<H: UsbHostTransport> Drop for ReaderLink<H> {
    fn drop(&mut self) {
        if !std::thread::panicking() && self.engine.is_activated() {
            let _ = self.run(Operation::PowerOff);
        }
    }
}

/// A CCID card transport is created only after reading an actual ATR.
pub struct CcidCardTransport<H: UsbHostTransport> {
    pub(super) link: ReaderLink<H>,
    atr: Atr,
    pub(super) protocol: Option<CardProtocol>,
}

impl<H: UsbHostTransport> CcidCardTransport<H> {
    /// Connect to a smart card in a CCID reader slot and power on to receive the ATR.
    ///
    /// # Errors
    /// Returns `CcidError` if the power-on or slot activation fails.
    pub fn connect(
        host: H,
        descriptor: &CcidFunctionalDescriptor,
        interface_number: u8,
        b_slot: u8,
        bulk_out_endpoint: u8,
        bulk_in_endpoint: u8,
    ) -> Result<Self, CcidError> {
        if b_slot > descriptor.max_slot_index() {
            return Err(CcidError::UnexpectedSlot {
                expected: descriptor.max_slot_index(),
                actual: b_slot,
            });
        }
        let engine = CcidEngine::new(
            UsbInterface::new(interface_number),
            SlotIndex::new(b_slot),
            ConnectionGen::INITIAL,
            descriptor,
        );
        let mut link = ReaderLink::new(
            host,
            engine,
            descriptor.clone(),
            bulk_out_endpoint,
            bulk_in_endpoint,
        );
        let OperationResult::PowerOn(bytes) = link.run(Operation::power_on_auto())? else {
            return Err(CcidError::ProtocolDesync(
                CcidProtocolDesync::PowerOnMissingAtr,
            ));
        };
        let (atr, protocol) = link.activate_card(&bytes)?;
        Ok(Self {
            link,
            atr,
            protocol: Some(protocol),
        })
    }

    /// Construct a CCID transport from an existing activated session.
    #[must_use]
    pub fn from_existing(
        host: H,
        engine: CcidEngine,
        descriptor: CcidFunctionalDescriptor,
        bulk_out_endpoint: u8,
        bulk_in_endpoint: u8,
        atr: Atr,
        protocol: CardProtocol,
    ) -> Self {
        Self {
            link: ReaderLink::new(
                host,
                engine,
                descriptor,
                bulk_out_endpoint,
                bulk_in_endpoint,
            ),
            atr,
            protocol: Some(protocol),
        }
    }

    /// Reserialize the validated ATR to wire bytes.
    #[must_use]
    pub fn atr_bytes(&self) -> Vec<u8> {
        self.atr.to_wire_bytes()
    }

    /// Borrow the validated ATR.
    #[must_use]
    pub const fn atr(&self) -> &Atr {
        &self.atr
    }

    /// Functional descriptor of the CCID reader.
    #[must_use]
    pub const fn descriptor(&self) -> &CcidFunctionalDescriptor {
        &self.link.descriptor
    }

    /// Framing is available only after successful configuration of this activation.
    #[must_use]
    pub const fn protocol(&self) -> Option<CardProtocol> {
        if self.link.engine.is_activated() {
            self.protocol
        } else {
            None
        }
    }

    /// Configured timeout in milliseconds.
    #[must_use]
    pub const fn timeout_ms(&self) -> u32 {
        self.link.timeout_ms
    }

    /// Set transport operation timeout in milliseconds.
    pub fn set_timeout_ms(&mut self, timeout_ms: u32) {
        self.link.timeout_ms = timeout_ms;
    }

    /// Reference to underlying USB host transport.
    pub fn host(&self) -> &H {
        &self.link.host
    }

    /// Mutable reference to underlying USB host transport.
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.link.host
    }

    /// Reference to underlying CCID protocol engine.
    #[must_use]
    pub const fn engine(&self) -> &CcidEngine {
        &self.link.engine
    }

    /// Mutable reference to underlying CCID protocol engine.
    pub fn engine_mut(&mut self) -> &mut CcidEngine {
        &mut self.link.engine
    }

    /// Reset the smart card, returning its fresh ATR.
    ///
    /// If the reader slot previously encountered a timeout or I/O failure requiring recovery,
    /// an `abort()` is automatically executed first. Cutting power via `PowerOff` is best-effort
    /// (e.g. if the card was already inactive or unpowered) before re-activating via `PowerOn`.
    ///
    /// # Errors
    /// Returns `CcidError` if the abort or card power cycle fails.
    pub fn reset(&mut self) -> Result<Vec<u8>, CcidError> {
        self.protocol = None;
        if self.link.engine.needs_recovery() {
            self.abort()?;
        }
        let _ = self.execute_op(Operation::PowerOff);
        let res = self.execute_op(Operation::power_on_auto())?;
        match res {
            OperationResult::PowerOn(atr_bytes) => {
                let (atr, protocol) = self.link.activate_card(&atr_bytes)?;
                self.atr = atr;
                self.protocol = Some(protocol);
                Ok(self.atr.to_wire_bytes())
            }
            _ => Err(CcidError::ProtocolDesync(
                CcidProtocolDesync::ResetMissingAtr,
            )),
        }
    }

    /// Abort an ongoing or stalled CCID slot operation per USB-IF CCID §5.3.1.
    ///
    /// Clears `needs_recovery` on the engine, restoring the slot to an idle state
    /// capable of accepting fresh commands or power resets.
    ///
    /// # Errors
    /// Returns `CcidError` if the abort control transfer or slot status exchange fails.
    pub fn abort(&mut self) -> Result<(), CcidError> {
        let res = self.execute_op(Operation::Abort)?;
        match res {
            OperationResult::Aborted => Ok(()),
            _ => Err(CcidError::ProtocolDesync(
                CcidProtocolDesync::UnexpectedAbortOutcome,
            )),
        }
    }

    /// Explicitly disconnect and power down the active smart card session.
    ///
    /// # Errors
    /// Returns `CcidError` if the power-off operation fails.
    pub fn disconnect(&mut self) -> Result<(), CcidError> {
        if self.link.engine.is_activated() {
            self.execute_op(Operation::PowerOff)?;
        }
        Ok(())
    }

    /// Execute a direct PC_to_RDR_Secure PIN verification or modification command.
    ///
    /// Preserves protected authentication path semantics per RULE #1 and RULE #2.
    /// The host never handles plain PIN bytes.
    ///
    /// # Errors
    /// Returns `CcidError` on transmission failure, timeout, reader rejection, or protocol desync.
    pub fn secure_direct(&mut self, data: &[u8]) -> Result<ResponseApdu, CcidError> {
        if !self.link.descriptor.supports_pin_verification()
            && !self.link.descriptor.supports_pin_modification()
        {
            return Err(CcidError::UnsupportedProtocol);
        }
        let op = Operation::secure(data.to_vec());
        let raw_resp = match self.execute_op(op) {
            Ok(OperationResult::Secure(payload)) => payload,
            Ok(_) => {
                return Err(CcidError::ProtocolDesync(
                    CcidProtocolDesync::TerminatedWithoutCompletion,
                ));
            }
            Err(e) => return Err(e),
        };
        let Some((body, sw_bytes)) = raw_resp.split_last_chunk::<STATUS_BYTES_LEN>() else {
            return Err(CcidError::ProtocolDesync(
                CcidProtocolDesync::TerminatedWithoutCompletion,
            ));
        };
        let [sw1, sw2] = *sw_bytes;
        Ok(ResponseApdu {
            body: body.to_vec(),
            sw1,
            sw2,
        })
    }
}
