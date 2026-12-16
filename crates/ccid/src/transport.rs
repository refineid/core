// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CCID card transport adapter implementing [`refineid_apdu::CardTransport`].
//!
//! Connects the deterministic [`CcidEngine`] with a platform-provided
//! [`UsbHostTransport`] (e.g. Android USB Host API, libusb, or mock).
//! Handles:
//! - T=0 / T=1 APDU and TPDU preparation.
//! - ISO 7816-4 `SW=61xx` `GET RESPONSE` chaining.
//! - ISO 7816-4 `SW=6Cxx` wrong-Le single retry on eligible read commands.
//! - Single-shot credential transmission with zeroized scratch buffers.
//! - USB CCID Class-Specific Abort (§5.3.1) on timeout or cancel.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use refineid_apdu::iso7816::GetResponse;
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CredentialCommand, ResponseApdu, TransportOutcome,
};
use refineid_atr::Atr;
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{AUTOMATIC_VOLTAGE_SELECTION, DEFAULT_T0_FIDI, DEFAULT_T0_WAITING_INTEGER};
use crate::descriptor::{
    AUTOMATIC_PARAMETER_NEGOTIATION, AUTOMATIC_PPS, CcidExchangeLevel, CcidFunctionalDescriptor,
};
use crate::engine::{
    Action, CcidEngine, InputEvent, IoCompletion, MonotonicTime, Operation, OperationId,
    OperationResult,
};
use crate::error::{CcidError, CcidProtocolDesync};

/// Receive-buffer size ceiling for response concatenation (64 KiB).
const EXTENDED_RESPONSE_DATA_MAX_BYTES: usize = 1 << 16;
/// ISO 7816-3/4 status word indicating more bytes available via `GET RESPONSE`.
const SW1_BYTES_AVAILABLE: u8 = 0x61;
/// ISO 7816-4 status word indicating wrong Le length.
const SW1_WRONG_LE: u8 = 0x6C;
/// Default timeout for CCID transport operations in milliseconds.
const DEFAULT_TRANSPORT_TIMEOUT_MS: u32 = 5000;
/// Default waiting integer for direct commands (0 = use reader/card default).
const DEFAULT_B_WI: u8 = 0;
/// Default level parameter for unfragmented direct commands (aliases protocol `W_LEVEL_NONE`).
const DEFAULT_W_LEVEL_PARAMETER: u16 = crate::engine::W_LEVEL_NONE;
/// Length of ISO 7816-4 status word bytes (SW1, SW2).
const STATUS_BYTES_LEN: usize = 2;

/// USB Host Transport interface implemented by platform drivers (Android USB Host, libusb, etc.).
pub trait UsbHostTransport {
    /// Send data to Bulk-OUT endpoint.
    ///
    /// # Errors
    /// Returns `CcidError` on USB transmission failure or timeout.
    fn bulk_out(&mut self, endpoint: u8, data: &[u8], timeout_ms: u32) -> Result<usize, CcidError>;

    /// Receive data from Bulk-IN endpoint.
    ///
    /// # Errors
    /// Returns `CcidError` on USB reception failure or timeout.
    fn bulk_in(
        &mut self,
        endpoint: u8,
        buffer: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, CcidError>;

    /// Issue USB Control Transfer (used for CCID class-specific requests like ABORT).
    ///
    /// # Errors
    /// Returns `CcidError` on control transfer failure or timeout.
    fn control_transfer(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, CcidError>;
}

/// Smart card communication protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardProtocol {
    /// ISO/IEC 7816-3 T=0 (character / half-duplex byte transmission).
    T0,
    /// ISO/IEC 7816-3 T=1 (half-duplex block transmission).
    T1,
}

impl CardProtocol {
    /// Deduce protocol from parsed ATR.
    #[must_use]
    pub fn from_atr(atr: &Atr) -> Self {
        let has_t1 = atr
            .interface_groups()
            .iter()
            .any(|g| g.td().is_some_and(|td| td.protocol_indicator() == 1));
        if has_t1 { Self::T1 } else { Self::T0 }
    }
}

/// Convert one short ISO 7816 case-4 command into the case-3 command
/// CCID / PC-SC drivers expect for T=0. The card then announces the response
/// with 61xx, which continues with GET RESPONSE.
fn t0_case3_from_short_case4(apdu: &[u8]) -> Option<Vec<u8>> {
    const HEADER_AND_LC_BYTES: usize = 5;
    const TRAILING_LE_BYTES: usize = 1;

    let lc = usize::from(*apdu.get(4)?);
    if lc == 0 {
        return None;
    }
    let case4_len = HEADER_AND_LC_BYTES
        .checked_add(lc)?
        .checked_add(TRAILING_LE_BYTES)?;
    if apdu.len() != case4_len {
        return None;
    }
    Some(apdu[..apdu.len() - 1].to_vec())
}

/// Prepare outgoing command bytes according to card protocol and CCID exchange level.
///
/// Per USB-IF CCID Rev 1.1 §6.1.4:
/// - In TPDU and Character exchange modes, the host formats T=0 command headers (5-byte CLA, INS, P1, P2, P3).
///   Short Case-4 commands are converted to Case-3 headers for execution, with trailing data read via `GET RESPONSE`.
/// - T=1 in Character or TPDU mode requires transport-level block framing (NAD, PCB, LEN, EDC) and is
///   rejected with [`CcidError::UnsupportedProtocol`] unless APDU-level framing is provided by the reader.
fn prepare_command_bytes(
    apdu: &[u8],
    protocol: CardProtocol,
    exchange_level: CcidExchangeLevel,
) -> Result<Vec<u8>, CcidError> {
    if (exchange_level == CcidExchangeLevel::Tpdu || exchange_level == CcidExchangeLevel::Character)
        && protocol == CardProtocol::T1
    {
        return Err(CcidError::UnsupportedProtocol);
    }
    if protocol == CardProtocol::T0
        && (exchange_level == CcidExchangeLevel::Tpdu
            || exchange_level == CcidExchangeLevel::Character)
        && let Some(case3) = t0_case3_from_short_case4(apdu)
    {
        return Ok(case3);
    }
    Ok(apdu.to_vec())
}

/// Smart card transport adapter over USB CCID.
pub struct CcidCardTransport<H: UsbHostTransport> {
    host: H,
    engine: CcidEngine,
    descriptor: CcidFunctionalDescriptor,
    bulk_out_endpoint: u8,
    bulk_in_endpoint: u8,
    atr: Atr,
    protocol: CardProtocol,
    next_op_id: u64,
    timeout_ms: u32,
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
        let engine = CcidEngine::new(interface_number, b_slot, 1, descriptor);
        let mut transport = Self {
            host,
            engine,
            descriptor: descriptor.clone(),
            bulk_out_endpoint,
            bulk_in_endpoint,
            // Transient placeholder ATR; immediately overwritten by the real parsed ATR from PowerOn below.
            atr: Atr::new([0x3B, 0x00])?,
            protocol: CardProtocol::T0,
            next_op_id: 1,
            timeout_ms: DEFAULT_TRANSPORT_TIMEOUT_MS,
        };

        let res = transport.execute_op(Operation::PowerOn {
            voltage: AUTOMATIC_VOLTAGE_SELECTION,
        })?;

        match res {
            OperationResult::PowerOn(atr_bytes) => {
                let parsed = Atr::new(&atr_bytes)?;
                let proto = CardProtocol::from_atr(&parsed);
                match proto {
                    CardProtocol::T0 => {
                        if !descriptor.supports_t0() {
                            return Err(CcidError::UnsupportedProtocol);
                        }
                    }
                    CardProtocol::T1 => {
                        if !descriptor.supports_t1() {
                            return Err(CcidError::UnsupportedProtocol);
                        }
                    }
                }
                transport.protocol = proto;
                transport.configure_parameters(&parsed)?;
                transport.atr = parsed;
                Ok(transport)
            }
            _ => Err(CcidError::ProtocolDesync(
                CcidProtocolDesync::PowerOnMissingAtr,
            )),
        }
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
            host,
            engine,
            descriptor,
            bulk_out_endpoint,
            bulk_in_endpoint,
            atr,
            protocol,
            next_op_id: 1,
            timeout_ms: DEFAULT_TRANSPORT_TIMEOUT_MS,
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
        &self.descriptor
    }

    /// Smart card communication protocol.
    #[must_use]
    pub const fn protocol(&self) -> CardProtocol {
        self.protocol
    }

    /// Configured timeout in milliseconds.
    #[must_use]
    pub const fn timeout_ms(&self) -> u32 {
        self.timeout_ms
    }

    /// Set transport operation timeout in milliseconds.
    pub fn set_timeout_ms(&mut self, timeout_ms: u32) {
        self.timeout_ms = timeout_ms;
    }

    /// Reference to underlying USB host transport.
    pub fn host(&self) -> &H {
        &self.host
    }

    /// Mutable reference to underlying USB host transport.
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    /// Reference to underlying CCID protocol engine.
    #[must_use]
    pub const fn engine(&self) -> &CcidEngine {
        &self.engine
    }

    /// Mutable reference to underlying CCID protocol engine.
    pub fn engine_mut(&mut self) -> &mut CcidEngine {
        &mut self.engine
    }

    /// Apply communication parameters for T=0 protocol if reader requires manual configuration.
    fn configure_parameters(&mut self, parsed: &Atr) -> Result<(), CcidError> {
        if !self.descriptor.automatic_parameter_configuration() && self.protocol == CardProtocol::T0
        {
            let (fi_di, guard_time, waiting_integer) =
                if let Some(g1) = parsed.interface_groups().first() {
                    let has_pps = self.descriptor.features()
                        & (AUTOMATIC_PARAMETER_NEGOTIATION | AUTOMATIC_PPS)
                        != 0;
                    let in_specific_mode = parsed
                        .interface_groups()
                        .get(1)
                        .and_then(|g2| g2.ta())
                        .is_some();
                    let fi_di = if in_specific_mode || has_pps {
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

            self.execute_op(Operation::SetParametersT0 {
                fi_di,
                guard_time,
                waiting_integer,
                clock_stop: 0,
                inverse_convention,
            })?;
        }
        Ok(())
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
        if self.engine.needs_recovery() {
            self.abort()?;
        }
        let _ = self.execute_op(Operation::PowerOff);
        let res = self.execute_op(Operation::PowerOn {
            voltage: AUTOMATIC_VOLTAGE_SELECTION,
        })?;
        match res {
            OperationResult::PowerOn(atr_bytes) => match Atr::new(&atr_bytes) {
                Ok(parsed) => {
                    let proto = CardProtocol::from_atr(&parsed);
                    match proto {
                        CardProtocol::T0 => {
                            if !self.descriptor.supports_t0() {
                                return Err(CcidError::UnsupportedProtocol);
                            }
                        }
                        CardProtocol::T1 => {
                            if !self.descriptor.supports_t1() {
                                return Err(CcidError::UnsupportedProtocol);
                            }
                        }
                    }
                    self.protocol = proto;
                    self.configure_parameters(&parsed)?;
                    let wire = parsed.to_wire_bytes();
                    self.atr = parsed;
                    Ok(wire)
                }
                Err(e) => {
                    self.engine.mark_deactivated();
                    Err(CcidError::from(e))
                }
            },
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
        if self.engine.is_activated() {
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
        if !self.descriptor.supports_pin_verification()
            && !self.descriptor.supports_pin_modification()
        {
            return Err(CcidError::UnsupportedProtocol);
        }
        let op = Operation::Secure {
            b_wi: DEFAULT_B_WI,
            w_level_parameter: DEFAULT_W_LEVEL_PARAMETER,
            data: Zeroizing::new(data.to_vec()),
        };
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

    /// Synchronously execute a logical operation through the deterministic CCID engine.
    ///
    /// # Errors
    /// Returns `CcidError` on I/O, protocol, or reader firmware failure.
    pub fn execute_op(&mut self, op: Operation) -> Result<OperationResult, CcidError> {
        let op_id = OperationId(self.next_op_id);
        self.next_op_id = self.next_op_id.wrapping_add(1);

        let start_instant = std::time::Instant::now();
        let get_now = |start: std::time::Instant| -> MonotonicTime {
            MonotonicTime(start.elapsed().as_millis() as u64)
        };

        let now = get_now(start_instant);
        let transition = self.engine.step(now, InputEvent::Start { id: op_id, op });
        let mut current_deadline = transition.next_deadline;

        let mut queue = VecDeque::new();
        for action in transition.actions {
            queue.push_back(action);
        }

        while let Some(action) = queue.pop_front() {
            let now = get_now(start_instant);
            if let Some(dl) = current_deadline.filter(|dl| {
                !matches!(action, Action::CancelTransfers | Action::Complete { .. })
                    && now.0 >= dl.expires_at.0
            }) {
                let next = self.engine.step(now, InputEvent::DeadlineExpired(dl.id));
                current_deadline = next.next_deadline;
                for a in next.actions {
                    queue.push_back(a);
                }
                continue;
            }

            let transfer_timeout = if let Some(dl) = current_deadline {
                let remaining_ms = (dl.expires_at.0.saturating_sub(now.0)) as u32;
                self.timeout_ms.min(remaining_ms).max(1)
            } else {
                self.timeout_ms
            };

            match action {
                Action::SubmitBulkOut { mut data, .. } => {
                    let res = self
                        .host
                        .bulk_out(self.bulk_out_endpoint, &data, transfer_timeout);
                    data.zeroize();
                    let ev = match res {
                        Ok(transferred) => {
                            InputEvent::IoCompleted(IoCompletion::BulkOut { transferred })
                        }
                        Err(e) => InputEvent::IoCompleted(IoCompletion::Failure(e)),
                    };
                    let now = get_now(start_instant);
                    let next = self.engine.step(now, ev);
                    current_deadline = next.next_deadline;
                    for a in next.actions {
                        queue.push_back(a);
                    }
                }
                Action::SubmitBulkIn { buffer_size } => {
                    let mut buf = alloc::vec![0_u8; buffer_size];
                    let res = self
                        .host
                        .bulk_in(self.bulk_in_endpoint, &mut buf, transfer_timeout);
                    let ev = match res {
                        Ok(len) if len <= buf.len() => {
                            buf.truncate(len);
                            InputEvent::IoCompleted(IoCompletion::BulkIn(buf))
                        }
                        Ok(len) => InputEvent::IoCompleted(IoCompletion::Failure(CcidError::Io(
                            crate::error::CcidIoError::BulkInOverflow {
                                reported: len,
                                capacity: buf.len(),
                            },
                        ))),
                        Err(e) => InputEvent::IoCompleted(IoCompletion::Failure(e)),
                    };
                    let now = get_now(start_instant);
                    let next = self.engine.step(now, ev);
                    current_deadline = next.next_deadline;
                    for a in next.actions {
                        queue.push_back(a);
                    }
                }
                Action::SubmitControl {
                    request_type,
                    request,
                    value,
                    index,
                    mut data,
                } => {
                    let res = self.host.control_transfer(
                        request_type,
                        request,
                        value,
                        index,
                        &mut data,
                        transfer_timeout,
                    );
                    let ev = match res {
                        Ok(_) => InputEvent::IoCompleted(IoCompletion::Control),
                        Err(e) => InputEvent::IoCompleted(IoCompletion::Failure(e)),
                    };
                    let now = get_now(start_instant);
                    let next = self.engine.step(now, ev);
                    current_deadline = next.next_deadline;
                    for a in next.actions {
                        queue.push_back(a);
                    }
                }
                Action::CancelTransfers => {
                    current_deadline = None;
                    queue.retain(|a| matches!(a, Action::Complete { .. }));
                }
                Action::Complete { id, result } => {
                    if id == op_id {
                        queue.clear();
                        return result;
                    }
                }
                Action::PublishSlotChange { .. } => {}
            }
        }

        Err(CcidError::ProtocolDesync(
            CcidProtocolDesync::TerminatedWithoutCompletion,
        ))
    }

    /// Drive one logical APDU exchange, handling `SW=61xx` `GET RESPONSE` chaining.
    fn run_exchange(&mut self, apdu_bytes: &[u8]) -> Result<TransportOutcome, CcidError> {
        let op = Operation::TransferBlock {
            b_wi: DEFAULT_B_WI,
            w_level_parameter: DEFAULT_W_LEVEL_PARAMETER,
            data: Zeroizing::new(apdu_bytes.to_vec()),
        };
        let raw_resp = match self.execute_op(op) {
            Ok(OperationResult::TransferBlock(data)) => data,
            Ok(_) => return Ok(TransportOutcome::ProtocolDesync),
            Err(CcidError::CardRemoved) => return Ok(TransportOutcome::NoCard),
            Err(CcidError::Timeout) => return Ok(TransportOutcome::TimeoutUnknownState),
            Err(e) => return Err(e),
        };

        let Some((body, sw_bytes)) = raw_resp.split_last_chunk::<STATUS_BYTES_LEN>() else {
            return Ok(TransportOutcome::ProtocolDesync);
        };
        let [sw1, sw2] = *sw_bytes;

        if sw1 == SW1_BYTES_AVAILABLE {
            let mut combined = body.to_vec();
            let mut next_le = sw2;
            let mut chained_sw1;
            let mut chained_sw2;
            let mut chain_iterations: usize = 0;
            let mut consecutive_wrong_le: usize = 0;
            const MAX_CHAIN_ITERATIONS: usize = 256;
            const MAX_CONSECUTIVE_WRONG_LE: usize = 2;
            loop {
                chain_iterations = chain_iterations.saturating_add(1);
                if chain_iterations > MAX_CHAIN_ITERATIONS {
                    return Err(CcidError::ProtocolDesync(
                        CcidProtocolDesync::ChainingIterationLimitExceeded,
                    ));
                }
                let get_resp = GetResponse {
                    class: ApduClass::Plain,
                    le: next_le,
                }
                .into_apdu();
                let get_resp_bytes = prepare_command_bytes(
                    get_resp.as_bytes(),
                    self.protocol,
                    self.engine.exchange_level(),
                )?;
                let chain_op = Operation::TransferBlock {
                    b_wi: DEFAULT_B_WI,
                    w_level_parameter: DEFAULT_W_LEVEL_PARAMETER,
                    data: Zeroizing::new(get_resp_bytes),
                };
                let chain_raw = match self.execute_op(chain_op) {
                    Ok(OperationResult::TransferBlock(data)) => data,
                    Ok(_) => return Ok(TransportOutcome::ProtocolDesync),
                    Err(CcidError::CardRemoved) => return Ok(TransportOutcome::NoCard),
                    Err(CcidError::Timeout) => return Ok(TransportOutcome::TimeoutUnknownState),
                    Err(e) => return Err(e),
                };
                let Some((chain_body, chain_sw)) = chain_raw.split_last_chunk::<STATUS_BYTES_LEN>()
                else {
                    return Ok(TransportOutcome::ProtocolDesync);
                };
                let progressed = !chain_body.is_empty();
                let next_len = combined.len().saturating_add(chain_body.len());
                if next_len > EXTENDED_RESPONSE_DATA_MAX_BYTES {
                    return Err(CcidError::ProtocolDesync(
                        CcidProtocolDesync::ChainExceededCapacity,
                    ));
                }
                combined.extend_from_slice(chain_body);
                [chained_sw1, chained_sw2] = *chain_sw;
                if chained_sw1 == SW1_BYTES_AVAILABLE {
                    consecutive_wrong_le = 0;
                    if !progressed {
                        return Err(CcidError::ProtocolDesync(CcidProtocolDesync::StalledChain));
                    }
                    next_le = chained_sw2;
                    continue;
                }
                if chained_sw1 == SW1_WRONG_LE {
                    consecutive_wrong_le = consecutive_wrong_le.saturating_add(1);
                    if consecutive_wrong_le > MAX_CONSECUTIVE_WRONG_LE {
                        return Err(CcidError::ProtocolDesync(
                            CcidProtocolDesync::RepeatedWrongLe,
                        ));
                    }
                    next_le = chained_sw2;
                    continue;
                }
                break;
            }
            return Ok(TransportOutcome::Response(ResponseApdu {
                body: combined,
                sw1: chained_sw1,
                sw2: chained_sw2,
            }));
        }

        Ok(TransportOutcome::Response(ResponseApdu {
            body: body.to_vec(),
            sw1,
            sw2,
        }))
    }
}

impl<H: UsbHostTransport> CardTransport for CcidCardTransport<H> {
    type Error = CcidError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let prepared = prepare_command_bytes(
            command.as_bytes(),
            self.protocol,
            self.engine.exchange_level(),
        )?;
        let outcome = self.run_exchange(&prepared)?;

        // Wrong-Le single retry on opted-in case-2 commands:
        if let TransportOutcome::Response(ref resp) = outcome
            && resp.sw1 == SW1_WRONG_LE
            && let Some(corrected) = command.corrected_wrong_le(resp.sw2)
        {
            let retry_bytes = prepare_command_bytes(
                corrected.as_bytes(),
                self.protocol,
                self.engine.exchange_level(),
            )?;
            return self.run_exchange(&retry_bytes);
        }

        Ok(outcome)
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        command.expose_wire(|wire| {
            let mut prepared =
                prepare_command_bytes(wire, self.protocol, self.engine.exchange_level())?;
            let outcome = self.run_exchange(&prepared);
            prepared.zeroize();
            outcome
        })
    }
}

/// Best-effort card teardown and power-off upon transport disposal (§6.1.2).
///
/// Deterministic teardown should always prefer explicit [`CcidCardTransport::disconnect`].
/// This [`Drop`] implementation provides defensive fallback cleanup to ensure
/// the card is powered down if the transport goes out of scope unexpectedly.
/// Errors during drop are ignored, and USB teardown is skipped during unwinding.
impl<H: UsbHostTransport> Drop for CcidCardTransport<H> {
    fn drop(&mut self) {
        if !std::thread::panicking() && self.engine.is_activated() {
            let _ = self.execute_op(Operation::PowerOff);
        }
    }
}

#[cfg(test)]
mod tests;
