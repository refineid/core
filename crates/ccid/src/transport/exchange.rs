// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synchronous CCID engine execution loop and `CardTransport` APDU exchange / chaining.

use alloc::collections::VecDeque;
use refineid_apdu::iso7816::GetResponse;
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CredentialCommand, ResponseApdu, TransportOutcome,
};
use zeroize::Zeroize;

use super::protocol::{CardProtocol, UsbHostTransport, prepare_command_bytes};
use super::session::{CcidCardTransport, ReaderLink, STATUS_BYTES_LEN};
use crate::engine::{
    Action, InputEvent, IoCompletion, MonotonicTime, Operation, OperationId, OperationResult,
};
use crate::error::{CcidError, CcidIoError, CcidProtocolDesync};

/// Receive-buffer size ceiling for response concatenation (64 KiB).
const EXTENDED_RESPONSE_DATA_MAX_BYTES: usize = 1 << 16;
/// ISO 7816-3/4 status word indicating more bytes available via `GET RESPONSE`.
const SW1_BYTES_AVAILABLE: u8 = 0x61;
/// ISO 7816-4 status word indicating wrong Le length.
const SW1_WRONG_LE: u8 = 0x6C;

impl<H: UsbHostTransport> ReaderLink<H> {
    pub(super) fn run(&mut self, op: Operation) -> Result<OperationResult, CcidError> {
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
                            CcidIoError::BulkInOverflow {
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
}

impl<H: UsbHostTransport> CcidCardTransport<H> {
    // Loss of framing alone says nothing about whether the slot is empty.
    fn require_protocol(&self) -> Result<CardProtocol, CcidError> {
        self.protocol().ok_or_else(|| {
            if !self.link.engine.is_card_present() {
                CcidError::CardRemoved
            } else if !self.link.engine.is_activated() {
                CcidError::CardInactive
            } else {
                CcidError::UnsupportedProtocol
            }
        })
    }

    /// Synchronously execute a logical operation through the deterministic CCID engine.
    ///
    /// # Errors
    /// Returns `CcidError` on I/O, protocol, or reader firmware failure.
    pub fn execute_op(&mut self, op: Operation) -> Result<OperationResult, CcidError> {
        match op {
            Operation::PowerOn { .. } | Operation::PowerOff | Operation::SetParametersT0 { .. } => {
                self.protocol = None
            }
            Operation::TransferBlock { .. } | Operation::Secure { .. } => {
                self.require_protocol()?;
            }
            _ => {}
        }
        self.link.run(op)
    }

    /// Drive one logical APDU exchange, handling `SW=61xx` `GET RESPONSE` chaining.
    fn run_exchange(&mut self, apdu_bytes: &[u8]) -> Result<TransportOutcome, CcidError> {
        let op = Operation::transfer(apdu_bytes.to_vec());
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
                    self.require_protocol()?,
                    self.link.engine.exchange_level(),
                )?;
                let chain_op = Operation::transfer(get_resp_bytes);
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
            self.require_protocol()?,
            self.link.engine.exchange_level(),
        )?;
        let outcome = self.run_exchange(&prepared)?;

        // Wrong-Le single retry on opted-in case-2 commands:
        if let TransportOutcome::Response(ref resp) = outcome
            && resp.sw1 == SW1_WRONG_LE
            && let Some(corrected) = command.corrected_wrong_le(resp.sw2)
        {
            let retry_bytes = prepare_command_bytes(
                corrected.as_bytes(),
                self.require_protocol()?,
                self.link.engine.exchange_level(),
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
            let mut prepared = prepare_command_bytes(
                wire,
                self.require_protocol()?,
                self.link.engine.exchange_level(),
            )?;
            let outcome = self.run_exchange(&prepared);
            prepared.zeroize();
            outcome
        })
    }
}
