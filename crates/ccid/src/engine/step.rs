// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Main event dispatch for [`CcidEngine::step`].

use super::messages::PendingOperation;
use super::{
    ABORT_VALUE_SEQ_SHIFT, Action, CcidEngine, ChainLevel, InputEvent, IoCompletion, MonotonicTime,
    Operation, OperationId, Transition,
};
use crate::codec::{
    CCID_CONTROL_REQUEST_ABORT, CCID_CONTROL_REQUEST_TYPE, RDR_TO_PC_DATA_BLOCK,
    RDR_TO_PC_HARDWARE_ERROR, RDR_TO_PC_PARAMETERS, RDR_TO_PC_SLOT_STATUS,
    decode_interrupt_hardware_error, decode_interrupt_slot_change, encode_abort,
    encode_get_parameters, encode_get_slot_status, encode_icc_power_off, encode_icc_power_on,
    encode_secure, encode_set_parameters_t0, encode_xfr_block,
};
use crate::descriptor::{CcidExchangeLevel, MAXIMUM_CCID_COMMAND_PAYLOAD_LENGTH};
use crate::error::{CcidError, CcidIoError, CcidProtocolDesync};
use alloc::vec::Vec;
use zeroize::Zeroizing;

impl CcidEngine {
    /// Primary state transition driver.
    pub fn step(&mut self, now: MonotonicTime, event: InputEvent) -> Transition {
        let mut actions = Vec::new();
        let mut next_deadline = None;

        match event {
            InputEvent::InterruptReceived(raw_bytes) => {
                self.handle_interrupt(&raw_bytes, &mut actions);
            }
            InputEvent::Start { id, op } => {
                next_deadline = self.handle_start(now, id, op, &mut actions);
            }
            InputEvent::IoCompleted(IoCompletion::BulkOut { transferred }) => {
                self.handle_bulk_out(transferred, &mut actions);
            }
            InputEvent::IoCompleted(IoCompletion::Control) => {
                self.handle_control_completed(&mut actions);
            }
            InputEvent::IoCompleted(IoCompletion::BulkIn(frame)) => {
                next_deadline = self.handle_bulk_in(now, &frame, &mut actions);
            }
            InputEvent::IoCompleted(IoCompletion::Failure(err)) => {
                self.handle_io_failure(err, &mut actions);
            }
            InputEvent::DeadlineExpired(id) => {
                self.handle_deadline_expired(now, id, &mut actions);
            }
            InputEvent::Cancel(op_id) => {
                self.handle_cancel(op_id, &mut actions);
            }
            InputEvent::ConnectionLost => {
                self.handle_connection_lost(&mut actions);
            }
        }

        if next_deadline.is_none() && self.pending_op.is_some() {
            next_deadline = self.current_deadline;
        }

        Transition {
            actions,
            next_deadline,
        }
    }

    fn handle_interrupt(&mut self, raw_bytes: &[u8], actions: &mut Vec<Action>) {
        if raw_bytes.first() == Some(&RDR_TO_PC_HARDWARE_ERROR) {
            if let Ok(hw_err) = decode_interrupt_hardware_error(raw_bytes)
                && hw_err.slot == self.slot.as_u8()
            {
                self.needs_recovery = true;
                self.revoke_card();
                self.clear_pending_buffers();
                if let Some((op_id, _)) = self.pending_op.take() {
                    actions.push(Action::CancelTransfers);
                    actions.push(Action::Complete {
                        id: op_id,
                        result: Err(CcidError::Io(CcidIoError::ConnectionLost)),
                    });
                }
            }
        } else if let Ok(notification) =
            decode_interrupt_slot_change(raw_bytes, self.max_slot_index)
        {
            let present = notification.is_card_present(self.slot.as_u8());
            let changed = notification.has_slot_changed(self.slot.as_u8());

            if changed || present != self.card_present {
                self.card_present = present;
                self.card_gen = self.card_gen.next();

                if changed || !present {
                    self.activated = false;
                    if let Some((op_id, _)) = self.pending_op.take() {
                        self.clear_pending_buffers();
                        actions.push(Action::CancelTransfers);
                        actions.push(Action::Complete {
                            id: op_id,
                            result: Err(CcidError::CardRemoved),
                        });
                    }
                }

                actions.push(Action::PublishSlotChange {
                    slot: self.slot,
                    card_present: present,
                    card_gen: self.card_gen,
                });
            }
        }
    }

    fn handle_start(
        &mut self,
        now: MonotonicTime,
        id: OperationId,
        op: Operation,
        actions: &mut Vec<Action>,
    ) -> Option<super::Deadline> {
        if !self.connected {
            actions.push(Action::Complete {
                id,
                result: Err(CcidError::Io(CcidIoError::ConnectionLost)),
            });
            return None;
        }

        if self.needs_recovery && !matches!(op, Operation::Abort) {
            actions.push(Action::Complete {
                id,
                result: Err(CcidError::ProtocolDesync(
                    CcidProtocolDesync::SlotRecoveryRequired,
                )),
            });
            return None;
        }

        if self.pending_op.is_some() {
            actions.push(Action::Complete {
                id,
                result: Err(CcidError::ProtocolDesync(
                    CcidProtocolDesync::OperationAlreadyPending,
                )),
            });
            return self.current_deadline;
        }

        if let Operation::TransferBlock { ref data, .. } = op {
            let max_payload_bound = match self.exchange_level {
                CcidExchangeLevel::ShortAndExtendedApdu => MAXIMUM_CCID_COMMAND_PAYLOAD_LENGTH,
                _ => self.max_payload_length,
            };
            if data.len() > max_payload_bound {
                actions.push(Action::Complete {
                    id,
                    result: Err(CcidError::ApduTooLong),
                });
                return None;
            }
        }

        if let Operation::Secure { ref data, .. } = op
            && data.len() > self.max_payload_length
        {
            actions.push(Action::Complete {
                id,
                result: Err(CcidError::ApduTooLong),
            });
            return None;
        }

        self.wtx_count = 0;
        self.op_started_at = now;
        self.chain_buffer.clear();
        self.outgoing_chain.clear();
        let seq = self.allocate_seq();

        if matches!(op, Operation::Abort) {
            self.pending_op = Some((id, PendingOperation::Abort));
            self.expected_response_type = RDR_TO_PC_SLOT_STATUS;
            self.abort_drain_count = 0;
            let dl = self.arm_deadline(now.saturating_add(self.default_timeout));

            let value = (u16::from(seq) << ABORT_VALUE_SEQ_SHIFT) | self.slot.as_u16();
            actions.push(Action::SubmitControl {
                request_type: CCID_CONTROL_REQUEST_TYPE,
                request: CCID_CONTROL_REQUEST_ABORT,
                value,
                index: self.interface.as_u16(),
                data: alloc::vec![],
            });
            return Some(dl);
        }

        let (pending_kind, encoded, expected_resp) = self.encode_operation(seq, op);
        self.pending_op = Some((id, pending_kind));
        self.expected_response_type = expected_resp;
        self.expected_bulk_out_len = encoded.len();
        let dl = self.arm_deadline(now.saturating_add(self.default_timeout));

        actions.push(Action::SubmitBulkOut {
            seq,
            data: Zeroizing::new(encoded),
        });
        Some(dl)
    }

    fn encode_operation(&mut self, seq: u8, op: Operation) -> (PendingOperation, Vec<u8>, u8) {
        let slot = self.slot.as_u8();
        match op {
            Operation::PowerOn { voltage } => (
                PendingOperation::PowerOn,
                encode_icc_power_on(slot, seq, voltage.wire_byte()).to_vec(),
                RDR_TO_PC_DATA_BLOCK,
            ),
            Operation::PowerOff => (
                PendingOperation::PowerOff,
                encode_icc_power_off(slot, seq).to_vec(),
                RDR_TO_PC_SLOT_STATUS,
            ),
            Operation::GetSlotStatus => (
                PendingOperation::GetSlotStatus,
                encode_get_slot_status(slot, seq).to_vec(),
                RDR_TO_PC_SLOT_STATUS,
            ),
            Operation::GetParameters => (
                PendingOperation::GetParameters,
                encode_get_parameters(slot, seq).to_vec(),
                RDR_TO_PC_PARAMETERS,
            ),
            Operation::SetParametersT0 {
                fi_di,
                guard_time,
                waiting_integer,
                clock_stop,
                inverse_convention,
            } => (
                PendingOperation::SetParametersT0,
                encode_set_parameters_t0(
                    slot,
                    seq,
                    fi_di,
                    guard_time,
                    waiting_integer,
                    clock_stop,
                    inverse_convention,
                )
                .to_vec(),
                RDR_TO_PC_PARAMETERS,
            ),
            Operation::TransferBlock {
                b_wi,
                chain_level,
                data,
            } => self.encode_transfer_block(seq, b_wi, chain_level, &data),
            Operation::Secure {
                b_wi,
                chain_level,
                data,
            } => (
                PendingOperation::Secure,
                encode_secure(slot, seq, b_wi.as_u8(), chain_level.wire_u16(), &data),
                RDR_TO_PC_DATA_BLOCK,
            ),
            Operation::Abort => unreachable!(),
        }
    }

    fn encode_transfer_block(
        &mut self,
        seq: u8,
        b_wi: super::WaitingInteger,
        chain_level: ChainLevel,
        data: &[u8],
    ) -> (PendingOperation, Vec<u8>, u8) {
        let slot = self.slot.as_u8();
        let max_block = self.max_payload_length;
        if self.exchange_level == CcidExchangeLevel::ShortAndExtendedApdu
            && max_block > 0
            && data.len() > max_block
        {
            self.outgoing_chain.clear();
            self.pending_b_wi = b_wi;
            let first_chunk = &data[..max_block];
            let mut offset = max_block;
            while offset < data.len() {
                let end = (offset + max_block).min(data.len());
                self.outgoing_chain
                    .push_back(Zeroizing::new(data[offset..end].to_vec()));
                offset = end;
            }
            (
                PendingOperation::TransferBlock,
                encode_xfr_block(
                    slot,
                    seq,
                    b_wi.as_u8(),
                    ChainLevel::Begin.wire_u16(),
                    first_chunk,
                ),
                RDR_TO_PC_DATA_BLOCK,
            )
        } else {
            (
                PendingOperation::TransferBlock,
                encode_xfr_block(slot, seq, b_wi.as_u8(), chain_level.wire_u16(), data),
                RDR_TO_PC_DATA_BLOCK,
            )
        }
    }

    fn handle_bulk_out(&mut self, transferred: usize, actions: &mut Vec<Action>) {
        if self.pending_op.is_none() {
            return;
        }
        if transferred != self.expected_bulk_out_len {
            if let Some((op_id, _)) = self.pending_op.take() {
                self.clear_pending_buffers();
                self.needs_recovery = true;
                actions.push(Action::CancelTransfers);
                actions.push(Action::Complete {
                    id: op_id,
                    result: Err(CcidError::Io(CcidIoError::ShortWrite {
                        expected: self.expected_bulk_out_len,
                        transferred,
                    })),
                });
            }
        } else {
            actions.push(Action::SubmitBulkIn {
                buffer_size: self.bulk_in_buffer_size(),
            });
        }
    }

    fn handle_control_completed(&mut self, actions: &mut Vec<Action>) {
        if let Some((_, PendingOperation::Abort)) = self.pending_op {
            let seq = self.expected_seq;
            let encoded = encode_abort(self.slot.as_u8(), seq).to_vec();
            self.expected_bulk_out_len = encoded.len();
            actions.push(Action::SubmitBulkOut {
                seq,
                data: Zeroizing::new(encoded),
            });
        }
    }

    fn handle_io_failure(&mut self, err: CcidError, actions: &mut Vec<Action>) {
        self.clear_pending_buffers();
        if let Some((op_id, _)) = self.pending_op.take() {
            if matches!(err, CcidError::CardRemoved) {
                self.revoke_card();
            }
            if matches!(err, CcidError::Timeout | CcidError::Io(_)) {
                self.needs_recovery = true;
            }
            actions.push(Action::CancelTransfers);
            actions.push(Action::Complete {
                id: op_id,
                result: Err(err),
            });
        }
    }

    fn handle_deadline_expired(
        &mut self,
        now: MonotonicTime,
        id: super::DeadlineId,
        actions: &mut Vec<Action>,
    ) {
        if let Some(dl) = self.current_deadline
            && dl.id == id
            && now >= dl.expires_at
            && let Some((op_id, _)) = self.pending_op.take()
        {
            self.clear_pending_buffers();
            self.needs_recovery = true;
            actions.push(Action::CancelTransfers);
            actions.push(Action::Complete {
                id: op_id,
                result: Err(CcidError::Timeout),
            });
        }
    }

    fn handle_cancel(&mut self, op_id: OperationId, actions: &mut Vec<Action>) {
        if self.pending_op.as_ref().is_some_and(|(id, _)| *id == op_id) {
            self.pending_op = None;
            self.clear_pending_buffers();
            self.needs_recovery = true;
            actions.push(Action::CancelTransfers);
            actions.push(Action::Complete {
                id: op_id,
                result: Err(CcidError::Cancelled),
            });
        }
    }

    fn handle_connection_lost(&mut self, actions: &mut Vec<Action>) {
        self.connected = false;
        self.card_present = false;
        self.activated = false;
        self.clear_pending_buffers();
        if let Some((op_id, _)) = self.pending_op.take() {
            actions.push(Action::Complete {
                id: op_id,
                result: Err(CcidError::Io(CcidIoError::DeviceDisconnected)),
            });
        }
    }
}
