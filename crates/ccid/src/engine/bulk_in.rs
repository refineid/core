// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bulk-IN response frame handling for [`CcidEngine`].

use super::messages::PendingOperation;
use super::{
    Action, CcidEngine, ChainLevel, Deadline, MAX_ABORT_DRAIN_ATTEMPTS, MAX_TIME_EXTENSION_WALL_MS,
    MAX_TIME_EXTENSIONS, MonotonicTime, OperationId, OperationResult, WaitingInteger,
};
use crate::codec::{
    CHAIN_COMMAND_CONTINUATION_EXPECTED, CardStatus, CcidResponse, ChainParameter,
    MAX_RESPONSE_PAYLOAD_SIZE, decode_response, encode_xfr_block,
};
use crate::error::{CcidError, CcidProtocolDesync};
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// Maximum total fragments (Begin + Continue + End) accepted in one
/// reader-to-host CCID chain (local DoS bound).
const MAX_CHAIN_FRAGMENTS: usize = 1024;
/// Maximum consecutive empty fragments tolerated before aborting a stalled chain.
const MAX_CONSECUTIVE_EMPTY_CHAIN_FRAGMENTS: usize = 4;

/// USB-IF CCID 1.1, Table 6.1-2. ICC_MUTE also covers a present card
/// that timed out. Only an explicitly empty slot permits a different reader.
const ICC_MUTE: i8 = -2;

impl CcidEngine {
    pub(super) fn handle_bulk_in(
        &mut self,
        now: MonotonicTime,
        frame: &[u8],
        actions: &mut Vec<Action>,
    ) -> Option<Deadline> {
        let (op_id, pending) = self.pending_op.take()?;

        match decode_response(
            frame,
            self.expected_response_type,
            self.slot.as_u8(),
            self.expected_seq,
        ) {
            Ok(CcidResponse::TimeExtension { multiplier, .. }) => {
                self.handle_time_extension(now, op_id, pending, multiplier, actions)
            }
            Ok(CcidResponse::DataBlock {
                card_status,
                chain_parameter,
                payload,
            }) => self.handle_data_block(
                now,
                op_id,
                pending,
                card_status,
                chain_parameter,
                payload,
                actions,
            ),
            Ok(CcidResponse::SlotStatus { card_status, .. }) => {
                self.handle_slot_status(op_id, pending, card_status, actions);
                None
            }
            Ok(CcidResponse::Parameters {
                card_status,
                payload,
                protocol_num,
            }) => {
                self.handle_parameters(op_id, pending, card_status, protocol_num, payload, actions);
                None
            }
            Ok(CcidResponse::CommandFailure {
                card_status,
                error_code,
            }) => {
                if card_status == CardStatus::NotPresent {
                    self.revoke_card();
                } else if card_status == CardStatus::Inactive
                    && matches!(pending, PendingOperation::PowerOn)
                {
                    self.note_inactive_card();
                }
                let error = match (pending, card_status, error_code) {
                    (PendingOperation::PowerOn, CardStatus::NotPresent, ICC_MUTE) => {
                        CcidError::CardRemoved
                    }
                    _ => CcidError::CommandFailed { error_code },
                };
                self.clear_pending_buffers();
                actions.push(Action::Complete {
                    id: op_id,
                    result: Err(error),
                });
                None
            }
            Err(err) => {
                if matches!(pending, PendingOperation::Abort)
                    && self.abort_drain_count < MAX_ABORT_DRAIN_ATTEMPTS
                {
                    self.abort_drain_count = self.abort_drain_count.saturating_add(1);
                    self.pending_op = Some((op_id, pending));
                    actions.push(Action::SubmitBulkIn {
                        buffer_size: self.bulk_in_buffer_size(),
                    });
                } else {
                    self.clear_pending_buffers();
                    self.needs_recovery = true;
                    actions.push(Action::Complete {
                        id: op_id,
                        result: Err(err),
                    });
                }
                None
            }
        }
    }

    fn note_inactive_card(&mut self) {
        self.card_present = true;
        self.mark_deactivated();
    }

    fn handle_time_extension(
        &mut self,
        now: MonotonicTime,
        op_id: OperationId,
        pending: PendingOperation,
        multiplier: u8,
        actions: &mut Vec<Action>,
    ) -> Option<Deadline> {
        self.wtx_count = self.wtx_count.saturating_add(1);
        let extension = self.waiting_unit().saturating_mul(u64::from(multiplier));
        let extended_until = now.saturating_add(extension);
        let waited = extended_until.elapsed_since(self.op_started_at);
        if self.wtx_count > MAX_TIME_EXTENSIONS || waited.as_millis() > MAX_TIME_EXTENSION_WALL_MS {
            self.clear_pending_buffers();
            self.needs_recovery = true;
            actions.push(Action::CancelTransfers);
            actions.push(Action::Complete {
                id: op_id,
                result: Err(CcidError::Timeout),
            });
            return None;
        }
        self.pending_op = Some((op_id, pending));
        let dl = self.arm_deadline(extended_until);
        actions.push(Action::SubmitBulkIn {
            buffer_size: self.bulk_in_buffer_size(),
        });
        Some(dl)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_data_block(
        &mut self,
        now: MonotonicTime,
        op_id: OperationId,
        pending: PendingOperation,
        card_status: CardStatus,
        chain_parameter: ChainParameter,
        payload: Vec<u8>,
        actions: &mut Vec<Action>,
    ) -> Option<Deadline> {
        let error = match (card_status, &pending) {
            (CardStatus::NotPresent, _) => {
                self.revoke_card();
                Some(CcidError::CardRemoved)
            }
            (CardStatus::Inactive, PendingOperation::PowerOn) => {
                self.note_inactive_card();
                Some(CcidError::CardInactive)
            }
            _ => None,
        };
        if let Some(error) = error {
            self.clear_pending_buffers();
            actions.push(Action::Complete {
                id: op_id,
                result: Err(error),
            });
            return None;
        }

        match chain_parameter {
            ChainParameter::Begin => {
                if self.chain_buffer.is_some() {
                    return self.fail_chain_desync(
                        op_id,
                        CcidProtocolDesync::ChainBeginAlreadyOpen,
                        actions,
                    );
                }
                // Preallocate full response bound once so chained appends never
                // reallocate and strand partial response bytes on the heap.
                self.chain_buffer = Some(Zeroizing::new(Vec::with_capacity(
                    MAX_RESPONSE_PAYLOAD_SIZE,
                )));
                self.chain_fragment_count = 0;
                self.chain_empty_fragments = 0;
                self.append_chain_and_request_next(op_id, pending, &payload, actions);
                None
            }
            ChainParameter::Continue => {
                if self.chain_buffer.is_none() {
                    return self.fail_chain_desync(
                        op_id,
                        CcidProtocolDesync::ChainContinueWithoutBegin,
                        actions,
                    );
                }
                self.append_chain_and_request_next(op_id, pending, &payload, actions);
                None
            }
            ChainParameter::End => {
                let Some(mut combined) = self.chain_buffer.take() else {
                    return self.fail_chain_desync(
                        op_id,
                        CcidProtocolDesync::ChainEndWithoutBegin,
                        actions,
                    );
                };
                self.chain_fragment_count = self.chain_fragment_count.saturating_add(1);
                if self.chain_fragment_count > MAX_CHAIN_FRAGMENTS {
                    return self.fail_chain_desync(
                        op_id,
                        CcidProtocolDesync::ChainFragmentLimitExceeded,
                        actions,
                    );
                }
                if combined.len().saturating_add(payload.len()) > MAX_RESPONSE_PAYLOAD_SIZE {
                    self.clear_pending_buffers();
                    actions.push(Action::Complete {
                        id: op_id,
                        result: Err(CcidError::ResponseLengthOutOfRange),
                    });
                    return None;
                }
                combined.extend_from_slice(&payload);
                self.finish_data_block(op_id, pending, core::mem::take(&mut *combined), actions);
                None
            }
            ChainParameter::Complete => {
                if self.chain_buffer.is_some() {
                    return self.fail_chain_desync(
                        op_id,
                        CcidProtocolDesync::ChainCompleteWhileOpen,
                        actions,
                    );
                }
                if payload.len() > MAX_RESPONSE_PAYLOAD_SIZE {
                    self.clear_pending_buffers();
                    actions.push(Action::Complete {
                        id: op_id,
                        result: Err(CcidError::ResponseLengthOutOfRange),
                    });
                    return None;
                }
                self.finish_data_block(op_id, pending, payload, actions);
                None
            }
            ChainParameter::CommandContinuationExpected => {
                self.send_next_outgoing_chunk(now, op_id, pending, actions)
            }
        }
    }

    fn fail_chain_desync(
        &mut self,
        op_id: OperationId,
        desync: CcidProtocolDesync,
        actions: &mut Vec<Action>,
    ) -> Option<Deadline> {
        self.clear_pending_buffers();
        self.needs_recovery = true;
        actions.push(Action::Complete {
            id: op_id,
            result: Err(CcidError::ProtocolDesync(desync)),
        });
        None
    }

    fn append_chain_and_request_next(
        &mut self,
        op_id: OperationId,
        pending: PendingOperation,
        payload: &[u8],
        actions: &mut Vec<Action>,
    ) {
        self.chain_fragment_count = self.chain_fragment_count.saturating_add(1);
        if payload.is_empty() {
            self.chain_empty_fragments = self.chain_empty_fragments.saturating_add(1);
        } else {
            self.chain_empty_fragments = 0;
        }
        if self.chain_fragment_count > MAX_CHAIN_FRAGMENTS
            || self.chain_empty_fragments > MAX_CONSECUTIVE_EMPTY_CHAIN_FRAGMENTS
        {
            self.fail_chain_desync(
                op_id,
                CcidProtocolDesync::ChainFragmentLimitExceeded,
                actions,
            );
            return;
        }

        let buf = self
            .chain_buffer
            .get_or_insert_with(|| Zeroizing::new(Vec::with_capacity(MAX_RESPONSE_PAYLOAD_SIZE)));
        if buf.len().saturating_add(payload.len()) > MAX_RESPONSE_PAYLOAD_SIZE {
            self.clear_pending_buffers();
            actions.push(Action::Complete {
                id: op_id,
                result: Err(CcidError::ResponseLengthOutOfRange),
            });
            return;
        }
        buf.extend_from_slice(payload);
        let seq = self.allocate_seq();
        self.pending_op = Some((op_id, pending));
        let cmd = encode_xfr_block(
            self.slot.as_u8(),
            seq,
            WaitingInteger::DEFAULT.as_u8(),
            u16::from(CHAIN_COMMAND_CONTINUATION_EXPECTED),
            &[],
        );
        self.expected_bulk_out_len = cmd.len();
        actions.push(Action::SubmitBulkOut {
            seq,
            data: Zeroizing::new(cmd),
        });
    }

    fn finish_data_block(
        &mut self,
        op_id: OperationId,
        pending: PendingOperation,
        payload: Vec<u8>,
        actions: &mut Vec<Action>,
    ) {
        let result = match pending {
            PendingOperation::PowerOn => {
                self.activated = true;
                self.card_present = true;
                Ok(OperationResult::PowerOn(payload))
            }
            PendingOperation::TransferBlock => Ok(OperationResult::TransferBlock(payload)),
            PendingOperation::Secure => Ok(OperationResult::Secure(payload)),
            _ => Ok(OperationResult::PowerOn(payload)),
        };
        self.clear_pending_buffers();
        actions.push(Action::Complete { id: op_id, result });
    }

    fn send_next_outgoing_chunk(
        &mut self,
        now: MonotonicTime,
        op_id: OperationId,
        pending: PendingOperation,
        actions: &mut Vec<Action>,
    ) -> Option<Deadline> {
        let Some(next_chunk) = self.outgoing_chain.pop_front() else {
            self.clear_pending_buffers();
            actions.push(Action::Complete {
                id: op_id,
                result: Err(CcidError::ProtocolDesync(
                    CcidProtocolDesync::UnexpectedCommandContinuation,
                )),
            });
            return None;
        };

        let level = if self.outgoing_chain.is_empty() {
            ChainLevel::End
        } else {
            ChainLevel::Continue
        };
        let seq = self.allocate_seq();
        self.pending_op = Some((op_id, pending));
        let cmd = encode_xfr_block(
            self.slot.as_u8(),
            seq,
            self.pending_b_wi.as_u8(),
            level.wire_u16(),
            &next_chunk,
        );
        self.expected_bulk_out_len = cmd.len();
        let dl = self.arm_deadline(now.saturating_add(self.default_timeout));
        actions.push(Action::SubmitBulkOut {
            seq,
            data: Zeroizing::new(cmd),
        });
        Some(dl)
    }

    fn handle_slot_status(
        &mut self,
        op_id: OperationId,
        pending: PendingOperation,
        card_status: CardStatus,
        actions: &mut Vec<Action>,
    ) {
        let present = card_status == CardStatus::Active || card_status == CardStatus::Inactive;
        if !present && self.card_present {
            self.activated = false;
            self.card_gen = self.card_gen.next();
        }
        self.card_present = present;
        self.clear_pending_buffers();
        let result = match pending {
            PendingOperation::PowerOff => {
                self.activated = false;
                Ok(OperationResult::PowerOff)
            }
            PendingOperation::Abort => {
                self.needs_recovery = false;
                Ok(OperationResult::Aborted)
            }
            _ => Ok(OperationResult::SlotStatus {
                card_present: present,
            }),
        };
        actions.push(Action::Complete { id: op_id, result });
    }

    fn handle_parameters(
        &mut self,
        op_id: OperationId,
        pending: PendingOperation,
        card_status: CardStatus,
        protocol_num: u8,
        payload: Vec<u8>,
        actions: &mut Vec<Action>,
    ) {
        const T0_PROTOCOL_NUM: u8 = 0;
        if card_status == CardStatus::NotPresent {
            self.revoke_card();
        }
        self.clear_pending_buffers();
        let result = match pending {
            PendingOperation::SetParametersT0 if card_status == CardStatus::NotPresent => {
                Err(CcidError::CardRemoved)
            }
            PendingOperation::SetParametersT0 if card_status == CardStatus::Inactive => {
                self.note_inactive_card();
                Err(CcidError::CardInactive)
            }
            PendingOperation::SetParametersT0 if protocol_num != T0_PROTOCOL_NUM => {
                Err(CcidError::UnsupportedProtocol)
            }
            PendingOperation::SetParametersT0 => Ok(OperationResult::ParametersSet),
            _ => Ok(OperationResult::Parameters(payload)),
        };
        actions.push(Action::Complete { id: op_id, result });
    }
}
