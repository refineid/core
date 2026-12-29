// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthorizationStage, OperationId, OperationProgressMessage, ProgressEvent, ProxyDispatch,
    ProxyEngineError as Error, ProxyOperationEngine, TypedMessage,
};
use crate::{CardOperation, RappTravelDocument, TravelProgress, TravelRequest, travel::Outgoing};

/// One adapter action during an approved read. The first transfer step
/// supplies the entire checked scan, never fragments from the platform.
pub enum TravelStep {
    /// Distinct chip bytes read.
    Progress(TravelProgress),
    /// The local adapter verified DG1 and all disclosed groups against EF.SOD.
    Complete(Box<RappTravelDocument>),
    /// Ready to send the next frame, still on the same insertion.
    Next,
}

impl ProxyOperationEngine {
    pub(super) fn travel_request(&self) -> Option<TravelRequest> {
        let live = self.live.as_ref()?;
        match live.request().operation {
            CardOperation::ReadTravelDocument(scan) if !live.is_terminal() => Some(scan),
            _ => None,
        }
    }

    /// Produce exactly one frame for the live, explicitly approved travel
    /// request. Recheck the insertion and continuous clock on every step.
    /// After a chunk, call with [TravelStep::Next]. Stop at the result.
    ///
    /// # Errors
    /// Refuses stale operations, invalid progress, incomplete or excessive
    /// disclosure, and attempts to restart an ongoing transfer.
    pub fn travel_step(
        &mut self,
        operation_id: OperationId,
        step: TravelStep,
        now_ms: u64,
        maximum_lifetime_ms: u64,
    ) -> Result<ProxyDispatch, Error> {
        let invalid = Error::InvalidLocalTransition;
        if self.live_mut(operation_id)?.stage() != AuthorizationStage::Executing {
            return Err(invalid);
        }
        let scan = self.travel_request().ok_or(invalid)?;
        if let Some(expired) = self.expire_due(now_ms, maximum_lifetime_ms)? {
            return Ok(expired);
        }
        match step {
            TravelStep::Progress(counts) => {
                let event = ProgressEvent::TravelRead(counts);
                self.read.report(event).map_err(|_| invalid)?;
                return Ok(ProxyDispatch::Send(TypedMessage::OperationProgress(
                    OperationProgressMessage {
                        operation_id,
                        event,
                    },
                )));
            }
            TravelStep::Complete(document) if self.outgoing.is_none() && self.read.finished() => {
                self.outgoing = Some(Outgoing::new(scan, *document).map_err(|_| invalid)?);
            }
            TravelStep::Complete(_) => return Err(invalid),
            TravelStep::Next => (),
        }
        let message = self.outgoing.as_mut().ok_or(invalid)?.next(operation_id);
        if let TypedMessage::OperationResult(result) = &message {
            self.live_mut(operation_id)?
                .finish_completed(result)
                .map_err(|_| invalid)?;
            self.outgoing = None;
        }
        Ok(ProxyDispatch::Send(message))
    }
}
