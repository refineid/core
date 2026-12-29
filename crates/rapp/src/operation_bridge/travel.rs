// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    OperationBridgeState, RappBridgeAction, RappBridgeActionKind, RappOperationBridge,
    dispatch::{decode_operation_id, live, proxy_dispatch},
};
use crate::{
    CardOperation, CertificateFingerprint, RappTravelDocument, TravelProgress, TravelRequest,
    TravelStep, bindings::RappBindingError,
};

#[uniffi::export]
impl RappOperationBridge {
    /// Local monotonic deadline for the admitted travel disclosure (§9.4).
    /// Capture this before approval and check it through transport completion.
    /// A deadline is never evidence that a request is live or authorized.
    ///
    /// # Errors
    /// Refuses a different operation, non-travel request or non-proxy session.
    pub fn travel_consent_deadline_ms(
        &self,
        operation_id: Vec<u8>,
    ) -> Result<u64, RappBindingError> {
        let operation_id = decode_operation_id(&operation_id)?;
        let state = self.lock_state()?;
        let OperationBridgeState::Proxy { live_request, .. } = &*state else {
            return Err(RappBindingError::WrongPhase);
        };
        let request = live(live_request.as_ref(), operation_id)?;
        if !matches!(request.operation, CardOperation::ReadTravelDocument(_)) {
            return Err(RappBindingError::WrongPhase);
        }
        request
            .local_deadline_ms(self.maximum_lifetime_ms)
            .map_err(|_| RappBindingError::InvalidInput)
    }

    /// Ask for selected fields on a currently advertised scanner (§9.4).
    ///
    /// # Errors
    /// Refuses ungranted, unsupported, stale or malformed selections.
    pub fn begin_read_travel_document(
        &self,
        operation_id: Vec<u8>,
        fields: u16,
        certificate_fingerprint: Option<Vec<u8>>,
        local_start_ms: u64,
        expires_after_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let fingerprint = certificate_fingerprint
            .as_deref()
            .map(CertificateFingerprint::reconstruct)
            .transpose()
            .map_err(|_| RappBindingError::InvalidInput)?;
        let scan = TravelRequest::reconstruct(fields, fingerprint)
            .map_err(|_| RappBindingError::InvalidInput)?;
        self.begin_operation(
            &operation_id,
            local_start_ms,
            expires_after_ms.min(self.maximum_lifetime_ms),
            CardOperation::ReadTravelDocument(scan),
        )
    }

    /// Report distinct bytes after travel authorization under §9.4.
    ///
    /// # Errors
    /// Refuses invalid counts or an unapproved operation.
    pub fn report_travel_progress(
        &self,
        operation_id: Vec<u8>,
        accepted: u64,
        total: u64,
        now_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let progress = TravelProgress::reconstruct(accepted, total)
            .map_err(|_| RappBindingError::InvalidInput)?;
        self.send_travel_step(&operation_id, TravelStep::Progress(progress), now_ms)
    }

    /// Begin transfer after verifying the live document and SOD hashes.
    /// Send this frame and continue while `more_travel_frames` is set.
    ///
    /// # Errors
    /// Refuses stale operations and invalid or excessive disclosures.
    pub fn complete_travel(
        &self,
        operation_id: Vec<u8>,
        document: RappTravelDocument,
        now_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.send_travel_step(
            &operation_id,
            TravelStep::Complete(Box::new(document)),
            now_ms,
        )
    }

    /// Recheck the source and request each subsequent frame in send order.
    ///
    /// # Errors
    /// Refuses an interrupted, stale or already finished transfer.
    pub fn next_travel_frame(
        &self,
        operation_id: Vec<u8>,
        now_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.send_travel_step(&operation_id, TravelStep::Next, now_ms)
    }
}

impl RappOperationBridge {
    fn send_travel_step(
        &self,
        operation_id: &[u8],
        step: TravelStep,
        now_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let operation_id = decode_operation_id(operation_id)?;
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Proxy {
                runtime,
                engine,
                live_request,
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let dispatch = engine
                .travel_step(operation_id, step, now_ms, self.maximum_lifetime_ms)
                .map_err(|_| RappBindingError::WrongPhase)?;
            let action = proxy_dispatch(runtime, engine, live_request.as_ref(), dispatch);
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        })
    }
}
