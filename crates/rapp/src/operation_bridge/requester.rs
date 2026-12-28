// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Requester-side operation entry points on [`RappOperationBridge`].

use super::{
    EndedOperation, OperationBridgeState, RappBridgeAction, RappCardKeyProfile,
    RappOperationBridge, RappSignatureAlgorithm, dispatch::decode_operation_id,
};
use crate::{
    CardOperation, CertificateKind, ContainedFiles, DisplayText, OperationRequest, ProfileName,
    RequesterEngineError, bindings::RappBindingError,
};

#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
impl RappOperationBridge {
    /// Begin a card inspection.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, an ungranted profile, or the
    /// wrong protocol phase.
    pub fn begin_inspect_card(
        &self,
        operation_id: Vec<u8>,
        local_start_ms: u64,
        expires_after_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.begin_operation(
            &operation_id,
            local_start_ms,
            expires_after_ms,
            CardOperation::InspectCard,
        )
    }

    /// Begin a cardholder identity read.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, an ungranted profile, or the
    /// wrong protocol phase.
    pub fn begin_read_identity(
        &self,
        operation_id: Vec<u8>,
        local_start_ms: u64,
        expires_after_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.begin_operation(
            &operation_id,
            local_start_ms,
            expires_after_ms,
            CardOperation::ReadIdentity,
        )
    }

    /// Begin a certificate read; owned by the profile whose key the
    /// certificate serves. The adapter owns section 8.4 selection. An
    /// OnDemand signature leaf read requires a chosen document. This
    /// requirement does not apply to authentication certificate reads.
    /// Bind the answer to this session and the uninterrupted card offer.
    /// Discard late answers after any withdrawal, including a retap.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, an ungranted profile, or the
    /// wrong protocol phase.
    pub fn begin_read_certificate(
        &self,
        operation_id: Vec<u8>,
        signature_certificate: bool,
        local_start_ms: u64,
        expires_after_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.begin_operation(
            &operation_id,
            local_start_ms,
            expires_after_ms,
            CardOperation::ReadCertificate {
                kind: if signature_certificate {
                    CertificateKind::Signature
                } else {
                    CertificateKind::Authentication
                },
            },
        )
    }

    /// Begin a browser authentication over an already-hashed challenge.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, an ungranted profile, or the
    /// wrong protocol phase.
    #[allow(
        clippy::too_many_arguments,
        reason = "the closed action schema fixes every request field"
    )]
    pub fn begin_browser_authentication(
        &self,
        operation_id: Vec<u8>,
        origin: String,
        key_profile: RappCardKeyProfile,
        algorithm: RappSignatureAlgorithm,
        digest: Vec<u8>,
        local_start_ms: u64,
        expires_after_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let origin =
            DisplayText::reconstruct(origin).map_err(|_| RappBindingError::InvalidInput)?;
        self.begin_operation(
            &operation_id,
            local_start_ms,
            expires_after_ms,
            CardOperation::BrowserAuthenticate {
                origin,
                key_profile: key_profile.into(),
                algorithm: algorithm.into(),
                digest,
            },
        )
    }

    /// Begin a fresh Web eID authentication over an already-hashed challenge.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, an ungranted profile, or the
    /// wrong protocol phase.
    #[allow(
        clippy::too_many_arguments,
        reason = "the closed action schema fixes every request field"
    )]
    pub fn begin_web_eid_authentication(
        &self,
        operation_id: Vec<u8>,
        origin: String,
        certificate_fingerprint: Vec<u8>,
        nonce_hash: Vec<u8>,
        key_profile: RappCardKeyProfile,
        algorithm: RappSignatureAlgorithm,
        digest: Vec<u8>,
        local_start_ms: u64,
        expires_after_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let origin =
            DisplayText::reconstruct(origin).map_err(|_| RappBindingError::InvalidInput)?;
        self.begin_operation(
            &operation_id,
            local_start_ms,
            expires_after_ms,
            CardOperation::WebEidAuthenticate {
                origin,
                certificate_fingerprint: crate::CertificateFingerprint::from_array(
                    certificate_fingerprint
                        .try_into()
                        .map_err(|_| RappBindingError::InvalidInput)?,
                ),
                nonce_hash,
                key_profile: key_profile.into(),
                algorithm: algorithm.into(),
                digest,
            },
        )
    }

    /// Begin a document signature over a document digest. A package names
    /// the files it holds in `contained_files`, in container order; a
    /// single document passes `None` (section 9.3).
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, including a package whose
    /// request does not fit one frame, an ungranted profile, or the wrong
    /// protocol phase.
    #[allow(
        clippy::too_many_arguments,
        reason = "the closed action schema fixes every request field"
    )]
    pub fn begin_sign_document(
        &self,
        operation_id: Vec<u8>,
        document_name: String,
        contained_files: Option<Vec<String>>,
        key_profile: RappCardKeyProfile,
        algorithm: RappSignatureAlgorithm,
        digest: Vec<u8>,
        local_start_ms: u64,
        expires_after_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let document_name =
            DisplayText::reconstruct(document_name).map_err(|_| RappBindingError::InvalidInput)?;
        let contained_files = contained_files
            .map(ContainedFiles::reconstruct)
            .transpose()
            .map_err(|_| RappBindingError::InvalidInput)?;
        self.begin_operation(
            &operation_id,
            local_start_ms,
            expires_after_ms,
            CardOperation::SignDocument {
                document_name,
                contained_files,
                key_profile: key_profile.into(),
                algorithm: algorithm.into(),
                digest,
            },
        )
    }

    /// Begin a batch signature over the documents' digests, in order
    /// (section 9.3).
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, an ungranted profile, or the
    /// wrong protocol phase.
    #[allow(
        clippy::too_many_arguments,
        reason = "the closed action schema fixes every request field"
    )]
    pub fn begin_batch_sign_documents(
        &self,
        operation_id: Vec<u8>,
        document_names: Vec<String>,
        key_profile: RappCardKeyProfile,
        algorithm: RappSignatureAlgorithm,
        digests: Vec<Vec<u8>>,
        local_start_ms: u64,
        expires_after_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let document_names = document_names
            .into_iter()
            .map(|name| DisplayText::reconstruct(name).map_err(|_| RappBindingError::InvalidInput))
            .collect::<Result<Vec<_>, _>>()?;
        self.begin_operation(
            &operation_id,
            local_start_ms,
            expires_after_ms,
            CardOperation::BatchSignDocuments {
                document_names,
                key_profile: key_profile.into(),
                algorithm: algorithm.into(),
                digests,
            },
        )
    }
}

impl RappOperationBridge {
    pub(super) fn begin_operation(
        &self,
        operation_id: &[u8],
        local_start_ms: u64,
        expires_after_ms: u64,
        operation: CardOperation,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let operation_id = decode_operation_id(operation_id)?;
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Requester {
                runtime,
                engine,
                granted_profiles,
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let profile: ProfileName = operation.required_profile();
            if !granted_profiles.contains(&profile) {
                return Err(RappBindingError::InvalidInput);
            }
            let request = OperationRequest::reconstruct(
                operation_id,
                profile,
                local_start_ms,
                expires_after_ms,
                operation,
            )
            .map_err(|_| RappBindingError::InvalidInput)?;
            let message = engine.begin(request).map_err(|error| match error {
                RequesterEngineError::LiveOperation => RappBindingError::WrongPhase,
                _ => RappBindingError::InvalidInput,
            })?;
            let action = if let Ok(frame) = runtime.endpoint_mut().send(&message) {
                RappBridgeAction::send(Some(operation_id), frame)
            } else {
                runtime.close_session();
                let ended = EndedOperation::requester(engine);
                *state = OperationBridgeState::Closed;
                RappBridgeAction::session_closed(ended)
            };
            drop(state);
            Ok(action)
        })
    }
}
