// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Operation result messages and typed response wire encoding.

use std::collections::BTreeMap;

use super::registry::{ProxyFailure, ResultError, ResultStatus};
use crate::{
    CardIdentity, CardInspection, CardOperation, CardOperationError, CardOperationResult,
    OperationId, WireValue,
};

/// The `response` map of a completed result, as the wire carries it.
///
/// The section 9 response schemas carry no type discriminator, so only the
/// requester, which knows the operation it asked for, reads the map as a
/// typed answer ([`ResultResponse::typed_for`]).
#[derive(Clone, Eq, PartialEq)]
pub struct ResultResponse {
    pub(super) fields: BTreeMap<String, WireValue>,
}

impl core::fmt::Debug for ResultResponse {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ResultResponse([redacted])")
    }
}

impl ResultResponse {
    /// The response a completed typed answer puts on the wire.
    #[must_use]
    pub fn from_result(result: &CardOperationResult) -> Self {
        Self {
            fields: result_to_wire(result),
        }
    }

    /// The fields as the wire carries them.
    #[must_use]
    pub const fn fields(&self) -> &BTreeMap<String, WireValue> {
        &self.fields
    }

    /// Reads the response as the answer to `operation`.
    ///
    /// # Errors
    /// [`CardOperationError`] when the map does not carry exactly the
    /// section 9 response of that operation.
    pub fn typed_for(
        &self,
        operation: &CardOperation,
    ) -> Result<CardOperationResult, CardOperationError> {
        result_from_wire(self.fields.clone(), operation)
    }
}

/// One `operation.result` (RAPP v26.12.29 section 7.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationResultMessage {
    /// The operation this result ends.
    pub operation_id: OperationId,
    /// Stable result state.
    pub status: ResultStatus,
    /// Registered error of a result that did not complete.
    pub error: Option<ResultError>,
    /// Profile-defined response of a completed result.
    pub response: Option<ResultResponse>,
}

impl OperationResultMessage {
    pub(crate) fn travel(operation_id: OperationId, fields: BTreeMap<String, WireValue>) -> Self {
        Self {
            operation_id,
            status: ResultStatus::Completed,
            error: None,
            response: Some(ResultResponse { fields }),
        }
    }

    /// Constructs a completed typed result.
    #[must_use]
    pub fn completed(operation_id: OperationId, result: &CardOperationResult) -> Self {
        Self {
            operation_id,
            status: ResultStatus::Completed,
            error: None,
            response: Some(ResultResponse::from_result(result)),
        }
    }

    /// A result whose status and error the failure fixes.
    #[must_use]
    pub const fn failure(operation_id: OperationId, failure: ProxyFailure) -> Self {
        Self::rejection(operation_id, failure.status(), failure.error())
    }

    /// A result that did not complete, naming a registered status and error.
    #[must_use]
    pub const fn rejection(
        operation_id: OperationId,
        status: ResultStatus,
        error: ResultError,
    ) -> Self {
        Self {
            operation_id,
            status,
            error: Some(error),
            response: None,
        }
    }

    /// A completed result carries a response and no error; every other
    /// status carries an error its registry pairs with that status and no
    /// response.
    #[must_use]
    pub const fn is_consistent(&self) -> bool {
        match (self.status, self.error, &self.response) {
            (ResultStatus::Completed, None, Some(_)) => true,
            (status, Some(error), None) => {
                !matches!(status, ResultStatus::Completed) && error.permits(status)
            }
            _ => false,
        }
    }

    /// Verifies the identifier, the status and error pairing, and that a
    /// completed response answers the operation which was requested.
    ///
    /// # Errors
    /// [`CardOperationError`] on another operation's result or a result shape
    /// that does not fit the requested operation.
    pub fn validate_for(
        &self,
        operation_id: OperationId,
        operation: &CardOperation,
    ) -> Result<(), CardOperationError> {
        if self.operation_id != operation_id {
            return Err(CardOperationError::OperationMismatch);
        }
        if !self.is_consistent() {
            return Err(CardOperationError::InvalidField("result"));
        }
        if let Some(response) = &self.response {
            if let CardOperation::ReadTravelDocument(request) = operation {
                return crate::travel::validate_manifest(*request, &response.fields).map(|_| ());
            }
            let result = response.typed_for(operation)?;
            if !result_matches_operation(&result, operation) {
                return Err(CardOperationError::ProfileActionMismatch);
            }
        }
        Ok(())
    }

    /// Encode the exact `operation.result` body.
    ///
    /// # Errors
    /// [`CardOperationError`] when the result is inconsistent.
    pub fn to_wire_body(&self) -> Result<BTreeMap<String, WireValue>, CardOperationError> {
        if !self.is_consistent() {
            return Err(CardOperationError::InvalidField("result"));
        }
        let mut body = BTreeMap::new();
        body.insert(
            "operation_id".into(),
            WireValue::Bytes(self.operation_id.as_bytes().to_vec()),
        );
        body.insert(
            "status".into(),
            WireValue::Text(self.status.as_str().into()),
        );
        if let Some(error) = self.error {
            body.insert("error".into(), WireValue::Text(error.as_str().into()));
        }
        if let Some(response) = &self.response {
            body.insert("response".into(), WireValue::Map(response.fields.clone()));
        }
        Ok(body)
    }

    /// Parse a result after envelope-level schema validation.
    ///
    /// # Errors
    /// [`CardOperationError`] on unregistered values or a status, error, and
    /// response combination outside the registry.
    pub fn from_wire_body(
        mut body: BTreeMap<String, WireValue>,
    ) -> Result<Self, CardOperationError> {
        let operation_id = take_id(&mut body, "operation_id")?;
        let status = ResultStatus::parse(&take_text(&mut body, "status")?)?;
        let error = match body.remove("error") {
            None => None,
            Some(WireValue::Text(value)) => Some(ResultError::parse(&value)?),
            Some(_) => return Err(CardOperationError::InvalidField("error")),
        };
        let response = match body.remove("response") {
            None => None,
            Some(WireValue::Map(fields)) => Some(ResultResponse { fields }),
            Some(_) => return Err(CardOperationError::InvalidField("response")),
        };
        if !body.is_empty() {
            return Err(CardOperationError::UnexpectedField);
        }
        let message = Self {
            operation_id,
            status,
            error,
            response,
        };
        if message.is_consistent() {
            Ok(message)
        } else {
            Err(CardOperationError::InvalidField("result"))
        }
    }
}

fn result_matches_operation(result: &CardOperationResult, operation: &CardOperation) -> bool {
    if let (
        CardOperationResult::Signatures(signatures),
        CardOperation::BatchSignDocuments { digests, .. },
    ) = (result, operation)
    {
        return signatures.len() == digests.len();
    }
    matches!(
        (result, operation),
        (
            CardOperationResult::Inspection(_),
            CardOperation::InspectCard
        ) | (
            CardOperationResult::Identity(_),
            CardOperation::ReadIdentity
        ) | (
            CardOperationResult::Certificate(_),
            CardOperation::ReadCertificate { .. }
        ) | (
            CardOperationResult::Signature(_),
            CardOperation::BrowserAuthenticate { .. }
                | CardOperation::WebEidAuthenticate { .. }
                | CardOperation::ScsSign(_)
                | CardOperation::SignDocument { .. }
        )
    )
}

/// The section 9 response map of a typed answer.
fn result_to_wire(result: &CardOperationResult) -> BTreeMap<String, WireValue> {
    let mut body = BTreeMap::new();
    match result {
        CardOperationResult::TravelDocument(document) => return document.manifest(),
        CardOperationResult::Inspection(inspection) => {
            body.insert(
                "atr".into(),
                WireValue::Bytes(inspection.answer_to_reset.clone()),
            );
        }
        CardOperationResult::Identity(identity) => {
            body.insert(
                "card_holder_name".into(),
                WireValue::Text(identity.holder_name.clone()),
            );
            body.insert("card_id".into(), WireValue::Text(identity.card_id.clone()));
            body.insert(
                "issuance_date".into(),
                WireValue::Text(identity.issuance_date.clone()),
            );
            body.insert(
                "expiration_date".into(),
                WireValue::Text(identity.expiration_date.clone()),
            );
            body.insert(
                "certificates".into(),
                WireValue::Array(
                    identity
                        .certificates
                        .iter()
                        .cloned()
                        .map(WireValue::Bytes)
                        .collect(),
                ),
            );
            if let Some(name) = &identity.token_display_name {
                body.insert("token_display_name".into(), WireValue::Text(name.clone()));
            }
        }
        CardOperationResult::Certificate(bytes) => {
            body.insert("certificate".into(), WireValue::Bytes(bytes.clone()));
        }
        CardOperationResult::Signature(bytes) => {
            body.insert("signature".into(), WireValue::Bytes(bytes.clone()));
        }
        CardOperationResult::Signatures(signatures) => {
            body.insert(
                "signatures".into(),
                WireValue::Array(signatures.iter().cloned().map(WireValue::Bytes).collect()),
            );
        }
    }
    body
}

fn result_from_wire(
    mut body: BTreeMap<String, WireValue>,
    operation: &CardOperation,
) -> Result<CardOperationResult, CardOperationError> {
    let result = match operation {
        // Only a session with the complete stream can produce a disclosure.
        CardOperation::ReadTravelDocument(_) => {
            return Err(CardOperationError::InvalidField("travel"));
        }
        CardOperation::InspectCard => {
            let answer_to_reset = take_bytes(&mut body, "atr")?;
            CardOperationResult::Inspection(CardInspection { answer_to_reset })
        }
        CardOperation::ReadIdentity => {
            let certificates = match body.remove("certificates") {
                Some(WireValue::Array(values)) => values
                    .into_iter()
                    .map(|value| match value {
                        WireValue::Bytes(bytes) => Ok(bytes),
                        _ => Err(CardOperationError::InvalidField("certificates")),
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                _ => return Err(CardOperationError::InvalidField("certificates")),
            };
            let token_display_name = match body.remove("token_display_name") {
                None => None,
                Some(WireValue::Text(value)) => Some(value),
                Some(_) => return Err(CardOperationError::InvalidField("token_display_name")),
            };
            CardOperationResult::Identity(CardIdentity::reconstruct(
                take_text(&mut body, "card_holder_name")?,
                take_text(&mut body, "card_id")?,
                take_text(&mut body, "issuance_date")?,
                take_text(&mut body, "expiration_date")?,
                certificates,
                token_display_name,
            )?)
        }
        CardOperation::ReadCertificate { .. } => {
            CardOperationResult::Certificate(take_bytes(&mut body, "certificate")?)
        }
        CardOperation::ScsSign(request) => {
            let signature = take_bytes(&mut body, "signature")?;
            if signature.len() != request.fields().key_profile.signature_size() {
                return Err(CardOperationError::InvalidField("signature"));
            }
            CardOperationResult::Signature(signature)
        }
        CardOperation::BrowserAuthenticate { .. }
        | CardOperation::WebEidAuthenticate { .. }
        | CardOperation::SignDocument { .. } => {
            CardOperationResult::Signature(take_bytes(&mut body, "signature")?)
        }
        CardOperation::BatchSignDocuments { .. } => {
            CardOperationResult::Signatures(take_byte_array(&mut body, "signatures")?)
        }
    };
    if !body.is_empty() {
        return Err(CardOperationError::UnexpectedField);
    }
    Ok(result)
}

fn take_byte_array(
    body: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Vec<Vec<u8>>, CardOperationError> {
    let Some(WireValue::Array(values)) = body.remove(name) else {
        return Err(CardOperationError::InvalidField(name));
    };
    values
        .into_iter()
        .map(|value| match value {
            WireValue::Bytes(bytes) if !bytes.is_empty() => Ok(bytes),
            _ => Err(CardOperationError::InvalidField(name)),
        })
        .collect()
}

fn take_id(
    body: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<OperationId, CardOperationError> {
    let bytes = take_bytes(body, name)?;
    OperationId::reconstruct(&bytes).map_err(|_| CardOperationError::InvalidIdentifier)
}

fn take_text(
    body: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<String, CardOperationError> {
    match body.remove(name) {
        Some(WireValue::Text(value)) => Ok(value),
        _ => Err(CardOperationError::InvalidField(name)),
    }
}

fn take_bytes(
    body: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Vec<u8>, CardOperationError> {
    match body.remove(name) {
        Some(WireValue::Bytes(value)) => Ok(value),
        _ => Err(CardOperationError::InvalidField(name)),
    }
}
