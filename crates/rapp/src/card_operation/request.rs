// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use super::super::{
    Envelope, MessageType, OperationId, ProfileName, ResultError, SESSION_ID_SIZE, SessionId,
    WireError, WireValue,
};
use super::definition::CardOperation;
use super::types::CardOperationError;

/// The lifetime a request that names none receives (section 8.1 item 2).
pub const DEFAULT_OPERATION_LIFETIME_MS: u64 = 300_000;

/// Typed request of one operation, which lives inside the session that
/// carried it (section 8.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationRequest {
    /// Identifier, used once per session.
    pub operation_id: OperationId,
    /// Negotiated operation profile.
    pub profile: ProfileName,
    /// Local receipt or creation time on the continuous clock, which
    /// advances through suspension (section 8.1 item 2). This is never sent.
    pub local_start_ms: u64,
    /// Relative validity interval sent on the wire and capped by each
    /// endpoint's local policy. Wall clocks are not used.
    pub expires_after_ms: u64,
    /// Closed operation body.
    pub operation: CardOperation,
}

impl OperationRequest {
    /// Constructs and validates a local or received operation request.
    ///
    /// # Errors
    /// [`CardOperationError`] when validation rejects the request.
    pub fn reconstruct(
        operation_id: OperationId,
        profile: ProfileName,
        local_start_ms: u64,
        expires_after_ms: u64,
        operation: CardOperation,
    ) -> Result<Self, CardOperationError> {
        let request = Self {
            operation_id,
            profile,
            local_start_ms,
            expires_after_ms,
            operation,
        };
        request.validate()?;
        Ok(request)
    }

    /// Validates time bounds and operation parameters, and that a package's
    /// request travels in one frame (section 9.3).
    ///
    /// # Errors
    /// [`CardOperationError`] on a zero lifetime, a profile that does not own
    /// the action, invalid operation parameters, or a package whose request
    /// exceeds one frame.
    pub fn validate(&self) -> Result<(), CardOperationError> {
        if self.expires_after_ms == 0 {
            return Err(CardOperationError::InvalidLifetime);
        }
        if self.profile != self.operation.required_profile() {
            return Err(CardOperationError::ProfileActionMismatch);
        }
        self.operation.validate()?;
        if let CardOperation::ScsSign(scs) = &self.operation
            && scs.agreement() == Some(self.operation_id)
        {
            return Err(CardOperationError::InvalidField("agreement"));
        }
        if let CardOperation::SignDocument {
            contained_files: Some(_),
            ..
        } = &self.operation
        {
            self.ensure_request_fits_one_frame()?;
        }
        Ok(())
    }

    /// Check that this request travels in one frame (section 7.2 item 4):
    /// its `operation.request` envelope at the widest sequence encoding is
    /// built and encoded against the single-frame limit.
    ///
    /// # Errors
    /// [`CardOperationError::PackageTooLarge`] when that envelope exceeds one
    /// frame; any other encoding failure as itself.
    fn ensure_request_fits_one_frame(&self) -> Result<(), CardOperationError> {
        let envelope = Envelope::reconstruct(
            MessageType::OperationRequest,
            SessionId::from_array([u8::MIN; SESSION_ID_SIZE]),
            u64::MAX,
            self.wire_body(),
        )
        .map_err(CardOperationError::Wire)?;
        match envelope.encode() {
            Ok(_) => Ok(()),
            Err(WireError::OversizedPlaintext { .. }) => Err(CardOperationError::PackageTooLarge),
            Err(error) => Err(CardOperationError::Wire(error)),
        }
    }

    /// Local deadline on the continuous clock with an endpoint-specific
    /// maximum lifetime (section 8.1 item 2).
    ///
    /// # Errors
    /// [`CardOperationError`] on an invalid request or a zero maximum
    /// lifetime.
    pub fn local_deadline_ms(&self, maximum_lifetime_ms: u64) -> Result<u64, CardOperationError> {
        self.validate()?;
        if maximum_lifetime_ms == 0 {
            return Err(CardOperationError::InvalidLifetime);
        }
        let maximum_lifetime_ms = match &self.operation {
            CardOperation::ReadTravelDocument(_) => {
                maximum_lifetime_ms.min(DEFAULT_OPERATION_LIFETIME_MS)
            }
            CardOperation::ScsSign(scs)
                if matches!(scs.fields().form, super::ScsForm::Begin { .. }) =>
            {
                maximum_lifetime_ms.min(super::ScsRequest::AGREEMENT_LIFETIME_MS)
            }
            _ => maximum_lifetime_ms,
        };
        Ok(self
            .local_start_ms
            .saturating_add(self.expires_after_ms.min(maximum_lifetime_ms)))
    }

    /// Registered wire action and its separately bounded consent context and
    /// credential-profile payload.
    #[must_use]
    pub fn wire_parts(
        &self,
    ) -> (
        &'static str,
        BTreeMap<String, WireValue>,
        BTreeMap<String, WireValue>,
    ) {
        self.operation.wire_parts()
    }

    /// Builds the exact `operation.request` body from the typed request.
    ///
    /// # Errors
    /// [`CardOperationError`] on an invalid request or an encoding failure.
    pub fn to_wire_body(&self) -> Result<BTreeMap<String, WireValue>, CardOperationError> {
        self.validate()?;
        Ok(self.wire_body())
    }

    /// The `operation.request` body of this request as the wire carries it,
    /// valid or not.
    fn wire_body(&self) -> BTreeMap<String, WireValue> {
        let (action, context, payload) = self.wire_parts();
        let mut body = BTreeMap::new();
        body.insert(
            "operation_id".into(),
            WireValue::Bytes(self.operation_id.as_bytes().to_vec()),
        );
        body.insert(
            "profile".into(),
            WireValue::Text(self.profile.as_str().to_owned()),
        );
        body.insert("action".into(), WireValue::Text(action.to_owned()));
        body.insert(
            "expires_after_ms".into(),
            WireValue::Unsigned(self.expires_after_ms),
        );
        body.insert("context".into(), WireValue::Map(context));
        body.insert("payload".into(), WireValue::Map(payload));
        body
    }

    /// Parses an authenticated `operation.request` body.
    ///
    /// # Errors
    /// [`RequestError::Malformed`] on a schema violation, and
    /// [`RequestError::Refused`] when the request is well formed but names a
    /// lifetime, profile, action, or parameter this endpoint cannot serve.
    pub fn from_wire_body(
        mut body: BTreeMap<String, WireValue>,
        local_start_ms: u64,
    ) -> Result<Self, RequestError> {
        let operation_id_bytes = take_bytes(&mut body, "operation_id")?;
        let operation_id = OperationId::reconstruct(&operation_id_bytes)
            .map_err(|_| CardOperationError::InvalidIdentifier)?;
        let profile_text = take_text(&mut body, "profile")?;
        let action = take_text(&mut body, "action")?;
        let context = take_map(&mut body, "context")?;
        let payload = take_map(&mut body, "payload")?;
        let expires_after_ms = if body.contains_key("expires_after_ms") {
            take_unsigned(&mut body, "expires_after_ms")?
        } else {
            DEFAULT_OPERATION_LIFETIME_MS
        };
        if !body.is_empty() {
            return Err(CardOperationError::UnexpectedField.into());
        }
        let refuse = |error| {
            RequestError::Refused(OperationRequestRefusal {
                operation_id,
                error,
            })
        };
        if expires_after_ms == 0 {
            return Err(refuse(ResultError::InvalidLifetime));
        }
        let Some(profile) = ProfileName::parse(&profile_text) else {
            return Err(refuse(ResultError::UnsupportedParameter));
        };
        CardOperation::from_wire_parts(&action, context, payload)
            .and_then(|operation| {
                Self::reconstruct(
                    operation_id,
                    profile,
                    local_start_ms,
                    expires_after_ms,
                    operation,
                )
            })
            .map_err(|_| refuse(ResultError::UnsupportedParameter))
    }
}

/// A request that parsed as an envelope but names something this endpoint
/// cannot serve.
///
/// It is answered with a rejected result, so it carries the identifier the
/// result names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationRequestRefusal {
    /// The identifier the refusal result names.
    pub operation_id: OperationId,
    /// The registered rejection error.
    pub error: ResultError,
}

/// Why a received `operation.request` body cannot become a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    /// The body violates the registered schema.
    Malformed(CardOperationError),
    /// The body is well formed but cannot be served; answer with a result.
    Refused(OperationRequestRefusal),
}

impl From<CardOperationError> for RequestError {
    fn from(error: CardOperationError) -> Self {
        Self::Malformed(error)
    }
}

pub(super) fn take_text(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<String, CardOperationError> {
    match map.remove(field) {
        Some(WireValue::Text(value)) => Ok(value),
        _ => Err(CardOperationError::InvalidField(field)),
    }
}

pub(super) fn take_bytes(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Vec<u8>, CardOperationError> {
    match map.remove(field) {
        Some(WireValue::Bytes(value)) => Ok(value),
        _ => Err(CardOperationError::InvalidField(field)),
    }
}

fn take_unsigned(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<u64, CardOperationError> {
    match map.remove(field) {
        Some(WireValue::Unsigned(value)) => Ok(value),
        _ => Err(CardOperationError::InvalidField(field)),
    }
}

pub(super) fn take_array(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Vec<WireValue>, CardOperationError> {
    match map.remove(field) {
        Some(WireValue::Array(value)) => Ok(value),
        _ => Err(CardOperationError::InvalidField(field)),
    }
}

/// A present array of text values; a missing field or any other value type
/// is a schema violation.
pub(super) fn take_text_array(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Vec<String>, CardOperationError> {
    take_array(map, field)?
        .into_iter()
        .map(|value| match value {
            WireValue::Text(name) => Ok(name),
            _ => Err(CardOperationError::InvalidField(field)),
        })
        .collect()
}

/// An array of text values when the field is present, `None` when it is
/// absent; a present field of any other shape is a schema violation.
pub(super) fn take_optional_text_array(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Option<Vec<String>>, CardOperationError> {
    if map.contains_key(field) {
        take_text_array(map, field).map(Some)
    } else {
        Ok(None)
    }
}

fn take_map(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<BTreeMap<String, WireValue>, CardOperationError> {
    match map.remove(field) {
        Some(WireValue::Map(value)) => Ok(value),
        _ => Err(CardOperationError::InvalidField(field)),
    }
}
