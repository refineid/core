// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use super::{
    MessageError, require_empty, require_version, take_bool, take_bytes, take_display_name,
    take_fixed, take_map, take_text, validate_transport_name, version_value,
};
use crate::{
    CERTIFICATE_FINGERPRINT_SIZE, CertificateFingerprint, CloseReason, DisplayName, GrantsHash,
    LIVENESS_CHALLENGE_SIZE, MANDATORY_SESSION_SUITE, OperationId, PingChallenge, ResultError,
    SESSION_READY_NONCE_SIZE, WireValue,
};

/// Qualified document signing evidence on the current session (RAPP section 8.4).
/// This does not grant consent or establish authentication readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "bindings", derive(uniffi::Enum))]
pub enum RappSigningAvailability {
    /// The custodian can offer signing with this card.
    Available,
    /// The qualified leaf can be checked once a document is selected.
    OnDemand,
    /// The card requires its initial PIN 2 to be changed.
    Pin2ChangeRequired,
    /// No usable signing credential has been established.
    Unavailable,
}

impl RappSigningAvailability {
    const fn wire(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::OnDemand => "on_demand",
            Self::Pin2ChangeRequired => "pin2_change_required",
            Self::Unavailable => "unavailable",
        }
    }

    fn parse(value: &str) -> Result<Self, MessageError> {
        match value {
            "available" => Ok(Self::Available),
            "on_demand" => Ok(Self::OnDemand),
            "pin2_change_required" => Ok(Self::Pin2ChangeRequired),
            "unavailable" => Ok(Self::Unavailable),
            _ => Err(MessageError::InvalidField("signing")),
        }
    }
}

/// Travel access to the selected registry entry over its current reader (§9.4).
/// Independent of the phone's ability to scan a separate document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "bindings", derive(uniffi::Enum))]
pub enum RappCardTravel {
    /// This card can serve a bound read.
    Available,
    /// The selected document or its current route cannot serve a bound read.
    Unavailable,
}

/// The card the custodian holds (section 8.4 items 1 and 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CardPresence {
    /// The custodian holds a card; the fingerprint of its authentication
    /// certificate.
    Present(
        CertificateFingerprint,
        RappSigningAvailability,
        RappCardTravel,
    ),
    /// The custodian holds no card.
    Absent,
}

impl CardPresence {
    /// Credential continuity is independent of travel availability.
    #[must_use]
    pub const fn credential(self) -> Option<(CertificateFingerprint, RappSigningAvailability)> {
        match self {
            Self::Present(id, signing, _) => Some((id, signing)),
            Self::Absent => None,
        }
    }

    /// The only identity a bound travel workflow may offer on this report.
    #[must_use]
    pub const fn travel_card(self) -> Option<CertificateFingerprint> {
        match self {
            Self::Present(id, _, RappCardTravel::Available) => Some(id),
            Self::Present(..) | Self::Absent => None,
        }
    }
}

/// Whether a contact card reader is connected to the custodian (section 8.4
/// item 1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CardReader {
    /// A contact card reader is connected: built in, or attached to a port.
    Attached,
    /// No contact card reader is connected.
    Absent,
}

/// The custodian's card and card reader (section 8.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CardStatusMessage {
    /// A standalone scan can start even before a tap. For an identity use [CardPresence::travel_card].
    pub travel: bool,
    /// The card the custodian holds.
    pub card: CardPresence,
    /// Whether a contact card reader is connected to the custodian.
    pub reader: CardReader,
}

/// Fresh-session parameter echo.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionParameters {
    /// Transport profile carrying this session.
    pub transport_profile: String,
    /// Transport candidate the connection used.
    pub candidate_id: String,
    /// Hash of the granted profile set bound at pairing confirmation.
    pub grants_hash: GrantsHash,
}

/// Session-ready proof carrying a fresh nonce.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionReadyMessage {
    /// Session-parameter echo bound to the local view.
    pub parameters: SessionParameters,
    /// Fresh random nonce for this ready proof.
    pub nonce: [u8; SESSION_READY_NONCE_SIZE],
    /// The custodian's current display name (section 4.3 item 4).
    pub display_name: DisplayName,
}

/// The requester's first message once it verified `session.ready`,
/// carrying its current display name (section 7.1 item 6).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionHelloMessage {
    /// The requester's current display name (section 4.3 item 4).
    pub display_name: DisplayName,
}

/// Authenticated close notice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionCloseMessage {
    /// Registered close reason.
    pub reason: CloseReason,
}

/// Authenticated ping or pong body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LivenessMessage {
    /// Fresh challenge, echoed exactly by the answering pong.
    pub challenge: PingChallenge,
}

/// An `error` message (RAPP v26.12.29 sections 7.1 and 10.3): a registered
/// name and, when it concerns one, the operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolErrorMessage {
    /// Registered error name.
    pub error: ResultError,
    /// The operation the error concerns.
    pub operation_id: Option<OperationId>,
}

impl ProtocolErrorMessage {
    /// A request that arrived while another operation of the session is live.
    #[must_use]
    pub const fn busy(operation_id: OperationId) -> Self {
        Self {
            error: ResultError::Busy,
            operation_id: Some(operation_id),
        }
    }

    /// A request reusing an identifier the session has seen.
    #[must_use]
    pub const fn duplicate(operation_id: OperationId) -> Self {
        Self {
            error: ResultError::DuplicateOperation,
            operation_id: Some(operation_id),
        }
    }

    /// Human-readable `message` for the error.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self.error {
            ResultError::Busy => "Another operation of this session is live.",
            ResultError::DuplicateOperation => {
                "The operation identifier was already used on this session."
            }
            ResultError::InvalidLifetime => "The operation lifetime is zero.",
            ResultError::OperationExpired => "The operation deadline passed.",
            ResultError::Unauthorized => "The profile is not granted to this pairing.",
            ResultError::UnsupportedParameter => "A parameter is not supported.",
            ResultError::UserCancelled => "The holder declined.",
            ResultError::RetryFloor => {
                "The card's remaining attempts are reserved for its issuer's software."
            }
            ResultError::CardError => "The card did not answer.",
            ResultError::OperationFailed => "The operation could not be carried out.",
        }
    }
}

/// A present card names its certificate; an absent one carries 32 zero
/// bytes (section 8.4 item 2).
pub(super) fn card_status_to_body(value: CardStatusMessage) -> BTreeMap<String, WireValue> {
    let (present, fingerprint, signing) = match value.card {
        CardPresence::Present(fingerprint, signing, _) => (true, *fingerprint.as_bytes(), signing),
        CardPresence::Absent => (
            false,
            [0; CERTIFICATE_FINGERPRINT_SIZE],
            RappSigningAvailability::Unavailable,
        ),
    };
    let reader_attached = match value.reader {
        CardReader::Attached => true,
        CardReader::Absent => false,
    };
    BTreeMap::from([
        ("travel".into(), WireValue::Bool(value.travel)),
        (
            "card_travel".into(),
            WireValue::Bool(value.card.travel_card().is_some()),
        ),
        ("card_present".into(), WireValue::Bool(present)),
        ("signing".into(), WireValue::Text(signing.wire().into())),
        ("reader_attached".into(), WireValue::Bool(reader_attached)),
        (
            "certificate_fingerprint".into(),
            WireValue::Bytes(fingerprint.to_vec()),
        ),
    ])
}

pub(super) fn card_status_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<CardStatusMessage, MessageError> {
    let signing = RappSigningAvailability::parse(&take_text(&mut body, "signing")?)?;
    let travel = take_bool(&mut body, "travel")?;
    let card_travel = if take_bool(&mut body, "card_travel")? {
        RappCardTravel::Available
    } else {
        RappCardTravel::Unavailable
    };
    let card_present = take_bool(&mut body, "card_present")?;
    let reader_attached = take_bool(&mut body, "reader_attached")?;
    let fingerprint =
        take_fixed::<CERTIFICATE_FINGERPRINT_SIZE>(&mut body, "certificate_fingerprint")?;
    require_empty(&body)?;
    let zero = fingerprint == [0; CERTIFICATE_FINGERPRINT_SIZE];
    let card = match (card_present, zero) {
        (true, false) => CardPresence::Present(
            CertificateFingerprint::from_array(fingerprint),
            signing,
            card_travel,
        ),
        (false, true) if signing != RappSigningAvailability::Unavailable => {
            return Err(MessageError::InvalidField("signing"));
        }
        (false, true) if card_travel == RappCardTravel::Available => {
            return Err(MessageError::InvalidField("card_travel"));
        }
        (false, true) => CardPresence::Absent,
        _ => return Err(MessageError::InvalidField("certificate_fingerprint")),
    };
    let reader = if reader_attached {
        CardReader::Attached
    } else {
        CardReader::Absent
    };
    Ok(CardStatusMessage {
        card,
        reader,
        travel,
    })
}

pub(super) fn session_ready_to_body(
    value: &SessionReadyMessage,
) -> Result<BTreeMap<String, WireValue>, MessageError> {
    validate_transport_name(&value.parameters.transport_profile, "transport_profile")?;
    validate_transport_name(&value.parameters.candidate_id, "candidate_id")?;
    let mut parameters = BTreeMap::new();
    parameters.insert("version".into(), version_value());
    parameters.insert(
        "suite".into(),
        WireValue::Text(MANDATORY_SESSION_SUITE.into()),
    );
    parameters.insert(
        "transport_profile".into(),
        WireValue::Text(value.parameters.transport_profile.clone()),
    );
    parameters.insert(
        "candidate_id".into(),
        WireValue::Text(value.parameters.candidate_id.clone()),
    );
    parameters.insert(
        "grants_hash".into(),
        WireValue::Bytes(value.parameters.grants_hash.as_bytes().to_vec()),
    );
    let mut body = BTreeMap::new();
    body.insert("parameters".into(), WireValue::Map(parameters));
    body.insert("nonce".into(), WireValue::Bytes(value.nonce.to_vec()));
    body.insert(
        "display_name".into(),
        WireValue::Text(value.display_name.as_str().to_owned()),
    );
    Ok(body)
}

pub(super) fn session_ready_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<SessionReadyMessage, MessageError> {
    let mut parameters = take_map(&mut body, "parameters")?;
    let nonce = take_fixed::<SESSION_READY_NONCE_SIZE>(&mut body, "nonce")?;
    let display_name = take_display_name(&mut body)?;
    require_empty(&body)?;
    require_version(&mut parameters)?;
    let suite = take_text(&mut parameters, "suite")?;
    if suite != MANDATORY_SESSION_SUITE {
        return Err(MessageError::InvalidField("suite"));
    }
    let transport_profile = take_text(&mut parameters, "transport_profile")?;
    let candidate_id = take_text(&mut parameters, "candidate_id")?;
    let grants_bytes = take_bytes(&mut parameters, "grants_hash")?;
    let grants_hash = GrantsHash::reconstruct(&grants_bytes)
        .map_err(|_| MessageError::InvalidField("grants_hash"))?;
    require_empty(&parameters)?;
    validate_transport_name(&transport_profile, "transport_profile")?;
    validate_transport_name(&candidate_id, "candidate_id")?;
    Ok(SessionReadyMessage {
        parameters: SessionParameters {
            transport_profile,
            candidate_id,
            grants_hash,
        },
        nonce,
        display_name,
    })
}

pub(super) fn session_hello_to_body(value: &SessionHelloMessage) -> BTreeMap<String, WireValue> {
    BTreeMap::from([(
        "display_name".into(),
        WireValue::Text(value.display_name.as_str().to_owned()),
    )])
}

pub(super) fn session_hello_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<SessionHelloMessage, MessageError> {
    let display_name = take_display_name(&mut body)?;
    require_empty(&body)?;
    Ok(SessionHelloMessage { display_name })
}

pub(super) fn session_close_to_body(value: SessionCloseMessage) -> BTreeMap<String, WireValue> {
    let mut body = BTreeMap::new();
    body.insert(
        "reason".into(),
        WireValue::Text(close_reason_name(value.reason).into()),
    );
    body
}

pub(super) fn session_close_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<SessionCloseMessage, MessageError> {
    let reason = parse_close_reason(&take_text(&mut body, "reason")?)?;
    require_empty(&body)?;
    Ok(SessionCloseMessage { reason })
}

pub(super) fn liveness_to_body(value: LivenessMessage) -> BTreeMap<String, WireValue> {
    let mut body = BTreeMap::new();
    body.insert(
        "challenge".into(),
        WireValue::Bytes(value.challenge.as_bytes().to_vec()),
    );
    body
}

pub(super) fn liveness_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<LivenessMessage, MessageError> {
    let challenge = PingChallenge::reconstruct(take_fixed::<LIVENESS_CHALLENGE_SIZE>(
        &mut body,
        "challenge",
    )?);
    require_empty(&body)?;
    Ok(LivenessMessage { challenge })
}

pub(super) fn error_to_body(value: ProtocolErrorMessage) -> BTreeMap<String, WireValue> {
    let mut body = BTreeMap::new();
    body.insert(
        "error_name".into(),
        WireValue::Text(value.error.as_str().into()),
    );
    body.insert("message".into(), WireValue::Text(value.message().into()));
    if let Some(operation_id) = value.operation_id {
        body.insert(
            "operation_id".into(),
            WireValue::Bytes(operation_id.as_bytes().to_vec()),
        );
    }
    body
}

pub(super) fn error_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<ProtocolErrorMessage, MessageError> {
    let error = ResultError::parse(&take_text(&mut body, "error_name")?)
        .map_err(|_| MessageError::InvalidField("error_name"))?;
    take_text(&mut body, "message")?;
    let operation_id = match body.remove("operation_id") {
        None => None,
        Some(WireValue::Bytes(value)) => Some(
            OperationId::reconstruct(&value)
                .map_err(|_| MessageError::InvalidField("operation_id"))?,
        ),
        Some(_) => return Err(MessageError::InvalidField("operation_id")),
    };
    require_empty(&body)?;
    Ok(ProtocolErrorMessage {
        error,
        operation_id,
    })
}

pub(super) const fn close_reason_name(value: CloseReason) -> &'static str {
    match value {
        CloseReason::Normal => "normal",
        CloseReason::Complete => "complete",
        CloseReason::UserDisconnect => "user_disconnect",
        CloseReason::Policy => "policy",
        CloseReason::ProtocolViolation => "protocol_violation",
        CloseReason::PairingRevoked => "pairing_revoked",
        CloseReason::Shutdown => "shutdown",
        CloseReason::CardUnavailable => "card_unavailable",
        CloseReason::ServiceWithdrawn => "service_withdrawn",
    }
}

pub(super) fn parse_close_reason(value: &str) -> Result<CloseReason, MessageError> {
    match value {
        "normal" => Ok(CloseReason::Normal),
        "complete" => Ok(CloseReason::Complete),
        "user_disconnect" => Ok(CloseReason::UserDisconnect),
        "policy" => Ok(CloseReason::Policy),
        "protocol_violation" => Ok(CloseReason::ProtocolViolation),
        "pairing_revoked" => Ok(CloseReason::PairingRevoked),
        "shutdown" => Ok(CloseReason::Shutdown),
        "card_unavailable" => Ok(CloseReason::CardUnavailable),
        "service_withdrawn" => Ok(CloseReason::ServiceWithdrawn),
        _ => Err(MessageError::InvalidField("reason")),
    }
}
