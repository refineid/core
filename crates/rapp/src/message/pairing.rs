// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use super::{
    MessageError, require_empty, require_version, take_bytes, take_display_name, take_fixed,
    take_map, take_text, validate_transport_name, version_value,
};
use crate::{
    CPACE_KC2_SUITE, DisplayName, DisplayText, MANDATORY_PAIRING_SUITE, PairId, ProfileName,
    WireValue,
};

/// Pairing-channel parameter echo.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedParameters {
    /// Hash of the offer content with the pairing secret removed.
    pub offer_hash: [u8; 32],
    /// Transport profile carrying the pairing channel.
    pub transport_profile: String,
    /// Selected transport candidate within the offer.
    pub candidate_id: String,
}

/// Authenticated pairing peer introduction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingHelloMessage {
    /// Negotiated-parameter echo bound to the local view.
    pub parameters: NegotiatedParameters,
    /// The sender's display name: a label, not an identity (section 4.3
    /// item 3).
    pub display_name: DisplayName,
    /// The sender's platform description, 1 to 256 bytes, not blank, and
    /// free of control/format characters: a label, not an identity.
    pub platform: DisplayText,
    /// Profiles the requester asks to be granted.
    pub requested_profiles: Option<Vec<ProfileName>>,
}

/// Explicit grant confirmation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingConfirmMessage {
    /// Granted profile set; both confirmations must carry equal sets.
    pub granted_profiles: Vec<ProfileName>,
}

/// Authenticated pairing cancellation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingAbortMessage {
    /// Bounded abort reason label.
    pub reason: DisplayText,
}

/// Confirmation that the sender's pairing trust record is durably stored
/// (section 4.3 item 4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PairingStoredMessage {
    /// The pairing identifier derived from the completed handshake.
    pub pair_id: PairId,
}

pub(super) fn pairing_hello_to_body(
    value: &PairingHelloMessage,
) -> Result<BTreeMap<String, WireValue>, MessageError> {
    validate_transport_name(&value.parameters.transport_profile, "transport_profile")?;
    validate_transport_name(&value.parameters.candidate_id, "candidate_id")?;
    if let Some(profiles) = value.requested_profiles.as_ref() {
        validate_profile_set(profiles)?;
    }
    let mut body = BTreeMap::new();
    body.insert(
        "parameters".into(),
        WireValue::Map(negotiated_parameters_to_map(&value.parameters)),
    );
    body.insert(
        "display_name".into(),
        WireValue::Text(value.display_name.as_str().to_owned()),
    );
    body.insert(
        "platform".into(),
        WireValue::Text(value.platform.as_str().to_owned()),
    );
    if let Some(profiles) = value.requested_profiles.as_ref() {
        body.insert("requested_profiles".into(), profile_array(profiles));
    }
    Ok(body)
}

pub(super) fn pairing_hello_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<PairingHelloMessage, MessageError> {
    let parameters = negotiated_parameters_from_map(take_map(&mut body, "parameters")?)?;
    let display_name = take_display_name(&mut body)?;
    let platform = DisplayText::reconstruct(take_text(&mut body, "platform")?)
        .map_err(|_| MessageError::InvalidField("platform"))?;
    let requested_profiles = match body.remove("requested_profiles") {
        None => None,
        Some(WireValue::Array(values)) => Some(profiles_from_array(values)?),
        Some(_) => return Err(MessageError::InvalidField("requested_profiles")),
    };
    require_empty(&body)?;
    Ok(PairingHelloMessage {
        parameters,
        display_name,
        platform,
        requested_profiles,
    })
}

pub(super) fn pairing_confirm_to_body(
    value: &PairingConfirmMessage,
) -> Result<BTreeMap<String, WireValue>, MessageError> {
    validate_profile_set(&value.granted_profiles)?;
    let mut body = BTreeMap::new();
    body.insert(
        "granted_profiles".into(),
        profile_array(&value.granted_profiles),
    );
    Ok(body)
}

pub(super) fn pairing_confirm_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<PairingConfirmMessage, MessageError> {
    let profiles = match body.remove("granted_profiles") {
        Some(WireValue::Array(values)) => profiles_from_array(values)?,
        _ => return Err(MessageError::InvalidField("granted_profiles")),
    };
    require_empty(&body)?;
    Ok(PairingConfirmMessage {
        granted_profiles: profiles,
    })
}

pub(super) fn pairing_abort_to_body(
    value: &PairingAbortMessage,
) -> Result<BTreeMap<String, WireValue>, MessageError> {
    let mut body = BTreeMap::new();
    body.insert(
        "reason".into(),
        WireValue::Text(value.reason.as_str().to_owned()),
    );
    Ok(body)
}

pub(super) fn pairing_abort_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<PairingAbortMessage, MessageError> {
    let reason = DisplayText::reconstruct(take_text(&mut body, "reason")?)
        .map_err(|_| MessageError::InvalidField("reason"))?;
    require_empty(&body)?;
    Ok(PairingAbortMessage { reason })
}

pub(super) fn pairing_stored_to_body(value: PairingStoredMessage) -> BTreeMap<String, WireValue> {
    let mut body = BTreeMap::new();
    body.insert(
        "pair_id".into(),
        WireValue::Bytes(value.pair_id.as_bytes().to_vec()),
    );
    body
}

pub(super) fn pairing_stored_from_body(
    mut body: BTreeMap<String, WireValue>,
) -> Result<PairingStoredMessage, MessageError> {
    let pair_id = PairId::reconstruct(&take_bytes(&mut body, "pair_id")?)
        .map_err(|_| MessageError::InvalidField("pair_id"))?;
    require_empty(&body)?;
    Ok(PairingStoredMessage { pair_id })
}

fn negotiated_parameters_to_map(value: &NegotiatedParameters) -> BTreeMap<String, WireValue> {
    let mut map = BTreeMap::new();
    map.insert("version".into(), version_value());
    map.insert("suite".into(), WireValue::Text(CPACE_KC2_SUITE.into()));
    map.insert(
        "offer_hash".into(),
        WireValue::Bytes(value.offer_hash.to_vec()),
    );
    map.insert(
        "transport_profile".into(),
        WireValue::Text(value.transport_profile.clone()),
    );
    map.insert(
        "candidate_id".into(),
        WireValue::Text(value.candidate_id.clone()),
    );
    map
}

fn negotiated_parameters_from_map(
    mut map: BTreeMap<String, WireValue>,
) -> Result<NegotiatedParameters, MessageError> {
    require_version(&mut map)?;
    require_pairing_suite(&mut map)?;
    let offer_hash = take_fixed::<32>(&mut map, "offer_hash")?;
    let transport_profile = take_text(&mut map, "transport_profile")?;
    let candidate_id = take_text(&mut map, "candidate_id")?;
    require_empty(&map)?;
    validate_transport_name(&transport_profile, "transport_profile")?;
    validate_transport_name(&candidate_id, "candidate_id")?;
    Ok(NegotiatedParameters {
        offer_hash,
        transport_profile,
        candidate_id,
    })
}

fn profile_array(profiles: &[ProfileName]) -> WireValue {
    let mut profiles = profiles.to_vec();
    profiles.sort_by(|left, right| left.as_str().as_bytes().cmp(right.as_str().as_bytes()));
    WireValue::Array(
        profiles
            .into_iter()
            .map(|profile| WireValue::Text(profile.as_str().into()))
            .collect(),
    )
}

fn profiles_from_array(values: Vec<WireValue>) -> Result<Vec<ProfileName>, MessageError> {
    let mut profiles = values
        .into_iter()
        .map(|value| match value {
            WireValue::Text(name) => {
                ProfileName::parse(&name).ok_or(MessageError::InvalidField("profiles"))
            }
            _ => Err(MessageError::InvalidField("profiles")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_profile_set(&profiles)?;
    profiles.sort_by(|left, right| left.as_str().as_bytes().cmp(right.as_str().as_bytes()));
    Ok(profiles)
}

fn validate_profile_set(profiles: &[ProfileName]) -> Result<(), MessageError> {
    let mut names = profiles
        .iter()
        .map(|profile| profile.as_str())
        .collect::<Vec<_>>();
    names.sort_unstable();
    if profiles.is_empty() || names.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(MessageError::InvalidField("profiles"));
    }
    Ok(())
}

fn require_pairing_suite(map: &mut BTreeMap<String, WireValue>) -> Result<(), MessageError> {
    match map.remove("suite") {
        Some(WireValue::Text(suite))
            if suite == CPACE_KC2_SUITE || suite == MANDATORY_PAIRING_SUITE =>
        {
            Ok(())
        }
        _ => Err(MessageError::InvalidField("suite")),
    }
}
