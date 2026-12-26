// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Validated `pairing-offer` and its monotonic lifetime deadline.

use core::fmt;
use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::{
    CPACE_KC2_SUITE, OFFER_ID_SIZE, OFFER_TTL_MS, OfferId, ProfileName, TransportCandidate,
    TransportProfile, WireValue, encode_deterministic_cbor,
};

use super::wire::{
    PairingOfferError, SCHEME, decode_bootstrap_map, take_array, take_bytes, take_header,
    take_text_array, take_unsigned, transport_from_value, transport_to_value, version_value,
};

/// Upper bound on an encoded offer: the 509-byte ATT value capacity at the
/// minimum ATT MTU of 512 (RAPP v26.12.26 §4.2).
pub const MAX_OFFER_SIZE: usize = 509;

/// Fields of the `pairing-offer` schema.
const OFFER_FIELDS: [&str; 7] = [
    "scheme",
    "version",
    "offer_id",
    "suites",
    "profiles",
    "transports",
    "offer_ttl_ms",
];

/// Validated `pairing-offer` per RAPP v26.12.26 §4.2.
///
/// Every transport entry is the registered entry of its profile, the entries
/// are sorted by profile with no duplicates, and `offer_id` is random.
#[derive(Clone, Eq, PartialEq)]
pub struct PairingOffer {
    /// Random one-off offer identifier.
    pub offer_id: OfferId,
    /// Ordered supported cryptographic suites.
    pub suites: Vec<String>,
    /// Ordered offered credential-profile registry names.
    pub profiles: Vec<ProfileName>,
    /// Registered entries of the transports the offer is served on.
    pub transports: Vec<TransportCandidate>,
    /// Offer lifetime, fixed at [`OFFER_TTL_MS`].
    pub offer_ttl_ms: u64,
}

/// Monotonic lifetime of one in-memory pairing offer.
///
/// The timestamp origin is deliberately supplied by the platform so the same
/// core works across operating systems. It is meaningful only inside the
/// process that created or scanned the offer and is never serialized.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PairingOfferDeadline {
    started_at_ms: u64,
    expires_at_ms: u64,
}

impl PairingOfferDeadline {
    /// Construct the local deadline for a validated offer.
    ///
    /// # Errors
    /// [`PairingOfferError::DeadlineOverflow`] when the deadline arithmetic
    /// overflows.
    pub fn from_offer(offer: &PairingOffer, started_at_ms: u64) -> Result<Self, PairingOfferError> {
        offer.validate()?;
        let expires_at_ms = started_at_ms
            .checked_add(offer.offer_ttl_ms)
            .ok_or(PairingOfferError::DeadlineOverflow)?;
        Ok(Self {
            started_at_ms,
            expires_at_ms,
        })
    }

    /// Monotonic time at which the offer expires.
    #[must_use]
    pub const fn expires_at_ms(self) -> u64 {
        self.expires_at_ms
    }

    /// Whether the offer is still live on this monotonic clock.
    #[must_use]
    pub const fn is_live(self, now_ms: u64) -> bool {
        now_ms >= self.started_at_ms && now_ms < self.expires_at_ms
    }
}

impl PairingOffer {
    /// Create the custodian's offer from a CSPRNG-provided identifier, the
    /// offered credential profiles, and the transports it is served on.
    ///
    /// # Errors
    /// [`PairingOfferError`] when the offer fails structural or policy
    /// validation.
    pub fn create(
        offer_id: OfferId,
        profiles: Vec<ProfileName>,
        transports: &[TransportProfile],
    ) -> Result<Self, PairingOfferError> {
        let mut transports = transports.to_vec();
        transports.sort_unstable();
        transports.dedup();
        Self::reconstruct(
            offer_id,
            vec![CPACE_KC2_SUITE.to_owned()],
            profiles,
            transports
                .into_iter()
                .map(TransportProfile::offer_entry)
                .collect(),
            OFFER_TTL_MS,
        )
    }

    /// The offer entry of `profile`, when the offer is served on it.
    #[must_use]
    pub fn entry(&self, profile: TransportProfile) -> Option<&TransportCandidate> {
        self.transports
            .iter()
            .find(|candidate| candidate.profile == profile.name())
    }

    /// Construct and validate an offer from its parts.
    ///
    /// # Errors
    /// [`PairingOfferError`] when the offer fails structural or policy
    /// validation.
    pub fn reconstruct(
        offer_id: OfferId,
        suites: Vec<String>,
        profiles: Vec<ProfileName>,
        transports: Vec<TransportCandidate>,
        offer_ttl_ms: u64,
    ) -> Result<Self, PairingOfferError> {
        let offer = Self {
            offer_id,
            suites,
            profiles,
            transports,
            offer_ttl_ms,
        };
        offer.validate()?;
        Ok(offer)
    }

    /// Serialize the canonical pairing offer into deterministic CBOR.
    ///
    /// # Errors
    /// [`PairingOfferError`] on validation failure or if the encoded length
    /// exceeds the maximum permitted offer size.
    pub fn to_cbor(&self) -> Result<Vec<u8>, PairingOfferError> {
        self.validate()?;
        let encoded = encode_deterministic_cbor(&WireValue::Map(self.to_map()))?;
        if encoded.len() > MAX_OFFER_SIZE {
            return Err(PairingOfferError::Oversized { got: encoded.len() });
        }
        Ok(encoded)
    }

    /// Decode a deterministic-CBOR byte slice into a validated offer.
    ///
    /// # Errors
    /// [`PairingOfferError`] on a wrong scheme, unexpected fields, malformed
    /// payload, or failed structural or policy validation.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, PairingOfferError> {
        Self::from_map(decode_bootstrap_map(bytes)?)
    }

    /// Reconstruct an offer from its decoded map.
    pub(super) fn from_map(
        mut map: BTreeMap<String, WireValue>,
    ) -> Result<Self, PairingOfferError> {
        take_header(&mut map, &OFFER_FIELDS)?;
        let offer_id = take_bytes(&mut map, "offer_id")?;
        let offer_id =
            OfferId::reconstruct(&offer_id).map_err(|_| PairingOfferError::WrongLength {
                field: "offer_id",
                expected: OFFER_ID_SIZE,
                got: offer_id.len(),
            })?;
        let suites = take_text_array(&mut map, "suites")?;
        let profiles = take_text_array(&mut map, "profiles")?
            .into_iter()
            .map(|name| ProfileName::parse(&name).ok_or(PairingOfferError::InvalidProfile))
            .collect::<Result<Vec<_>, _>>()?;
        let transport_values = take_array(&mut map, "transports")?;
        let transports = transport_values
            .into_iter()
            .map(transport_from_value)
            .collect::<Result<Vec<_>, _>>()?;
        let offer_ttl_ms = take_unsigned(&mut map, "offer_ttl_ms")?;
        Self::reconstruct(offer_id, suites, profiles, transports, offer_ttl_ms)
    }

    /// The offer, when it lists the transport `profile` it arrived over.
    pub(super) fn served_over(self, profile: TransportProfile) -> Result<Self, PairingOfferError> {
        if self.entry(profile).is_none() {
            return Err(PairingOfferError::TransportNotOffered);
        }
        Ok(self)
    }

    /// Hash the deterministic offer per RAPP v26.12.26 §4.2.
    ///
    /// # Errors
    /// [`PairingOfferError`] when deterministic encoding fails.
    pub fn offer_hash(&self) -> Result<[u8; 32], PairingOfferError> {
        let encoded = self.to_cbor()?;
        Ok(Sha256::digest(&encoded).into())
    }

    fn validate(&self) -> Result<(), PairingOfferError> {
        if self.suites.is_empty() || self.profiles.is_empty() || self.transports.is_empty() {
            return Err(PairingOfferError::EmptyRequiredArray);
        }
        for (index, profile) in self.profiles.iter().enumerate() {
            if self.profiles[..index].contains(profile) {
                return Err(PairingOfferError::InvalidProfile);
            }
        }
        if !self.suites.iter().any(|suite| suite == CPACE_KC2_SUITE) {
            return Err(PairingOfferError::MandatorySuiteMissing);
        }
        if self.offer_ttl_ms != OFFER_TTL_MS {
            return Err(PairingOfferError::InvalidTtl {
                got: self.offer_ttl_ms,
            });
        }
        let mut previous: Option<TransportProfile> = None;
        for candidate in &self.transports {
            let profile = TransportProfile::parse(&candidate.profile)
                .ok_or(PairingOfferError::InvalidTransport)?;
            if *candidate != profile.offer_entry() {
                return Err(PairingOfferError::InvalidTransport);
            }
            if previous
                .is_some_and(|earlier| earlier.name().as_bytes() >= profile.name().as_bytes())
            {
                return Err(PairingOfferError::InvalidTransport);
            }
            previous = Some(profile);
        }
        Ok(())
    }

    pub(super) fn to_map(&self) -> BTreeMap<String, WireValue> {
        BTreeMap::from([
            ("scheme".to_owned(), WireValue::Text(SCHEME.to_owned())),
            ("version".to_owned(), version_value()),
            (
                "offer_id".to_owned(),
                WireValue::Bytes(self.offer_id.as_bytes().to_vec()),
            ),
            (
                "suites".to_owned(),
                WireValue::Array(self.suites.iter().cloned().map(WireValue::Text).collect()),
            ),
            (
                "profiles".to_owned(),
                WireValue::Array(
                    self.profiles
                        .iter()
                        .map(|profile| WireValue::Text(profile.as_str().to_owned()))
                        .collect(),
                ),
            ),
            (
                "transports".to_owned(),
                WireValue::Array(self.transports.iter().map(transport_to_value).collect()),
            ),
            (
                "offer_ttl_ms".to_owned(),
                WireValue::Unsigned(self.offer_ttl_ms),
            ),
        ])
    }
}

impl fmt::Debug for PairingOffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PairingOffer")
            .field("offer_id", &self.offer_id)
            .field("suites", &self.suites)
            .field("profiles", &self.profiles)
            .field("transports", &self.transports)
            .field("offer_ttl_ms", &self.offer_ttl_ms)
            .finish()
    }
}
