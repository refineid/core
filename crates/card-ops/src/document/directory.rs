// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A directory-selected PIN binding. A selection carries no credential and
//! grants no right to publish a key. The reader confirms it before use.

use refineid_apdu::{Aid, CardTransport};
use refineid_auth::{
    CardPinParameters, PinBlockEncoding, PinReferenceScheme, PinSlot,
    credentials::{PIN_MAX_LENGTH, PIN_MIN_LENGTH},
};
use refineid_pkcs15::{
    DiscoveredAuthenticationProfile, ObjectIdentifier, Pkcs15Ops as _, Pkcs15Path,
};

/// ISO/IEC 7816-15 links the authentication key to one PIN object by authId.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryPin {
    aid: Aid,
    path: Pkcs15Path,
    id: ObjectIdentifier,
    parameters: CardPinParameters,
}

impl DirectoryPin {
    pub(super) fn discover(profile: &DiscoveredAuthenticationProfile) -> Option<Self> {
        Self::from_parameters(
            profile.application_aid().clone(),
            profile.aod_path().clone(),
            profile.pin1_auth_id().clone(),
            CardPinParameters::from_aod(PinReferenceScheme::Estonian, profile.pin1()).ok()?,
        )
    }

    /// Bind one supported PIN1 range to its application, EF.AOD path and identifier.
    /// The caller still needs a matching live object and a current insertion.
    #[must_use]
    pub fn from_parameters(
        aid: Aid,
        path: Pkcs15Path,
        id: ObjectIdentifier,
        parameters: CardPinParameters,
    ) -> Option<Self> {
        if parameters.scheme() != PinReferenceScheme::Estonian
            || parameters.lengths().max() < PIN_MIN_LENGTH
            || parameters.lengths().min() > PIN_MAX_LENGTH
        {
            return None;
        }
        Some(Self {
            aid,
            path,
            id,
            parameters,
        })
    }

    /// Selected eID application.
    #[must_use]
    pub const fn application(&self) -> &Aid {
        &self.aid
    }

    /// PIN1 block and numbering discovered for this credential.
    #[must_use]
    pub const fn parameters(&self) -> CardPinParameters {
        self.parameters
    }

    /// GED24035_015 sections 8.3 and 8.5. Only the tested block can be
    /// changed by default on a matching EstEID 2025 authentication key.
    #[must_use]
    pub fn standard_pin1(&self) -> bool {
        let pin = self.parameters;
        let scheme = pin.scheme();
        pin.reference() == scheme.reference(PinSlot::Pin1)
            && pin.lengths().min() == PIN_MIN_LENGTH
            && pin.lengths().max() == PIN_MAX_LENGTH
            && matches!(pin.encoding(), PinBlockEncoding::Padded { stored_length, pad }
                if usize::from(stored_length) == refineid_auth::PIN_STORED_LENGTH && pad == scheme.pad())
    }

    /// Re-read the unique object on this channel and restore the application
    /// before the caller can send a credential. Absolute paths start at MF.
    pub fn confirm<T: CardTransport>(&self, card: &mut T) -> Option<CardPinParameters> {
        if !self.path.is_absolute_from_mf() {
            card.select_application(&self.aid).ok()?;
        }
        let aod = card.read_authentication_objects_at(&self.path).ok()?;
        let object = aod.unique_by_auth_id(&self.id)?;
        let live = CardPinParameters::from_aod(self.parameters.scheme(), object).ok()?;
        if live != self.parameters {
            return None;
        }
        card.select_application(&self.aid).ok()?;
        Some(live)
    }
}
