// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bind an SCS purpose to the key and credential actually advertised by the card.

use super::PinFailure;
use refineid_apdu::CardTransport;
use refineid_auth::{
    CardPinParameters, FlooredCredential, Pin2Role, PinBlockEncoding, PinOps as _,
    PinReferenceScheme, PinSlot, PinStatus, RetryFloorRefusal, check_retry_floor_with_scheme,
};
use refineid_card_ops::document::{
    AuthenticationFile, DirectoryAuthentication, DirectoryPin, DocumentKind, IssuerPath, LeafSlot,
    LocalAuthentication,
};
use refineid_cms::x509::OwnedCert;
use refineid_pkcs15::{
    AuthenticationKeyReference, DiscoveredQualifiedSignatureProfile, Pkcs15Ops as _,
};
use refineid_scs::SignPurpose;
use std::sync::OnceLock;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Credential {
    Fineid(PinReferenceScheme),
    Authentication {
        key: AuthenticationKeyReference,
        pin: DirectoryPin,
    },
    Qualified {
        directory: Box<DiscoveredQualifiedSignatureProfile>,
        pin: CardPinParameters<Pin2Role>,
    },
}

impl Credential {
    pub(super) const fn scheme(&self) -> PinReferenceScheme {
        match self {
            Self::Fineid(scheme) => *scheme,
            Self::Authentication { .. } | Self::Qualified { .. } => PinReferenceScheme::Estonian,
        }
    }

    pub(super) fn issuers<T: CardTransport>(
        &self,
        card: &mut T,
        leaf: &OwnedCert,
        purpose: SignPurpose,
    ) -> Option<IssuerPath> {
        if !matches!(self, Self::Fineid(_)) {
            // The EstEID application supplies leaves, not a FINEID CA directory.
            return Some(IssuerPath::select(leaf, &[]));
        }
        let slot = match purpose {
            SignPurpose::Authentication => LeafSlot::Authentication,
            SignPurpose::Qualified => LeafSlot::Signature,
        };
        IssuerPath::discover(card, leaf, slot, &[]).ok()
    }
}

pub(super) fn read_credential<T: CardTransport>(
    card: &mut T,
    kind: DocumentKind,
    identity: &OwnedCert,
    purpose: SignPurpose,
    feedback: &OnceLock<PinFailure>,
) -> Option<(OwnedCert, Credential)> {
    match kind {
        DocumentKind::EstonianId2025 => directory(card, identity, purpose, feedback),
        DocumentKind::FinnishCitizenV31
        | DocumentKind::FinnishCitizenV40
        | DocumentKind::FinnishOrganizationV50 => {
            card.select_pkcs15_application().ok()?;
            let live = LocalAuthentication::read(card, AuthenticationFile::Primary).ok()?;
            if live.offer()?.certificate() != identity {
                return None;
            }
            let leaf = match purpose {
                SignPurpose::Authentication => identity.clone(),
                SignPurpose::Qualified => live.read_qualified(card).ok()??,
            };
            card.select_pkcs15_application().ok()?;
            let (scheme, _) = card.pin1_status_and_scheme().ok()?;
            if scheme == PinReferenceScheme::Estonian {
                return None;
            }
            Some((leaf, Credential::Fineid(scheme)))
        }
        _ => None,
    }
}

fn directory<T: CardTransport>(
    card: &mut T,
    identity: &OwnedCert,
    purpose: SignPurpose,
    feedback: &OnceLock<PinFailure>,
) -> Option<(OwnedCert, Credential)> {
    let aid = card.estonian_application().ok()?;
    let live = DirectoryAuthentication::read(card, &aid, None).ok()?;
    if live.kind() != DocumentKind::EstonianId2025 || live.leaf().certificate() != identity {
        return None;
    }
    let scheme = PinReferenceScheme::Estonian;
    match purpose {
        SignPurpose::Authentication => {
            let pin = live.directory_pin();
            let parameters = pin.confirm(card)?;
            let status = card.pin_status_for_parameters(&parameters).ok()?;
            ready(FlooredCredential::Pin1, status)
                .inspect_err(|reason| {
                    let _ = feedback.set(*reason);
                })
                .ok()?;
            Some((
                identity.clone(),
                Credential::Authentication {
                    key: live.reference(),
                    pin: pin.clone(),
                },
            ))
        }
        SignPurpose::Qualified => {
            let profile = card.discover_qualified_signature_profile(&aid).ok()?;
            let pin = CardPinParameters::<Pin2Role>::from_aod(scheme, profile.pin2()).ok()?;
            // The signing primitive encodes the standard GED24035_015 PIN2 block.
            // Neither a different reference nor a different encoding can use it.
            if pin.reference() != scheme.reference(PinSlot::Pin2)
                || !matches!(pin.encoding(), PinBlockEncoding::Padded { stored_length, pad }
                    if usize::from(stored_length) == refineid_auth::PIN_STORED_LENGTH && pad == scheme.pad())
            {
                return None;
            }
            let file = card.read_certificate_at(profile.sign_cert_path()).ok()?;
            let leaf = OwnedCert::from_der(file.as_bytes()).ok()?;
            if &leaf == identity {
                return None;
            }
            card.select_application(&aid).ok()?;
            let status = card.pin_status_for_parameters(&pin).ok()?;
            ready(FlooredCredential::Pin2, status)
                .inspect_err(|reason| {
                    let _ = feedback.set(*reason);
                })
                .ok()?;
            if card
                .pin2_requires_change_before_signing_with_scheme(scheme)
                .ok()?
            {
                return None;
            }
            Some((
                leaf,
                Credential::Qualified {
                    directory: Box::new(profile),
                    pin,
                },
            ))
        }
    }
}

fn ready(role: FlooredCredential, status: PinStatus) -> Result<(), PinFailure> {
    if matches!(status, PinStatus::Locked)
        || matches!(status, PinStatus::Remaining(n) if n.is_exhausted())
    {
        return Err(PinFailure::Blocked);
    }
    check_retry_floor_with_scheme(role, status, PinReferenceScheme::Estonian).map_err(|error| {
        match error {
            RetryFloorRefusal::TriesBelowFloor { remaining, .. } => {
                PinFailure::Protected(remaining)
            }
            RetryFloorRefusal::CounterUnreadable { .. } => PinFailure::Unavailable,
        }
    })
}

#[cfg(test)]
mod tests;
