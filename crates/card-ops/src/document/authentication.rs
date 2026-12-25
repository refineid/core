// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Authentication readiness of a single local document source.

use refineid_apdu::CardTransport;
use refineid_auth::{
    ActivationScheme, FlooredCredential, PinChangeRecord, PinOps as _, PinReferenceScheme, PinSlot,
    PinStatus, check_retry_floor_with_scheme, pin_awaits_activation,
    read_pin_change_record_with_scheme,
};
use refineid_cms::x509::OwnedCert;
use refineid_pkcs15::{CertSlot, Pkcs15Error, Pkcs15Ops as _};

use crate::pin::activation_scheme_for_card;

/// Only authentication files can supply a local browser identity.
#[derive(Clone, Copy)]
pub enum AuthenticationFile {
    /// Standard FINEID authentication file.
    Primary,
    /// Alternate FINEID authentication file.
    Alternate,
}

/// Public result of a counter-safe PIN1 check. No counter or secret escapes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthenticationReadiness {
    /// Can be offered for authentication. Execution still needs its own preflight.
    Ready,
    /// Factory state was observed. Keep the document available for setup.
    AwaitingActivation,
    /// No usable proof, or recovery is needed. This is not evidence of absence.
    Unavailable,
}

/// A certificate and its readiness from the same live card channel.
/// Its fields cannot be assembled from independent sources.
pub struct LocalAuthentication {
    pub(super) certificate: OwnedCert,
    pub(super) readiness: AuthenticationReadiness,
}

impl LocalAuthentication {
    /// Read the leaf and check PIN1 on the caller's current insertion.
    /// A failed probe never turns into a file miss or triggers file fallback.
    ///
    /// # Errors
    /// The selected file could not be read or was not a certificate.
    pub fn read<T: CardTransport>(
        card: &mut T,
        file: AuthenticationFile,
    ) -> Result<Self, Pkcs15Error<T::Error>> {
        let slot = match file {
            AuthenticationFile::Primary => CertSlot::Authentication,
            AuthenticationFile::Alternate => CertSlot::AuthenticationAlt,
        };
        let raw = card.read_certificate(slot)?;
        let certificate = OwnedCert::from_der(raw.as_bytes())
            .map_err(|_| Pkcs15Error::InvalidData("authentication certificate"))?;
        let readiness = probe(card, &certificate).unwrap_or(AuthenticationReadiness::Unavailable);
        Ok(Self {
            certificate,
            readiness,
        })
    }

    /// The discovery leaf for document identification, including setup.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    /// Authentication readiness of this observation.
    #[must_use]
    pub const fn readiness(&self) -> AuthenticationReadiness {
        self.readiness
    }

    /// Only a usable observation can become a browser certificate.
    #[must_use]
    pub fn into_offer(self) -> Option<AuthenticationCertificate> {
        (self.readiness == AuthenticationReadiness::Ready)
            .then_some(AuthenticationCertificate(self.certificate))
    }
}

/// A local authentication certificate admitted for publication on this insertion.
/// It grants no private-key operation.
pub struct AuthenticationCertificate(OwnedCert);

impl AuthenticationCertificate {
    /// Consume this offer at the platform publication boundary.
    #[must_use]
    pub fn into_certificate(self) -> OwnedCert {
        self.0
    }
}

fn probe<T: CardTransport>(
    card: &mut T,
    certificate: &OwnedCert,
) -> Option<AuthenticationReadiness> {
    card.select_pkcs15_application().ok()?;
    let (numbering, status) = card.pin1_status_and_scheme().ok()?;
    let scheme = activation_scheme_for_card(numbering, Some(certificate.view().not_before));
    let record = if numbering == PinReferenceScheme::Citizen {
        read_pin_change_record_with_scheme(card, numbering, PinSlot::Pin1).ok()?
    } else {
        PinChangeRecord::Unreadable
    };
    Some(classify(numbering, scheme, record, status))
}

fn classify(
    numbering: PinReferenceScheme,
    scheme: Option<ActivationScheme>,
    record: PinChangeRecord,
    status: PinStatus,
) -> AuthenticationReadiness {
    use AuthenticationReadiness::{AwaitingActivation, Ready, Unavailable};
    if let Some(scheme) = scheme {
        // FINEID S4-1 §4.6.2: even an untouched preset PIN has retries.
        // The management preflight avoids *attempting* an ambiguous activation.
        // Publication needs positive evidence that setup finished instead.
        if scheme == ActivationScheme::PresetActivationPin && record == PinChangeRecord::Unreadable
        {
            return Unavailable;
        }
        if pin_awaits_activation(scheme, record, status) {
            return AwaitingActivation;
        }
    } else if numbering != PinReferenceScheme::Estonian {
        return Unavailable;
    }
    if matches!(status, PinStatus::Locked)
        || matches!(status, PinStatus::Remaining(count) if count.is_exhausted())
        || check_retry_floor_with_scheme(FlooredCredential::Pin1, status, numbering).is_err()
    {
        return Unavailable;
    }
    Ready
}

#[cfg(test)]
mod tests;
