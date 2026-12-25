// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Authentication readiness of a single local document source.

use refineid_apdu::CardTransport;
use refineid_auth::{
    AuthError, FlooredCredential, PinOps as _, PinSlot, PinStatus, check_retry_floor_with_scheme,
};
use refineid_cms::x509::OwnedCert;
use refineid_pkcs15::{CertSlot, Pkcs15Error, Pkcs15Ops as _};

use crate::pin::activation_scheme_for_card;

/// Only authentication files can supply a local browser identity.
#[derive(Clone, Copy, Debug)]
pub enum AuthenticationFile {
    /// Standard FINEID authentication file.
    Primary,
    /// Alternate FINEID authentication file.
    Alternate,
}

impl AuthenticationFile {
    pub(super) const fn slot(self) -> CertSlot {
        match self {
            Self::Primary => CertSlot::Authentication,
            Self::Alternate => CertSlot::AuthenticationAlt,
        }
    }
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

/// Failure to identify the leaf versus a terminal error after selecting it.
#[derive(Debug)]
pub enum AuthenticationReadError<E> {
    /// The file could not be opened or read. Only a missing file permits
    /// profile discovery on the same connection.
    File(Pkcs15Error<E>),
    /// The leaf did not parse or the channel failed during readiness checks.
    /// No more commands may be sent on that channel.
    Interrupted,
}

/// A certificate and its readiness from the same live card channel.
/// Its fields cannot be assembled from independent sources.
pub struct LocalAuthentication {
    pub(super) certificate: OwnedCert,
    pub(super) file: AuthenticationFile,
    pub(super) readiness: AuthenticationReadiness,
}

impl LocalAuthentication {
    /// Read the leaf and check activation and PIN1 on the caller's current insertion.
    /// A failed probe never turns into a file miss or triggers file fallback.
    ///
    /// # Errors
    /// The selected file could not be read or parsed, or a probe was interrupted.
    pub fn read<T: CardTransport>(
        card: &mut T,
        file: AuthenticationFile,
    ) -> Result<Self, AuthenticationReadError<T::Error>> {
        let slot = file.slot();
        let raw = card
            .read_certificate(slot)
            .map_err(AuthenticationReadError::File)?;
        let certificate = OwnedCert::from_der(raw.as_bytes())
            .map_err(|_| AuthenticationReadError::Interrupted)?;
        let readiness = AuthenticationProfile::from_leaf(&certificate)
            .recheck(card)
            .ok_or(AuthenticationReadError::Interrupted)?;
        Ok(Self {
            certificate,
            file,
            readiness,
        })
    }

    /// Non-secret profile used to repeat the status probes on this insertion.
    #[must_use]
    pub fn profile(&self) -> AuthenticationProfile {
        AuthenticationProfile::from_leaf(&self.certificate)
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
        (self.readiness == AuthenticationReadiness::Ready).then_some(AuthenticationCertificate {
            certificate: self.certificate,
            file: self.file,
        })
    }
}

/// A local authentication certificate admitted for publication on this insertion.
/// It grants no private-key operation.
#[derive(Clone, Debug)]
pub struct AuthenticationCertificate {
    certificate: OwnedCert,
    pub(super) file: AuthenticationFile,
}

impl AuthenticationCertificate {
    /// Borrow the validated leaf for token metadata before resolving issuers.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    /// Consume this offer at the platform publication boundary.
    #[must_use]
    pub fn into_certificate(self) -> OwnedCert {
        self.certificate
    }
}

/// Issuance evidence retained with one insertion, without a second copy
/// of the certificate. A recheck cannot construct a new certificate offer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthenticationProfile(refineid_cms::x509::DateTime);

impl core::fmt::Debug for AuthenticationProfile {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("AuthenticationProfile")
    }
}

impl AuthenticationProfile {
    pub(super) fn from_leaf(certificate: &OwnedCert) -> Self {
        Self(certificate.view().not_before)
    }

    /// Check mutable state on the original insertion. A broken or refused
    /// channel returns `None` and must not be used for further commands.
    pub fn recheck<T: CardTransport>(&self, card: &mut T) -> Option<AuthenticationReadiness> {
        use AuthenticationReadiness::{AwaitingActivation, Ready, Unavailable};
        card.select_pkcs15_application().ok()?;
        let (numbering, status) = card.pin1_status_and_scheme().ok()?;
        if matches!(status, PinStatus::Other(_)) {
            return None;
        }
        let scheme = activation_scheme_for_card(numbering, Some(self.0));
        match refineid_auth::activation::require_activated(
            card,
            numbering,
            scheme,
            Some((PinSlot::Pin1, status)),
        ) {
            Ok(()) => {}
            Err(AuthError::ActivationRequired(_)) => return Some(AwaitingActivation),
            Err(AuthError::ActivationUnconfirmed) => return Some(Unavailable),
            Err(_) => return None,
        }
        if matches!(status, PinStatus::Locked)
            || matches!(status, PinStatus::Remaining(count) if count.is_exhausted())
            || check_retry_floor_with_scheme(FlooredCredential::Pin1, status, numbering).is_err()
        {
            return Some(Unavailable);
        }
        Some(Ready)
    }
}

#[cfg(test)]
mod tests;
