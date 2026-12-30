// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Authentication readiness of a single local document source.

use refineid_apdu::CardTransport;
use refineid_auth::{
    AuthError, FlooredCredential, PinOps as _, PinSlot, PinStatus, check_retry_floor_with_scheme,
};
use refineid_cms::x509::OwnedCert;
use refineid_pkcs15::{Pkcs15Error, Pkcs15Ops as _};

use super::{AuthenticationKey, LeafReadError, LeafSlot};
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
    pub(super) const fn slot(self) -> LeafSlot {
        match self {
            Self::Primary => LeafSlot::Authentication,
            Self::Alternate => LeafSlot::AuthenticationAlt,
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

/// Immutable facts derived from one parsed authentication leaf. Possession
/// conveys no insertion readiness, issuer trust or permission to sign.
#[derive(Clone)]
pub struct AuthenticationLeaf {
    certificate: OwnedCert,
    profile: AuthenticationProfile,
    key: Option<std::sync::Arc<AuthenticationKey>>,
}

impl AuthenticationLeaf {
    /// Derive the status-probe profile and optional public key together.
    /// Unsupported keys still identify a document during setup.
    #[must_use]
    pub fn from_certificate(certificate: OwnedCert) -> Self {
        Self {
            profile: AuthenticationProfile::from_leaf(&certificate),
            key: AuthenticationKey::from_certificate(&certificate).map(std::sync::Arc::new),
            certificate,
        }
    }

    /// The original parsed public certificate.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    /// Observed public key when the encoding is supported.
    #[must_use]
    pub fn key(&self) -> Option<&AuthenticationKey> {
        self.key.as_deref()
    }

    /// Evidence for activation probes, independent of the current status.
    #[must_use]
    pub const fn profile(&self) -> AuthenticationProfile {
        self.profile
    }
}

impl PartialEq for AuthenticationLeaf {
    fn eq(&self, other: &Self) -> bool {
        self.certificate() == other.certificate()
    }
}

impl Eq for AuthenticationLeaf {}

impl core::fmt::Debug for AuthenticationLeaf {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("AuthenticationLeaf")
    }
}

/// A live Estonian directory credential. Only directory discovery can
/// associate its certificate path, PIN1 parameters and authentication key.
#[derive(Clone, Debug)]
pub struct DirectoryAuthentication {
    scan: std::sync::Weak<()>,
    leaf: AuthenticationLeaf,
    pin: super::DirectoryPin,
    reference: refineid_pkcs15::AuthenticationKeyReference,
    kind: super::DocumentKind,
}

impl DirectoryAuthentication {
    /// Read the directory-selected certificate and its PIN1 interpretation.
    /// Caller enforces its supported key types and PIN entry bounds.
    /// Only a read performed for the current scan can publish a key.
    /// A rediscovery for an existing PIN operation passes `None`.
    ///
    /// # Errors
    /// The application, directory, credential or leaf was missing or malformed.
    pub fn read<T: CardTransport>(
        card: &mut T,
        aid: &refineid_apdu::Aid,
        scan: Option<&super::LocalScan>,
    ) -> Result<Self, Pkcs15Error<T::Error>> {
        let profile = card.discover_authentication_profile(aid)?;
        let pin = super::DirectoryPin::discover(&profile)
            .ok_or(Pkcs15Error::InvalidData("directory PIN1"))?;
        let file = card.read_certificate_at(profile.auth_cert_path())?;
        let certificate = OwnedCert::from_der(file.as_bytes())
            .map_err(|_| Pkcs15Error::InvalidData("directory certificate"))?;
        let leaf = AuthenticationLeaf::from_certificate(certificate);
        leaf.key()
            .ok_or(Pkcs15Error::InvalidData("directory public key"))?;
        let kind = super::DocumentKind::from_estonian_directory(profile.auth_cert_path());
        let scan = scan.map(super::LocalScan::evidence).unwrap_or_default();
        Ok(Self {
            scan,
            leaf,
            pin,
            kind,
            reference: profile.auth_key_reference(),
        })
    }

    /// Authentication-only key reference from the same directory as the leaf.
    #[must_use]
    pub const fn reference(&self) -> refineid_pkcs15::AuthenticationKeyReference {
        self.reference
    }

    /// The selected application and its live PIN binding.
    #[must_use]
    pub const fn directory_pin(&self) -> &super::DirectoryPin {
        &self.pin
    }

    pub(super) fn belongs_to(&self, scan: &super::LocalScan) -> bool {
        self.scan.ptr_eq(&scan.evidence())
    }

    /// The validated authentication credential.
    #[must_use]
    pub const fn leaf(&self) -> &AuthenticationLeaf {
        &self.leaf
    }

    /// The PIN1 parameters for this directory key.
    #[must_use]
    pub const fn pin(&self) -> refineid_auth::CardPinParameters {
        self.pin.parameters()
    }

    /// Document family derived from the authentication certificate path.
    #[must_use]
    pub const fn kind(&self) -> super::DocumentKind {
        self.kind
    }
}

/// A certificate and its readiness from the same live card channel.
/// Its fields cannot be assembled from independent sources.
#[derive(Debug)]
pub struct LocalAuthentication {
    pub(super) certificate: AuthenticationLeaf,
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
        let certificate = file.slot().read(card).map_err(|error| match error {
            LeafReadError::File(e) => AuthenticationReadError::File(e),
            LeafReadError::InvalidCertificate => AuthenticationReadError::Interrupted,
        })?;
        let certificate = AuthenticationLeaf::from_certificate(certificate);
        let readiness = certificate
            .profile()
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
    pub const fn profile(&self) -> AuthenticationProfile {
        self.certificate.profile()
    }

    /// The discovery leaf for document identification, including setup.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        self.certificate.certificate()
    }

    /// Authentication readiness of this observation.
    #[must_use]
    pub const fn readiness(&self) -> AuthenticationReadiness {
        self.readiness
    }

    /// Compare document identity across native handles. A match permits
    /// retaining public metadata only. It never renews a login or an insertion.
    #[must_use]
    pub fn same_document(&self, other: &Self) -> bool {
        self.certificate == other.certificate
    }

    /// The public key offer of the current native observation.
    #[must_use]
    pub fn offer(&self) -> Option<AuthenticationCertificate> {
        (self.readiness == AuthenticationReadiness::Ready).then(|| AuthenticationCertificate {
            certificate: self.certificate.clone(),
            file: self.file,
        })
    }

    /// Read the qualified leaf on this channel only when the platform requests
    /// its containers. Setup has no publishable keys. A blocked PIN1 alone
    /// does not disable a separate signing credential.
    ///
    /// # Errors
    /// Report a missing or invalid signature file separately from setup.
    pub fn read_qualified<T: CardTransport>(
        &self,
        card: &mut T,
    ) -> Result<Option<OwnedCert>, LeafReadError<T::Error>> {
        if self.readiness == AuthenticationReadiness::AwaitingActivation {
            return Ok(None);
        }
        LeafSlot::Signature.read(card).map(Some)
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
    pub(super) certificate: AuthenticationLeaf,
    pub(super) file: AuthenticationFile,
}

impl AuthenticationCertificate {
    /// Borrow the validated leaf for token metadata before resolving issuers.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        self.certificate.certificate()
    }

    /// Consume the offer at a platform boundary that owns its parsed certificate.
    #[must_use]
    pub fn into_certificate(self) -> OwnedCert {
        self.certificate.certificate
    }

    /// Share the key and issuance facts with the token while retaining the offer.
    #[must_use]
    pub const fn leaf(&self) -> &AuthenticationLeaf {
        &self.certificate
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
    fn from_leaf(certificate: &OwnedCert) -> Self {
        Self(certificate.view().not_before)
    }

    /// Resolve issuance policy from the validated authentication certificate
    /// and PIN numbering. Current activation state still requires a live check.
    #[must_use]
    pub fn activation_scheme(
        &self,
        numbering: refineid_auth::PinReferenceScheme,
    ) -> Option<refineid_auth::ActivationScheme> {
        activation_scheme_for_card(numbering, Some(self.0))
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
        let scheme = self.activation_scheme(numbering);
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
