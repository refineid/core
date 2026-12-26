// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Static capabilities of one document. An insertion supplies
//! readiness separately. A usable key shape implies neither activation nor trust.

use super::{AuthenticationLeaf, DocumentKind};
use refineid_cms::ecdsa::Sec1UncompressedPoint;
use refineid_cms::rsa::RsaPublicKey;
use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm};

/// The authentication key described by a document's leaf certificate.
/// Platforms choose which of these profiles they can present.
#[derive(Clone)]
pub enum AuthenticationKey {
    /// Both PKCS#1 integers passed the RSA component constructors.
    Rsa(RsaPublicKey),
    /// The uncompressed point has the coordinate width of the named curve.
    Ec(NamedCurvePoint),
}

/// A known curve and its SEC 1 encoding shape, without a claim of key ownership
/// or cryptographic point verification.
#[derive(Clone)]
pub struct NamedCurvePoint {
    curve: EcCurve,
    point: Sec1UncompressedPoint,
}

impl NamedCurvePoint {
    fn new(curve: EcCurve, point: Sec1UncompressedPoint) -> Option<Self> {
        // SEC 1 section 2.3.3, uncompressed form 04 || X || Y.
        const COORDINATES: usize = 2;
        const FORMAT_OCTETS: usize = 1;
        const OCTET_BITS: usize = 8;
        let width = curve.bits().div_ceil(OCTET_BITS);
        let length = width.checked_mul(COORDINATES)?.checked_add(FORMAT_OCTETS)?;
        (width != 0 && point.len() == length).then_some(Self { curve, point })
    }

    /// Named curve from the certificate.
    #[must_use]
    pub const fn curve(&self) -> EcCurve {
        self.curve
    }

    /// The two uncompressed coordinates with their SEC 1 format octet.
    #[must_use]
    pub const fn point(&self) -> &Sec1UncompressedPoint {
        &self.point
    }
}

impl AuthenticationKey {
    /// Classify the authentication leaf once, independently of the transport.
    /// A document with an unsupported key remains identifiable for setup.
    #[must_use]
    pub fn from_certificate(leaf: &OwnedCert) -> Option<Self> {
        let spki = leaf.view().spki;
        match spki.algorithm() {
            PublicKeyAlgorithm::Rsa { .. } => spki.rsa_public_key().map(Self::Rsa),
            PublicKeyAlgorithm::Other => None,
            PublicKeyAlgorithm::Ec(curve) => {
                NamedCurvePoint::new(curve, spki.ec_public_key_point()?).map(Self::Ec)
            }
        }
    }
}

/// Credential family for a contactless PACE session. No secret is stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnsealCredentialKind {
    /// Card Access Number printed on the document.
    PersonalCan,
    /// Organizational PACE uses an operation-specific PIN or PUK.
    Organizational,
    /// MRZ information (ICAO Doc 9303 Part 11 section 4.4).
    Mrz,
}

/// Contactless travel data access. The card must also offer a supported PACE suite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TravelAccess {
    /// A known profile with a printed CAN.
    NfcWithCan,
    /// Generic ICAO PACE route. CAN support is optional.
    NfcWithMrz,
}

#[derive(Clone, Copy)]
enum Services {
    Citizen,
    Organization,
    Estonian,
    TravelOnly(TravelAccess),
    Unknown,
    RemoteAuthentication,
}

impl Services {
    const fn has_eid(self) -> bool {
        matches!(self, Self::Citizen | Self::Organization | Self::Estonian)
    }
}

impl DocumentKind {
    /// Profile facts are available before any authentication leaf is read.
    #[must_use]
    pub const fn capabilities(self) -> DocumentCapabilities {
        let services = match self {
            Self::FinnishCitizenV31 | Self::FinnishCitizenV40 => Services::Citizen,
            Self::FinnishOrganizationV50 => Services::Organization,
            Self::EstonianId2018 | Self::EstonianId2025 => Services::Estonian,
            Self::FinnishPassport => Services::TravelOnly(TravelAccess::NfcWithCan),
            Self::IcaoPassport => Services::TravelOnly(TravelAccess::NfcWithMrz),
            Self::Unrecognized => Services::Unknown,
        };
        DocumentCapabilities {
            kind: self,
            services,
            authentication: None,
        }
    }
}

/// Static profile features and the observed public key, if any.
/// No PIN state, issuer trust or source selection is stored here.
pub struct DocumentCapabilities {
    kind: DocumentKind,
    services: Services,
    authentication: Option<AuthenticationKey>,
}

impl DocumentCapabilities {
    /// A phone proves an authentication offer. It supplies no local card
    /// profile, management rights or travel application evidence.
    pub(super) fn remote(key: &AuthenticationKey) -> Self {
        Self {
            kind: DocumentKind::Unrecognized,
            services: Services::RemoteAuthentication,
            authentication: Some(key.clone()),
        }
    }

    pub(super) fn from_leaf(kind: DocumentKind, leaf: &AuthenticationLeaf) -> Self {
        let mut result = kind.capabilities();
        if result.can_authenticate() {
            result.authentication = leaf.key().cloned();
        }
        result
    }

    /// Profile used to derive these capabilities.
    #[must_use]
    pub const fn kind(&self) -> DocumentKind {
        self.kind
    }

    /// Profile supports eID authentication. Publication still requires a ready insertion.
    #[must_use]
    pub const fn can_authenticate(&self) -> bool {
        self.services.has_eid() || matches!(self.services, Services::RemoteAuthentication)
    }

    /// Profile supports document signing. This grants no signing permission.
    #[must_use]
    pub const fn can_sign_documents(&self) -> bool {
        self.services.has_eid()
    }

    /// Profile has a PIN management application.
    #[must_use]
    pub const fn can_manage_pins(&self) -> bool {
        self.services.has_eid()
    }

    /// Supported credential route, independent of current interface and readiness.
    #[must_use]
    pub const fn unseal_credential(&self) -> Option<UnsealCredentialKind> {
        match self.services {
            Services::Citizen
            | Services::Estonian
            | Services::TravelOnly(TravelAccess::NfcWithCan) => {
                Some(UnsealCredentialKind::PersonalCan)
            }
            Services::Organization => Some(UnsealCredentialKind::Organizational),
            Services::TravelOnly(TravelAccess::NfcWithMrz) => Some(UnsealCredentialKind::Mrz),
            Services::Unknown | Services::RemoteAuthentication => None,
        }
    }

    /// NFC travel application offered by this profile.
    #[must_use]
    pub const fn travel_access(&self) -> Option<TravelAccess> {
        match self.services {
            Services::Citizen => Some(TravelAccess::NfcWithCan),
            Services::TravelOnly(access) => Some(access),
            Services::Organization
            | Services::Estonian
            | Services::Unknown
            | Services::RemoteAuthentication => None,
        }
    }

    /// The authentication profile, if its public components are supported.
    #[must_use]
    pub const fn authentication_key(&self) -> Option<&AuthenticationKey> {
        self.authentication.as_ref()
    }
}

#[cfg(test)]
mod tests;
