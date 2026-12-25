// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Static authentication capabilities of one document. An insertion supplies
//! readiness separately. A usable key shape implies neither activation nor trust.

use refineid_cms::ecdsa::Sec1UncompressedPoint;
use refineid_cms::rsa::RsaPublicKey;
use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm};

/// The authentication key described by a document's leaf certificate.
/// Platforms choose which of these profiles they can present.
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

/// Document-wide capabilities derived from the authentication leaf.
/// No PIN state, issuer trust or source selection is stored here.
pub struct DocumentCapabilities {
    authentication: Option<AuthenticationKey>,
}

impl DocumentCapabilities {
    pub(super) fn from_leaf(leaf: &OwnedCert) -> Self {
        Self {
            authentication: AuthenticationKey::from_certificate(leaf),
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
