// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Public identity confirmed by a paired phone.

use crate::slot_kind::RemoteSlotId;
use alloc::string::String;
use refineid_card_ops::document::AuthenticationLeaf;
use refineid_cms::x509::{OwnedCert, X509Error};
use refineid_remote::DisplayText;

/// The authentication certificate of the card the phone serves: DER-validated
/// here, and confirmed by fingerprint on a session by the host source
/// (RAPP v26.11.8 section 8.4 item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCertificate(AuthenticationLeaf);

impl SessionCertificate {
    /// Validate `der` as an X.509 certificate confirmed by fingerprint on a
    /// session.
    ///
    /// # Errors
    /// [`X509Error`] when `der` does not decode as an X.509 certificate.
    pub fn new(der: &[u8]) -> Result<Self, X509Error> {
        OwnedCert::from_der(der).map(Self::from_certificate)
    }

    /// Retain the authentication facts of an already parsed certificate
    /// confirmed by the host on its RAPP session.
    #[must_use]
    pub fn from_certificate(certificate: OwnedCert) -> Self {
        Self(AuthenticationLeaf::from_certificate(certificate))
    }

    pub(crate) const fn leaf(&self) -> &AuthenticationLeaf {
        &self.0
    }

    /// The validated certificate.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        self.0.certificate()
    }

    /// The certificate's DER.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        self.certificate().to_der()
    }
}

/// What one paired phone offers at the moment it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteOffer {
    pair_id: RemoteSlotId,
    label: String,
    context: DisplayText,
    certificate: Option<SessionCertificate>,
}

impl RemoteOffer {
    /// Describes the offered pairing.
    ///
    /// `context` names this computer to the holder on the phone's
    /// consent view; it travels with every signature request.
    /// `certificate` is present while the source offers the card: a
    /// certificate whose fingerprint the phone confirmed on a session,
    /// kept between sessions until the offer is withdrawn as RAPP
    /// v26.11.8 section 8.4 item 3 says. The token exists exactly then.
    #[must_use]
    pub const fn new(
        pair_id: RemoteSlotId,
        label: String,
        context: DisplayText,
        certificate: Option<SessionCertificate>,
    ) -> Self {
        Self {
            pair_id,
            label,
            context,
            certificate,
        }
    }

    /// The pairing the offer belongs to.
    #[must_use]
    pub const fn pair_id(&self) -> &RemoteSlotId {
        &self.pair_id
    }

    /// The name the phone is shown under.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The text naming this computer to the holder.
    #[must_use]
    pub const fn context(&self) -> &DisplayText {
        &self.context
    }

    /// The certificate the phone confirmed on a session, while the
    /// source offers it.
    #[must_use]
    pub const fn certificate(&self) -> Option<&SessionCertificate> {
        self.certificate.as_ref()
    }
}
