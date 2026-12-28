// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Paired reader identity and its public, session-confirmed observation.

use super::{AuthenticationLeaf, CertBundle};
use refineid_cms::x509::{OwnedCert, X509Error};
use refineid_remote::DisplayText;

/// Byte length of the pair identifier that names a remote reader.
///
/// RAPP §4.3 defines the fixed-width pairing identifier.
pub const PAIR_ID_SIZE: usize = 16;

/// Hex-encoded characters a [`RemoteSlotId`] renders as: two per byte.
const PAIR_ID_HEX_SIZE: usize = PAIR_ID_SIZE * 2;

/// Leading bytes of the pair identifier that name a remote token's
/// serial number; eight hex characters tell pairings apart in a
/// token list without printing the whole identifier.
const SERIAL_PAIR_ID_BYTES: usize = 4;

/// Prefix of a remote token's serial number, before the pair
/// identifier's leading hex.
const REMOTE_SERIAL_PREFIX: &str = "REMOTE-";

/// Why a candidate pair identifier is not a [`RemoteSlotId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteSlotIdError {
    /// The candidate is not a whole number of hex-encoded bytes.
    NotHex,
    /// The candidate decodes to a different number of bytes than a
    /// RAPP pair identifier.
    WrongLength,
}

impl core::fmt::Display for RemoteSlotIdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotHex => f.write_str("pair identifier is not hex"),
            Self::WrongLength => f.write_str("pair identifier is not a RAPP pair id length"),
        }
    }
}

/// The pair identifier of one paired remote RAPP reader.
///
/// The predicate -- a hex encoding of exactly [`PAIR_ID_SIZE`] bytes --
/// is checked once, here, so that every later holder of the value may
/// read it, use it as a slot key, and render it back to hex without
/// re-checking. The hex form is regenerated from the bytes rather than
/// kept beside them.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RemoteSlotId {
    bytes: [u8; PAIR_ID_SIZE],
}

impl RemoteSlotId {
    /// Validates a hex-encoded pair identifier from the pairing record.
    ///
    /// # Errors
    ///
    /// [`RemoteSlotIdError::NotHex`] when a character outside `[0-9a-f]`
    /// appears, [`RemoteSlotIdError::WrongLength`] when the decoded
    /// length is not [`PAIR_ID_SIZE`].
    pub fn parse(hex: &str) -> Result<Self, RemoteSlotIdError> {
        if hex.len() != PAIR_ID_HEX_SIZE {
            return Err(RemoteSlotIdError::WrongLength);
        }
        let mut bytes = [0; PAIR_ID_SIZE];
        hex::decode_to_slice(hex, &mut bytes).map_err(|_| RemoteSlotIdError::NotHex)?;
        Ok(Self { bytes })
    }

    /// A typed pairing record already established the exact wire width.
    #[must_use]
    pub const fn from_array(bytes: [u8; PAIR_ID_SIZE]) -> Self {
        Self { bytes }
    }

    /// The pair identifier's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PAIR_ID_SIZE] {
        &self.bytes
    }

    /// The serial number a token served through this pairing
    /// reports: `REMOTE-` and the identifier's leading four bytes as
    /// lower-case hex.
    #[must_use]
    pub fn token_serial(self) -> String {
        let mut serial = String::from(REMOTE_SERIAL_PREFIX);
        serial.push_str(&hex::encode(
            self.bytes.get(..SERIAL_PAIR_ID_BYTES).unwrap_or_default(),
        ));
        serial
    }

    /// The pair identifier re-encoded as lower-case hex.
    #[must_use]
    pub fn to_hex(self) -> String {
        hex::encode(self.bytes)
    }
}

impl core::fmt::Debug for RemoteSlotId {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("RemoteSlotId")
    }
}

/// The authentication certificate of the card the phone serves: DER-validated
/// here, and confirmed by fingerprint on a session by the host source
/// (RAPP v26.12.28 section 8.4 item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCertificate(CertBundle);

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
        Self(CertBundle::without_issuers(
            AuthenticationLeaf::from_certificate(certificate),
        ))
    }

    /// Link presentation material to this session's authentication key.
    /// The caller supplies public candidates, never a preselected path.
    #[must_use]
    pub fn with_issuers(self, candidates: &[OwnedCert], now: refineid_cms::x509::DateTime) -> Self {
        Self(self.0.with_issuers(candidates, now))
    }

    /// Reuse a cached link only while every issuer is current. An empty
    /// path is never evidence that discovery succeeded.
    #[must_use]
    pub fn issuers_current_at(&self, now: refineid_cms::x509::DateTime) -> bool {
        let path = self.bundle().path().certificates();
        !path.is_empty()
            && path.iter().all(|ca| {
                let view = ca.view();
                view.not_before <= now && now <= view.not_after
            })
    }

    /// Public material for the host's presentation boundary.
    #[must_use]
    pub const fn bundle(&self) -> &CertBundle {
        &self.0
    }

    /// Parsed key and certificate facts for this observation.
    #[must_use]
    pub const fn leaf(&self) -> &AuthenticationLeaf {
        self.0.leaf()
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
#[derive(Clone, PartialEq, Eq)]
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
    /// v26.12.28 section 8.4 item 3 says. The token exists exactly then.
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

impl core::fmt::Debug for RemoteOffer {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("RemoteOffer")
    }
}
