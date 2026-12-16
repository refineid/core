// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 object handle constants, [`ObjectKind`] mapping, and CA handle bounds.

use refineid_pkcs15::CertSlot;

use crate::ck::CkObjectHandle;

use super::trust::MAX_CA_CERTS;

/// Object handle for the authentication certificate. Fixed for the
/// process; the session's slot disambiguates which card it belongs
/// to. Non-zero (0 is [`crate::ck::CK_INVALID_HANDLE`]).
pub const OBJ_CERTIFICATE: CkObjectHandle = 1;
/// Object handle for the authentication private key. Fixed for the
/// process; shares [`crate::ck::CKA_ID`] with the certificate so NSS pairs them.
pub const OBJ_PRIVATE_KEY: CkObjectHandle = 2;
/// Object handle for the authentication public key, derived from the
/// certificate SPKI. Shares [`crate::ck::CKA_ID`] with the other two objects.
pub const OBJ_PUBLIC_KEY: CkObjectHandle = 3;
/// Object handle for the token's one profile object
/// ([`ObjectKind::Profile`]). Fixed for the process; the object is a
/// constant of the module, not of the card.
pub const OBJ_PROFILE: CkObjectHandle = 4;
/// Base object handle for on-card and persisted CA certificates.
/// Subsequent CA certificates receive sequential handles: `OBJ_CA_BASE + index`.
/// The range is [`MAX_CA_OBJECTS`] wide; the NSS trust record of the CA
/// certificate at `index` follows it at
/// `OBJ_CA_BASE + MAX_CA_OBJECTS + index`, so a trust record's handle
/// names its certificate by the same index.
pub const OBJ_CA_BASE: CkObjectHandle = 5;
/// The CA certificate slots this module reads from the card, in the
/// order they are read: the issuing CA (EF.4336), then the root
/// (EF.4334).
pub(super) const ON_CARD_CA_SLOTS: &[CertSlot] = &[CertSlot::IssuingCaEcc, CertSlot::RootCa];
/// The most CA certificate objects one token carries: the persisted
/// cache's bound plus the slots read from the card.
/// [`super::ca::RefinedTrustStore`] holds no more, which keeps every
/// [`ObjectKind::Ca`] handle inside its range and every
/// [`ObjectKind::Trust`] handle inside the range that follows.
pub(super) const MAX_CA_OBJECTS: usize = MAX_CA_CERTS + ON_CARD_CA_SLOTS.len();
/// One past the last handle offset, from [`OBJ_CA_BASE`], of a trust
/// record: the CA certificate range and the trust range together.
pub(super) const CA_AND_TRUST_HANDLE_OFFSETS: usize = MAX_CA_OBJECTS * 2;
/// The handle range one raised token occupies. Each token the module
/// raises takes the next range, so a handle of a withdrawn token
/// names no object of the token that replaced it.
pub(super) const TOKEN_HANDLE_SPACE: CkObjectHandle = 1 << 16;

/// Which of the token's objects an attribute query refers to.
///
/// HARD LIMIT: the token claims exactly one profile,
/// [`crate::ck::CKP_PUBLIC_CERTIFICATES_TOKEN`], through [`Self::Profile`]. Never
/// add a second `CKO_PROFILE` object, and never one answering
/// `CKA_PROFILE_ID` = `CKP_AUTHENTICATION_TOKEN`: that profile invites
/// a client to log in proactively, and a PIN prompt must appear only
/// when a TLS handshake actually needs the key, never at browser
/// startup. The public-certificates profile asserts nothing about the
/// key or the login; it only says the certificates are readable
/// without one, which they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// The X.509 authentication certificate ([`crate::ck::CKO_CERTIFICATE`]).
    Certificate,
    /// The authentication public key ([`crate::ck::CKO_PUBLIC_KEY`]), from the
    /// certificate SPKI.
    PublicKey,
    /// The authentication private key ([`crate::ck::CKO_PRIVATE_KEY`]).
    PrivateKey,
    /// The profile object ([`crate::ck::CKO_PROFILE`]) claiming
    /// [`crate::ck::CKP_PUBLIC_CERTIFICATES_TOKEN`]: the token's certificates
    /// are readable without a login. Built from specification
    /// constants alone, so it exists on every token the module raises,
    /// local or phone-served, whatever the card carries.
    Profile,
    /// Dynamic CA certificate object at index `usize`.
    Ca(usize),
    /// The NSS trust record ([`crate::ck::CKO_NSS_TRUST`]) of the CA certificate
    /// at index `usize`; exists exactly when that [`Self::Ca`] does.
    Trust(usize),
}

/// A handle offset for a CA certificate or trust index; an index no
/// handle can carry saturates to a handle that names nothing.
pub(super) fn handle_offset(index: usize) -> CkObjectHandle {
    CkObjectHandle::try_from(index).unwrap_or(CkObjectHandle::MAX)
}

impl ObjectKind {
    /// Resolve an object handle to its kind, or `None` when the
    /// handle names no valid object range this token exposes.
    #[must_use]
    pub(crate) fn from_handle(handle: CkObjectHandle) -> Option<Self> {
        match handle {
            OBJ_CERTIFICATE => Some(Self::Certificate),
            OBJ_PRIVATE_KEY => Some(Self::PrivateKey),
            OBJ_PUBLIC_KEY => Some(Self::PublicKey),
            OBJ_PROFILE => Some(Self::Profile),
            h if h >= OBJ_CA_BASE => {
                let offset = usize::try_from(h - OBJ_CA_BASE).ok()?;
                match offset {
                    o if o < MAX_CA_OBJECTS => Some(Self::Ca(o)),
                    o if o < CA_AND_TRUST_HANDLE_OFFSETS => Some(Self::Trust(o - MAX_CA_OBJECTS)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The object handle for this kind.
    #[must_use]
    pub(crate) fn handle(self) -> CkObjectHandle {
        match self {
            Self::Certificate => OBJ_CERTIFICATE,
            Self::PrivateKey => OBJ_PRIVATE_KEY,
            Self::PublicKey => OBJ_PUBLIC_KEY,
            Self::Profile => OBJ_PROFILE,
            Self::Ca(idx) => OBJ_CA_BASE.saturating_add(handle_offset(idx)),
            Self::Trust(idx) => {
                OBJ_CA_BASE.saturating_add(handle_offset(idx.saturating_add(MAX_CA_OBJECTS)))
            }
        }
    }
}
