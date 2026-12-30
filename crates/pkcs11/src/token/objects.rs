// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Token key material, gating, and cached [`TokenObjects`].

use refineid_card_ops::document::{AuthenticationKey, AuthenticationLeaf, NamedCurvePoint};
use refineid_cms::rsa::RsaPublicKey;
use refineid_cms::x509::{EcCurve, OwnedCert};
use refineid_digest::Sha1;

use crate::ck::{CKK_EC, CKK_RSA, CKR_DEVICE_ERROR, CkObjectHandle, CkRv, CkUlong};
use crate::sign::KeyProfile;

use super::ca::{CaObject, RefinedTrustStore};
use super::card_session::{CardSessionProfile, DirectoryAuthProfile};
use super::der::{OID_SERIAL_NUMBER, extract_common_name, extract_dn_attribute};
use super::handles::{ObjectKind, TOKEN_HANDLE_SPACE};
use super::personal_code::PersonalCode;

/// Fixed human-readable token / object label used when the card's
/// certificate carries no usable common name. NSS shows it in the
/// certificate-selection UI.
const DEFAULT_LABEL: &str = "FINEID";

/// Only this module can construct the point behind the P-384 attributes.
#[derive(Clone)]
pub(super) struct P384Point(NamedCurvePoint);

impl P384Point {
    pub(super) const fn point(&self) -> &refineid_cms::ecdsa::Sec1UncompressedPoint {
        self.0.point()
    }
}

/// Only the profiles supported by the PKCS#11 implementation.
#[derive(Clone)]
pub(super) enum TokenKeyMaterial {
    Rsa(RsaPublicKey),
    P384(P384Point),
}

impl core::fmt::Debug for TokenKeyMaterial {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(match self {
            Self::Rsa(_) => "Rsa",
            Self::P384(_) => "P384",
        })
    }
}

impl TokenKeyMaterial {
    fn extract(leaf: &AuthenticationLeaf) -> Result<Self, CkRv> {
        match leaf.key().cloned() {
            Some(AuthenticationKey::Rsa(key)) => Ok(Self::Rsa(key)),
            Some(AuthenticationKey::Ec(key)) if key.curve() == EcCurve::Secp384r1 => {
                Ok(Self::P384(P384Point(key)))
            }
            Some(AuthenticationKey::Ec(_)) | None => Err(CKR_DEVICE_ERROR),
        }
    }

    #[must_use]
    pub(crate) const fn key_type(&self) -> CkUlong {
        match self {
            Self::Rsa(_) => CKK_RSA,
            Self::P384(_) => CKK_EC,
        }
    }

    #[must_use]
    pub(crate) const fn key_profile(&self) -> KeyProfile {
        match self {
            Self::Rsa(_) => KeyProfile::Rsa,
            Self::P384(_) => KeyProfile::P384,
        }
    }
}

/// What authenticates the holder before the authentication key signs.
///
/// The token reports the answer twice, and both reports follow from
/// this one value: as [`crate::ck::CKF_LOGIN_REQUIRED`] in its token
/// information ("there are some cryptographic functions that a user
/// MUST be logged in to perform", PKCS#11 v3.1 section 3.2 table 6)
/// and as the private key's [`crate::ck::CKA_PRIVATE`] ("a user may not access
/// the object until the user has been authenticated to the token",
/// section 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyGate {
    /// `C_Login` on this computer: the card verifies the PIN1 the
    /// login carried, and each signature presents it again. The key
    /// is a private object.
    Login,
    /// A native key provider prompts on the computer at signing time.
    Platform(crate::platform::PlatformCard),
    /// The paired phone holding the card: it verifies PIN 1 itself
    /// and asks the holder on its own screen for each signature, so
    /// no login on this computer gates the key. The key is a public
    /// object, and the token requires no login.
    Device,
}

/// A ready local offer can resume a card transaction. A phone leaf
/// needs only offline issuers. Both retain their validated identity.
#[derive(Debug, Clone)]
pub(super) enum TokenLeaf {
    Local {
        offer: refineid_card_ops::document::AuthenticationCertificate,
        chip: refineid_pkcs15::TokenSerial,
        issuers: IssuerState,
    },
    Eager(refineid_card_ops::document::AuthenticationCertificate),
    /// Directory-discovered local leaf awaiting an offline issuer lookup.
    Directory(Box<refineid_card_ops::document::DirectoryAuthentication>),
    Phone(crate::remote::SessionCertificate),
    Resolved(AuthenticationLeaf),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum IssuerState {
    Pending,
    Resolved,
}

impl TokenLeaf {
    const fn certificate(&self) -> &OwnedCert {
        self.facts().certificate()
    }

    const fn facts(&self) -> &AuthenticationLeaf {
        match self {
            Self::Local { offer, .. } | Self::Eager(offer) => offer.leaf(),
            Self::Directory(admission) => admission.leaf(),
            Self::Phone(session) => session.leaf(),
            Self::Resolved(certificate) => certificate,
        }
    }
}

/// The token objects, parsed from the card's authentication
/// certificate and cached per slot while the same card stays present.
#[derive(Debug, Clone)]
pub struct TokenObjects {
    /// The parsed leaf authentication certificate.
    pub(super) leaf: TokenLeaf,
    pub(super) kind: refineid_card_ops::document::DocumentKind,
    /// [`crate::ck::CKA_ID`]: SHA-1 of the SPKI DER, shared by cert and key.
    auth_cert_id: Sha1,
    /// Human-readable label for [`crate::ck::CKA_LABEL`]: the holder's personal
    /// code from the common name, else the common name, else
    /// [`DEFAULT_LABEL`].
    auth_cert_label: String,
    /// The identifier printed on the card body, reported in
    /// `CK_TOKEN_INFO.serialNumber`: the Estonian document number
    /// from EF.5007 / EF.D003, or the plastic-printed serial
    /// [`refineid_pkcs15::derive_printed_serial`] extracts from EF.TokenInfo (the
    /// form a citizen can check against the card body), falling back
    /// to the full rendered serial [`refineid_pkcs15::render_chip_serial`] returns;
    /// empty when the card reports none.
    token_serial: String,
    /// Key-type specific material extracted and validated from the SPKI.
    key_material: TokenKeyMaterial,
    /// Intermediate and root CA certificate store.
    pub(super) ca_store: RefinedTrustStore,
    /// What authenticates the holder before the key signs.
    key_gate: KeyGate,
    /// Card session profile (FINEID or ISO/IEC 7816-15 directory-discovered).
    session_profile: CardSessionProfile,
    /// Which raised token these objects belong to; its handles are
    /// offset by this many [`TOKEN_HANDLE_SPACE`]s.
    generation: CkObjectHandle,
    /// Exact registry lifetime pinned to this generation of handles.
    source: Option<refineid_card_ops::document::PublishedSource>,
}

impl TokenObjects {
    /// Build token objects from a parsed leaf authentication certificate,
    /// gated by `key_gate`.
    ///
    /// # Errors
    /// [`CKR_DEVICE_ERROR`] if the key algorithm is neither RSA nor
    /// secp384r1 EC (the only two FINEID auth profiles).
    #[cfg(test)]
    pub(crate) fn from_cert(auth_cert: OwnedCert, key_gate: KeyGate) -> Result<Self, CkRv> {
        Self::from_leaf(
            TokenLeaf::Resolved(AuthenticationLeaf::from_certificate(auth_cert)),
            key_gate,
        )
    }

    pub(super) fn from_leaf(leaf: TokenLeaf, key_gate: KeyGate) -> Result<Self, CkRv> {
        let view = leaf.certificate().view();
        let key_material = TokenKeyMaterial::extract(leaf.facts())?;
        let auth_cert_id = Sha1::of(&view.spki.to_der());
        let serial_number = extract_dn_attribute(&view.subject, OID_SERIAL_NUMBER);
        let common_name = extract_common_name(&view.subject);
        let personal_code = serial_number
            .as_deref()
            .and_then(PersonalCode::from_serial_number)
            .or_else(|| {
                common_name
                    .as_deref()
                    .and_then(PersonalCode::from_subject_common_name)
            });
        let auth_cert_label = personal_code.map_or_else(
            || common_name.unwrap_or_else(|| DEFAULT_LABEL.to_owned()),
            PersonalCode::into_string,
        );
        let ca_store = RefinedTrustStore::default();
        Ok(Self {
            leaf,
            kind: refineid_card_ops::document::DocumentKind::Unrecognized,
            auth_cert_id,
            auth_cert_label,
            token_serial: String::new(),
            key_material,
            ca_store,
            key_gate,
            session_profile: CardSessionProfile::Fineid,
            generation: 0,
            source: None,
        })
    }

    /// Place the objects in the handle range of the token being
    /// raised.
    pub(crate) fn publish(
        &mut self,
        generation: CkObjectHandle,
        source: Option<refineid_card_ops::document::PublishedSource>,
    ) {
        self.generation = generation;
        self.source = source;
    }

    pub(crate) fn insertion(&self) -> Option<&refineid_pcsc::CardInsertion> {
        self.source()?.insertion()
    }

    pub(crate) const fn source(&self) -> Option<&refineid_card_ops::document::PublishedSource> {
        self.source.as_ref()
    }

    /// The handle of one of this token's objects.
    #[must_use]
    pub(crate) fn handle(&self, kind: ObjectKind) -> CkObjectHandle {
        self.generation
            .saturating_mul(TOKEN_HANDLE_SPACE)
            .saturating_add(kind.handle())
    }

    /// The object a handle names on this token, or `None` for a
    /// handle of another token or of no object.
    #[must_use]
    pub(crate) fn kind_of(&self, handle: CkObjectHandle) -> Option<ObjectKind> {
        if handle / TOKEN_HANDLE_SPACE != self.generation {
            return None;
        }
        let kind = ObjectKind::from_handle(handle % TOKEN_HANDLE_SPACE)?;
        self.object_exists(kind).then_some(kind)
    }

    /// The authentication key family shared by discovery and operation admission.
    #[must_use]
    pub(crate) const fn key_profile(&self) -> KeyProfile {
        self.key_material.key_profile()
    }

    /// What authenticates the holder before the key signs.
    #[must_use]
    pub(crate) const fn key_gate(&self) -> KeyGate {
        self.key_gate
    }

    /// How this token drives card sessions (FINEID or directory-discovered).
    #[must_use]
    pub(crate) const fn session_profile(&self) -> &CardSessionProfile {
        &self.session_profile
    }

    /// A change needs the same full cache binding used for login.
    pub(crate) fn permits_pin_change(&self) -> bool {
        !matches!(
            self.key_gate,
            KeyGate::Platform(crate::platform::PlatformCard::CitizenNfc)
        ) && (self.chip().is_some()
            || matches!(self.session_profile, CardSessionProfile::Directory(_)))
            && super::supports_pin_change(&self.session_profile)
    }

    pub(crate) fn use_platform(&mut self, card: crate::platform::PlatformCard) {
        self.key_gate = KeyGate::Platform(card);
    }

    /// Only locally discovered FINEID offers carry evidence for this policy.
    pub(super) fn bind_fineid_kind(&mut self, kind: refineid_card_ops::document::DocumentKind) {
        if let Some(profile) = CardSessionProfile::from_offer(kind, self) {
            self.kind = kind;
            self.session_profile = profile;
        }
    }

    /// Attach the card-published ISO/IEC 7816-15 directory profile.
    pub(crate) fn set_directory_profile(&mut self, profile: DirectoryAuthProfile) {
        self.session_profile = profile.bind(self);
    }

    /// The rendered chip serial from EF.TokenInfo; empty when the
    /// card did not report one.
    #[must_use]
    pub(crate) fn token_serial(&self) -> &str {
        &self.token_serial
    }

    /// Name the token by the pairing it is served through.
    pub(crate) fn set_token_serial(&mut self, serial: String) {
        self.token_serial = serial;
    }

    /// The parsed leaf authentication certificate.
    #[must_use]
    pub(crate) const fn auth_cert(&self) -> &OwnedCert {
        self.leaf.certificate()
    }

    /// Borrow the authentication certificate's `CKA_ID` bytes.
    #[must_use]
    pub(super) fn auth_cert_id_bytes(&self) -> &[u8] {
        self.auth_cert_id.as_bytes()
    }

    /// Borrow the authentication certificate's `CKA_LABEL` bytes.
    #[must_use]
    pub(super) fn auth_cert_label_bytes(&self) -> &[u8] {
        self.auth_cert_label.as_bytes()
    }

    /// Borrow the extracted key material.
    #[must_use]
    pub(super) const fn key_material(&self) -> &TokenKeyMaterial {
        &self.key_material
    }

    /// Borrow the token's CA certificate store.
    #[must_use]
    pub(super) const fn ca_store(&self) -> &RefinedTrustStore {
        &self.ca_store
    }

    /// Add a chain-building CA certificate (asserting no delegator trust)
    /// to the token's CA store.
    pub(crate) fn push_ca_cert(&mut self, cert: OwnedCert) {
        self.ca_store.push_anchor(CaObject::new(cert));
    }

    /// Add an EU Trusted List verified `CA/QC` certificate to the token's
    /// CA store, asserting client-auth and email delegator trust.
    pub(crate) fn push_eu_trusted_ca_cert(&mut self, cert: OwnedCert) {
        self.ca_store
            .push_anchor(CaObject::eu_trusted_list_anchor(cert));
    }

    /// Check whether this object exists in the token.
    #[must_use]
    pub(crate) fn object_exists(&self, kind: ObjectKind) -> bool {
        match kind {
            ObjectKind::Certificate
            | ObjectKind::PublicKey
            | ObjectKind::PrivateKey
            | ObjectKind::Profile => true,
            ObjectKind::Ca(idx) | ObjectKind::Trust(idx) => self.ca_store.get(idx).is_some(),
        }
    }

    /// Return all active object kinds present on this token: the
    /// three authentication objects, the profile object, then each CA
    /// certificate, then each CA certificate's trust record.
    #[must_use]
    pub(crate) fn all_object_kinds(&self) -> Vec<ObjectKind> {
        let mut kinds = vec![
            ObjectKind::Certificate,
            ObjectKind::PublicKey,
            ObjectKind::PrivateKey,
            ObjectKind::Profile,
        ];
        for idx in 0..self.ca_store.len() {
            kinds.push(ObjectKind::Ca(idx));
        }
        for idx in 0..self.ca_store.len() {
            kinds.push(ObjectKind::Trust(idx));
        }
        kinds
    }
}
