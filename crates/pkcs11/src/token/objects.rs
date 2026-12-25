// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Token key material, gating, and cached [`TokenObjects`].

use refineid_auth::{PasswordLengthRange, PinReferenceScheme};
use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm, SpkiDer, extract_rsa_public_key};
use refineid_digest::Sha1;

use crate::ck::{
    CKK_EC, CKK_RSA, CKR_DEVICE_ERROR, CkAttributeType, CkObjectHandle, CkRv, CkUlong,
};
use crate::sign::{Mechanism, RSA3072_MODULUS_BITS};

use super::ca::{CaObject, RefinedTrustStore};
use super::card_session::{CardSessionProfile, DirectoryAuthProfile};
use super::der::{
    OID_SERIAL_NUMBER, der_integer, der_octet_string, extract_common_name, extract_dn_attribute,
};
use super::handles::{ObjectKind, TOKEN_HANDLE_SPACE};
use super::personal_code::PersonalCode;
use super::remote::RemoteKey;

/// Fixed human-readable token / object label used when the card's
/// certificate carries no usable common name. NSS shows it in the
/// certificate-selection UI.
const DEFAULT_LABEL: &str = "FINEID";

/// DER encoding of the ANSI X9.62 named-curve OID for secp384r1 /
/// NIST P-384 (`1.3.132.0.34`): `OBJECT IDENTIFIER` TLV. This is the
/// value NSS expects for [`crate::ck::CKA_EC_PARAMS`] on the ECC FINEID card
/// (RFC 5480 s2.1.1; SEC2 v2 s2.6.1).
const EC_PARAMS_SECP384R1: [u8; 7] = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];

/// Strongly typed key material parsed from the card profile certificate SPKI.
#[derive(Debug, Clone)]
pub enum TokenKeyMaterial {
    Rsa {
        modulus: Vec<u8>,
        modulus_bits: CkUlong,
        public_exponent: Vec<u8>,
    },
    Ec {
        params: &'static [u8],
        point: Vec<u8>,
    },
}

impl TokenKeyMaterial {
    fn extract(spki: &SpkiDer<'_>) -> Result<Self, CkRv> {
        match spki.algorithm() {
            PublicKeyAlgorithm::Rsa { modulus_bits } => {
                let public = extract_rsa_public_key(&spki.to_der()).ok_or(CKR_DEVICE_ERROR)?;
                let bits = CkUlong::try_from(modulus_bits).map_err(|_| CKR_DEVICE_ERROR)?;
                Ok(Self::Rsa {
                    modulus: public.modulus.as_bytes().to_vec(),
                    modulus_bits: bits,
                    public_exponent: public.exponent.as_bytes().to_vec(),
                })
            }
            PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => {
                let point = spki.ec_public_key_point().ok_or(CKR_DEVICE_ERROR)?;
                Ok(Self::Ec {
                    params: &EC_PARAMS_SECP384R1,
                    point: der_octet_string(point.as_bytes()),
                })
            }
            PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other => Err(CKR_DEVICE_ERROR),
        }
    }

    #[must_use]
    pub(crate) const fn key_type(&self) -> CkUlong {
        match self {
            Self::Rsa { .. } => CKK_RSA,
            Self::Ec { .. } => CKK_EC,
        }
    }

    #[must_use]
    pub(crate) const fn mechanism(&self) -> Mechanism {
        match self {
            Self::Rsa { .. } => Mechanism::RsaPkcs,
            Self::Ec { .. } => Mechanism::Ecdsa,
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
    /// The paired phone holding the card: it verifies PIN 1 itself
    /// and asks the holder on its own screen for each signature, so
    /// no login on this computer gates the key. The key is a public
    /// object, and the token requires no login.
    Device,
}

/// Only a ready local offer can trigger issuer reads. The other sources
/// arrive with their issuer selection complete.
#[derive(Debug, Clone)]
pub(super) enum TokenLeaf {
    AwaitingIssuers {
        offer: refineid_card_ops::document::AuthenticationCertificate,
        chip: refineid_pkcs15::ChipSerial,
    },
    Linked {
        certificate: OwnedCert,
        chip: refineid_pkcs15::ChipSerial,
    },
    Resolved(OwnedCert),
}

impl TokenLeaf {
    const fn certificate(&self) -> &OwnedCert {
        match self {
            Self::AwaitingIssuers { offer, .. } => offer.certificate(),
            Self::Linked { certificate, .. } | Self::Resolved(certificate) => certificate,
        }
    }
}

/// The token objects, parsed from the card's authentication
/// certificate and cached per slot while the same card stays present.
#[derive(Debug, Clone)]
pub struct TokenObjects {
    /// The parsed leaf authentication certificate.
    pub(super) leaf: TokenLeaf,
    /// [`crate::ck::CKA_ID`]: SHA-1 of the SPKI DER, shared by cert and key.
    auth_cert_id: Sha1,
    /// Human-readable label for [`crate::ck::CKA_LABEL`]: the holder's personal
    /// code from the common name, else the common name, else
    /// [`DEFAULT_LABEL`].
    auth_cert_label: String,
    /// Pre-encoded serial number DER INTEGER for the authentication certificate.
    auth_cert_serial_der: Vec<u8>,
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
}

impl TokenObjects {
    /// Build token objects from the card's leaf authentication certificate
    /// DER bytes, gated by `key_gate`. Initializes an empty trust store
    /// populated dynamically from persisted cache and on-card CA slots.
    ///
    /// # Errors
    /// [`CKR_DEVICE_ERROR`] if the DER does not parse or the key
    /// algorithm is neither RSA nor secp384r1 EC (the only two FINEID
    /// auth profiles).
    #[cfg(test)]
    pub(crate) fn from_cert_der(cert_der: Vec<u8>, key_gate: KeyGate) -> Result<Self, CkRv> {
        let auth_cert = OwnedCert::from_der(&cert_der).map_err(|_parse_err| CKR_DEVICE_ERROR)?;
        Self::from_cert(auth_cert, key_gate)
    }

    /// Build token objects from a parsed leaf authentication certificate,
    /// gated by `key_gate`.
    ///
    /// # Errors
    /// [`CKR_DEVICE_ERROR`] if the key algorithm is neither RSA nor
    /// secp384r1 EC (the only two FINEID auth profiles).
    pub(crate) fn from_cert(auth_cert: OwnedCert, key_gate: KeyGate) -> Result<Self, CkRv> {
        Self::from_leaf(TokenLeaf::Resolved(auth_cert), key_gate)
    }

    pub(super) fn from_leaf(leaf: TokenLeaf, key_gate: KeyGate) -> Result<Self, CkRv> {
        let view = leaf.certificate().view();
        let key_material = TokenKeyMaterial::extract(&view.spki)?;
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
        let auth_cert_serial_der = der_integer(view.serial_der.as_bytes());
        let ca_store = RefinedTrustStore::default();
        Ok(Self {
            leaf,
            auth_cert_id,
            auth_cert_label,
            auth_cert_serial_der,
            token_serial: String::new(),
            key_material,
            ca_store,
            key_gate,
            session_profile: CardSessionProfile::Fineid,
            generation: 0,
        })
    }

    /// Place the objects in the handle range of the token being
    /// raised.
    pub(crate) const fn set_generation(&mut self, generation: CkObjectHandle) {
        self.generation = generation;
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

    /// The sign mechanism for this card profile.
    #[must_use]
    pub(crate) const fn mechanism(&self) -> Mechanism {
        self.key_material.mechanism()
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

    /// The credential numbering fixed by directory discovery, when present.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub(crate) const fn pin_scheme(&self) -> Option<PinReferenceScheme> {
        self.session_profile.pin_scheme()
    }

    /// Card-published PIN1 digit-length bounds, when directory discovery
    /// read them from EF.AOD.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub(crate) const fn pin1_length_range(&self) -> Option<PasswordLengthRange> {
        self.session_profile.pin1_length_range()
    }

    /// Attach the card-published ISO/IEC 7816-15 directory profile.
    pub(crate) fn set_directory_profile(&mut self, profile: DirectoryAuthProfile) {
        self.session_profile = CardSessionProfile::Directory(profile);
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

    /// The authentication certificate's DER, as the token carries it.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn auth_cert_der(&self) -> Vec<u8> {
        self.auth_cert().to_der()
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

    /// Borrow the pre-encoded authentication certificate serial number DER.
    #[must_use]
    pub(super) fn auth_cert_serial_der(&self) -> &[u8] {
        &self.auth_cert_serial_der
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

    /// The key a phone-served token signs with, decided from the
    /// certificate's public key.
    ///
    /// # Errors
    /// [`CKR_DEVICE_ERROR`] when the key is neither RSA-3072 nor
    /// P-384, the two profiles a FINEID authentication key has.
    pub(crate) fn remote_key(&self) -> Result<RemoteKey, CkRv> {
        match &self.key_material {
            TokenKeyMaterial::Rsa { modulus_bits, .. } if *modulus_bits == RSA3072_MODULUS_BITS => {
                Ok(RemoteKey::Rsa3072)
            }
            TokenKeyMaterial::Ec { params, .. } if *params == EC_PARAMS_SECP384R1 => {
                Ok(RemoteKey::EcdsaP384)
            }
            TokenKeyMaterial::Rsa { .. } | TokenKeyMaterial::Ec { .. } => Err(CKR_DEVICE_ERROR),
        }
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

    /// Test whether an object matches every `(type, value)` pair in a
    /// `C_FindObjects` template. A template entry matches only when
    /// the attribute is present, concrete, and byte-equal; a
    /// sensitive or absent attribute never matches.
    #[must_use]
    pub(crate) fn matches(
        &self,
        kind: ObjectKind,
        template: &[(CkAttributeType, Vec<u8>)],
    ) -> bool {
        if !self.object_exists(kind) {
            return false;
        }
        template.iter().all(|(attr, wanted)| {
            self.attribute(kind, *attr)
                .is_some_and(|val| val.as_bytes() == Some(wanted.as_slice()))
        })
    }
}
