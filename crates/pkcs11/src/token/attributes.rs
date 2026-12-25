// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11 attribute lookup for token objects (certificates, keys, profiles, and NSS trust).

use crate::ck::{
    CK_CERTIFICATE_CATEGORY_AUTHORITY, CK_CERTIFICATE_CATEGORY_TOKEN_USER, CK_FALSE, CK_TRUE,
    CKA_ALWAYS_AUTHENTICATE, CKA_ALWAYS_SENSITIVE, CKA_CERTIFICATE_CATEGORY, CKA_CERTIFICATE_TYPE,
    CKA_CLASS, CKA_DECRYPT, CKA_DERIVE, CKA_EC_PARAMS, CKA_EC_POINT, CKA_ENCRYPT, CKA_EXTRACTABLE,
    CKA_ID, CKA_ISSUER, CKA_KEY_TYPE, CKA_LABEL, CKA_LOCAL, CKA_MODIFIABLE, CKA_MODULUS,
    CKA_MODULUS_BITS, CKA_NEVER_EXTRACTABLE, CKA_NSS_CERT_MD5_HASH, CKA_NSS_CERT_SHA1_HASH,
    CKA_NSS_TRUST_CLIENT_AUTH, CKA_NSS_TRUST_CODE_SIGNING, CKA_NSS_TRUST_EMAIL_PROTECTION,
    CKA_NSS_TRUST_SERVER_AUTH, CKA_NSS_TRUST_STEP_UP_APPROVED, CKA_PRIVATE, CKA_PROFILE_ID,
    CKA_PUBLIC_EXPONENT, CKA_SENSITIVE, CKA_SERIAL_NUMBER, CKA_SIGN, CKA_SIGN_RECOVER, CKA_SUBJECT,
    CKA_TOKEN, CKA_TRUSTED, CKA_UNWRAP, CKA_VALUE, CKA_VERIFY, CKA_VERIFY_RECOVER, CKA_WRAP,
    CKC_X_509, CKO_CERTIFICATE, CKO_NSS_TRUST, CKO_PRIVATE_KEY, CKO_PROFILE, CKO_PUBLIC_KEY,
    CKP_PUBLIC_CERTIFICATES_TOKEN, CkAttributeType, CkBbool, CkUlong,
};

use super::ca::CaObject;
use super::der::{der_integer, der_octet_string};
use super::handles::ObjectKind;
use super::objects::{KeyGate, TokenKeyMaterial, TokenObjects};

/// DER encoding of the ANSI X9.62 named-curve OID for secp384r1 /
/// NIST P-384 (`1.3.132.0.34`): `OBJECT IDENTIFIER` TLV. This is the
/// value NSS expects for [`crate::ck::CKA_EC_PARAMS`] on the ECC FINEID card
/// (RFC 5480 s2.1.1; SEC2 v2 s2.6.1).
const EC_PARAMS_SECP384R1: [u8; 7] = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];

/// Reconstruct CKA_SERIAL_NUMBER at the ABI boundary, including the INTEGER sign octet.
fn serial_attribute(serial: refineid_cms::x509::SerialNumber<'_>) -> AttrValue<'static> {
    AttrValue::Encoded(der_integer(serial.as_bytes()).into())
}

/// Width in bytes of a host `CK_ULONG` attribute word (OASIS PKCS#11 v2.40).
const CK_ULONG_BYTES: usize = core::mem::size_of::<CkUlong>();
/// Width in bytes of a `CK_BBOOL` attribute byte (OASIS PKCS#11 v2.40).
const CK_BBOOL_BYTES: usize = core::mem::size_of::<CkBbool>();

/// Result of an attribute lookup: either a borrowed slice from certificate
/// or token metadata, an inlined scalar byte array, or a marker that the
/// attribute exists but is sensitive (the private key's [`CKA_VALUE`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrValue<'a> {
    /// Borrowed slice from certificate / key DER or token metadata.
    Borrowed(&'a [u8]),
    /// Exact ABI encoding for this request, including DER when required.
    Encoded(std::borrow::Cow<'a, [u8]>),
    /// Inlined native-endian [`CkUlong`] bytes (zero heap allocations).
    Ulong([u8; CK_ULONG_BYTES]),
    /// Inlined [`CkBbool`] byte (zero heap allocations).
    Bool([u8; CK_BBOOL_BYTES]),
    /// The attribute exists but its value is sensitive and withheld.
    Sensitive,
}

impl AttrValue<'_> {
    /// Borrow the underlying attribute bytes if available.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Borrowed(slice) => Some(slice),
            Self::Encoded(der) => Some(der),
            Self::Ulong(buf) => Some(buf.as_slice()),
            Self::Bool(buf) => Some(buf.as_slice()),
            Self::Sensitive => None,
        }
    }
}

/// A query lives only during C_FindObjectsInit. Classes drive discovery.
/// Other predicates require exact ABI equality (PKCS#11 v2.40 section 5.7).
pub(crate) struct FindAttribute {
    kind: CkAttributeType,
    predicate: Predicate,
}

enum Predicate {
    Class(CkUlong),
    MalformedClass(usize),
    Exact(AttrValue<'static>),
}

impl FindAttribute {
    pub(crate) fn read(kind: CkAttributeType, value: &[u8]) -> Self {
        let predicate = if kind == CKA_CLASS {
            match value.try_into() {
                Ok(word) => Predicate::Class(CkUlong::from_ne_bytes(word)),
                Err(_) => Predicate::MalformedClass(value.len()),
            }
        } else {
            Predicate::Exact(AttrValue::Encoded(value.to_vec().into()))
        };
        Self { kind, predicate }
    }

    /// Test the class constraint independently of the object's other fields.
    pub(crate) const fn permits_class(&self, candidate: CkUlong) -> bool {
        match self.predicate {
            Predicate::Class(class) => class == candidate,
            Predicate::MalformedClass(_) => false,
            Predicate::Exact(_) => true,
        }
    }

    pub(crate) fn description(&self) -> (CkAttributeType, usize) {
        let length = match &self.predicate {
            Predicate::Class(_) => CK_ULONG_BYTES,
            Predicate::MalformedClass(length) => *length,
            Predicate::Exact(value) => value.as_bytes().map_or(0, <[u8]>::len),
        };
        (self.kind, length)
    }

    pub(super) fn matches(&self, token: &TokenObjects, object: ObjectKind) -> bool {
        let Some(value) = token.attribute(object, self.kind) else {
            return false;
        };
        match &self.predicate {
            Predicate::Class(class) => value == ulong_attr(*class),
            Predicate::MalformedClass(_) => false,
            Predicate::Exact(wanted) => value
                .as_bytes()
                .is_some_and(|bytes| Some(bytes) == wanted.as_bytes()),
        }
    }
}

/// Encode a [`CkUlong`] attribute value into an inline zero-allocation buffer.
#[expect(
    clippy::host_endian_bytes,
    reason = "PKCS#11 CK_ULONG attribute values live in caller memory as a native-endian machine word; NSS reads them back as CK_ULONG, so the on-wire bytes must match the host byte order, not a fixed endianness"
)]
pub(super) const fn ulong_attr(value: CkUlong) -> AttrValue<'static> {
    AttrValue::Ulong(value.to_ne_bytes())
}

/// Encode a [`CkBbool`] attribute value into an inline zero-allocation buffer.
pub(super) const fn bool_attr(value: CkBbool) -> AttrValue<'static> {
    AttrValue::Bool([value])
}

/// Attribute lookup for the profile object ([`ObjectKind::Profile`]):
/// a public, unmodifiable token object of class [`CKO_PROFILE`] whose
/// [`CKA_PROFILE_ID`] is [`CKP_PUBLIC_CERTIFICATES_TOKEN`] (PKCS#11
/// v3.0 base specification s4.14). It reads nothing from the card, so
/// every token answers it the same way.
///
/// NSS searches the profile objects of a token as soon as it is
/// present, before any login, with a template of [`CKA_TOKEN`] true and
/// [`CKA_CLASS`] `CKO_PROFILE`, and reads each one's `CKA_PROFILE_ID`
/// (`lib/pk11wrap/pk11slot.c`, `PK11_InitToken` and
/// `pk11_ReadProfileList`); finding this profile makes the token
/// friendly (`PK11_IsFriendly`), so its certificate and trust objects
/// are searched without waiting for a login (`lib/dev/devutil.c`,
/// `search_for_objects`).
fn profile_attribute(attr: CkAttributeType) -> Option<AttrValue<'static>> {
    match attr {
        CKA_CLASS => Some(ulong_attr(CKO_PROFILE)),
        CKA_PROFILE_ID => Some(ulong_attr(CKP_PUBLIC_CERTIFICATES_TOKEN)),
        CKA_TOKEN => Some(bool_attr(CK_TRUE)),
        CKA_PRIVATE | CKA_MODIFIABLE => Some(bool_attr(CK_FALSE)),
        _ => None,
    }
}

impl TokenObjects {
    /// Look up one attribute of one object.
    ///
    /// Returns `None` when the attribute type does not apply to the
    /// object (the caller maps that to
    /// [`crate::ck::CKR_ATTRIBUTE_TYPE_INVALID`]); returns
    /// [`AttrValue::Sensitive`] for the private key's [`CKA_VALUE`].
    #[must_use]
    pub(crate) fn attribute(
        &self,
        kind: ObjectKind,
        attr: CkAttributeType,
    ) -> Option<AttrValue<'_>> {
        match kind {
            ObjectKind::Certificate => self.certificate_attribute(attr),
            ObjectKind::PublicKey => self.public_key_attribute(attr),
            ObjectKind::PrivateKey => self.private_key_attribute(attr),
            ObjectKind::Profile => profile_attribute(attr),
            ObjectKind::Ca(_) => self.ca_attribute(kind, attr),
            ObjectKind::Trust(_) => self.trust_attribute(kind, attr),
        }
    }

    /// Look up the CA certificate object matching `kind` by dynamic
    /// index: the certificate object itself, or the one a trust
    /// record belongs to.
    pub(crate) fn ca_object_for_kind(&self, kind: ObjectKind) -> Option<&CaObject> {
        match kind {
            ObjectKind::Ca(idx) | ObjectKind::Trust(idx) => self.ca_store().get(idx),
            ObjectKind::Certificate
            | ObjectKind::PrivateKey
            | ObjectKind::PublicKey
            | ObjectKind::Profile => None,
        }
    }

    /// Attribute lookup for the NSS trust record of the CA certificate
    /// `kind` names.
    ///
    /// NSS finds the record by [`CKA_CLASS`], [`CKA_ISSUER`] and
    /// [`CKA_SERIAL_NUMBER`] (`lib/dev/devtoken.c`,
    /// `nssToken_FindTrustForCertificate`), the same issuer and serial
    /// the certificate object answers, then reads the label, the two
    /// certificate digests, the subject and the four purpose levels
    /// (`lib/dev/devutil.c`, `create_trust`). The MD5 digest is a
    /// lookup key NSS carries on every record it reads or writes; no
    /// decision rests on it.
    fn trust_attribute(&self, kind: ObjectKind, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        let ca = self.ca_object_for_kind(kind)?;
        let view = ca.cert().view();
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_NSS_TRUST)),
            CKA_TOKEN => Some(bool_attr(CK_TRUE)),
            CKA_PRIVATE | CKA_MODIFIABLE | CKA_NSS_TRUST_STEP_UP_APPROVED => {
                Some(bool_attr(CK_FALSE))
            }
            CKA_LABEL => Some(AttrValue::Borrowed(ca.label_bytes())),
            CKA_ISSUER => Some(AttrValue::Encoded(view.issuer.to_der())),
            CKA_SUBJECT => Some(AttrValue::Encoded(view.subject.to_der())),
            CKA_SERIAL_NUMBER => Some(serial_attribute(view.serial_der)),
            CKA_NSS_CERT_SHA1_HASH => Some(AttrValue::Borrowed(ca.der_sha1_bytes())),
            CKA_NSS_CERT_MD5_HASH => Some(AttrValue::Borrowed(ca.der_md5_bytes())),
            CKA_NSS_TRUST_SERVER_AUTH => Some(ulong_attr(ca.trust().server_auth.ck_trust())),
            CKA_NSS_TRUST_CLIENT_AUTH => Some(ulong_attr(ca.trust().client_auth.ck_trust())),
            CKA_NSS_TRUST_CODE_SIGNING => Some(ulong_attr(ca.trust().code_signing.ck_trust())),
            CKA_NSS_TRUST_EMAIL_PROTECTION => {
                Some(ulong_attr(ca.trust().email_protection.ck_trust()))
            }
            _ => None,
        }
    }

    /// Attribute lookup for an on-card CA certificate object matching `kind`.
    pub(super) fn ca_attribute(
        &self,
        kind: ObjectKind,
        attr: CkAttributeType,
    ) -> Option<AttrValue<'_>> {
        let ca = self.ca_object_for_kind(kind)?;
        let view = ca.cert().view();
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_CERTIFICATE)),
            CKA_CERTIFICATE_TYPE => Some(ulong_attr(CKC_X_509)),
            CKA_CERTIFICATE_CATEGORY => Some(ulong_attr(CK_CERTIFICATE_CATEGORY_AUTHORITY)),
            CKA_TOKEN => Some(bool_attr(CK_TRUE)),
            // The PKCS#11 trust bit stays false: the certificate's trust,
            // per purpose, is the companion trust record's to state
            // (PKCS#11 v2.40 s4.4: CKA_TRUSTED; NSS lib/pk11wrap/pk11cert.c
            // imports token certificates without requiring CKA_TRUSTED).
            CKA_PRIVATE | CKA_TRUSTED => Some(bool_attr(CK_FALSE)),
            CKA_LABEL => Some(AttrValue::Borrowed(ca.label_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(ca.id_bytes())),
            CKA_VALUE => Some(AttrValue::Encoded(ca.cert().to_der().into())),
            CKA_ISSUER => Some(AttrValue::Encoded(view.issuer.to_der())),
            CKA_SUBJECT => Some(AttrValue::Encoded(view.subject.to_der())),
            CKA_SERIAL_NUMBER => Some(serial_attribute(view.serial_der)),
            _ => None,
        }
    }

    /// Attribute lookup for the certificate object.
    ///
    /// [`CKA_TRUSTED`] and [`CKA_LOCAL`] are answered `CK_FALSE`
    /// rather than left absent: both are honest (an end-entity
    /// credential is not a trust anchor; the certificate was
    /// personalised by DVV, not generated through this module) and a
    /// concrete answer keeps `pkcs11-tool --list-objects` free of
    /// attribute-read failure noise.
    fn certificate_attribute(&self, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        let view = self.auth_cert().view();
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_CERTIFICATE)),
            CKA_CERTIFICATE_TYPE => Some(ulong_attr(CKC_X_509)),
            CKA_CERTIFICATE_CATEGORY => Some(ulong_attr(CK_CERTIFICATE_CATEGORY_TOKEN_USER)),
            CKA_KEY_TYPE => Some(ulong_attr(self.key_material().key_type())),
            CKA_TOKEN => Some(bool_attr(CK_TRUE)),
            CKA_PRIVATE | CKA_TRUSTED | CKA_LOCAL => Some(bool_attr(CK_FALSE)),
            CKA_LABEL => Some(AttrValue::Borrowed(self.auth_cert_label_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(self.auth_cert_id_bytes())),
            CKA_VALUE => Some(AttrValue::Encoded(self.auth_cert().to_der().into())),
            CKA_ISSUER => Some(AttrValue::Encoded(view.issuer.to_der())),
            CKA_SUBJECT => Some(AttrValue::Encoded(view.subject.to_der())),
            CKA_SERIAL_NUMBER => Some(serial_attribute(view.serial_der)),
            _ => None,
        }
    }

    /// Both key objects expose the same public components. DER exists only
    /// for attributes whose PKCS#11 representation requires it.
    fn key_component(&self, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        match (self.key_material(), attr) {
            (TokenKeyMaterial::Rsa(key), CKA_MODULUS) => {
                Some(AttrValue::Borrowed(key.modulus.as_bytes()))
            }
            (TokenKeyMaterial::Rsa(key), CKA_MODULUS_BITS) => Some(ulong_attr(
                CkUlong::try_from(key.modulus.bit_length()).ok()?,
            )),
            (TokenKeyMaterial::Rsa(key), CKA_PUBLIC_EXPONENT) => {
                Some(AttrValue::Borrowed(key.exponent.as_bytes()))
            }
            (TokenKeyMaterial::P384(_), CKA_EC_PARAMS) => {
                Some(AttrValue::Borrowed(&EC_PARAMS_SECP384R1))
            }
            (TokenKeyMaterial::P384(key), CKA_EC_POINT) => Some(AttrValue::Encoded(
                der_octet_string(key.point().as_bytes()).into(),
            )),
            _ => None,
        }
    }

    /// Attribute lookup for the public key object, served from the
    /// certificate SPKI. [`CKA_VERIFY`] is `CK_TRUE` (the key's
    /// purpose per the certificate); the other usage flags are
    /// `CK_FALSE` because this token performs none of those
    /// operations.
    fn public_key_attribute(&self, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_PUBLIC_KEY)),
            CKA_KEY_TYPE => Some(ulong_attr(self.key_material().key_type())),
            CKA_TOKEN | CKA_VERIFY | CKA_LOCAL => Some(bool_attr(CK_TRUE)),
            CKA_PRIVATE | CKA_ENCRYPT | CKA_WRAP | CKA_DERIVE | CKA_VERIFY_RECOVER => {
                Some(bool_attr(CK_FALSE))
            }
            CKA_LABEL => Some(AttrValue::Borrowed(self.auth_cert_label_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(self.auth_cert_id_bytes())),
            CKA_SUBJECT => Some(AttrValue::Encoded(self.auth_cert().view().subject.to_der())),
            _ => self.key_component(attr),
        }
    }

    /// Attribute lookup for the private key object.
    ///
    /// The extractability triple ([`CKA_EXTRACTABLE`] false,
    /// [`CKA_NEVER_EXTRACTABLE`] / [`CKA_ALWAYS_SENSITIVE`] true)
    /// states the FINEID guarantee that the private key never leaves
    /// the card -- it is what a security review greps for, and an
    /// absent attribute never matches a find template asking for
    /// `CKA_EXTRACTABLE = FALSE`.
    ///
    /// [`CKA_PRIVATE`] follows the [`KeyGate`]: true when `C_Login`
    /// gates the key, false when the phone authenticates each
    /// signature.
    fn private_key_attribute(&self, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_PRIVATE_KEY)),
            CKA_KEY_TYPE => Some(ulong_attr(self.key_material().key_type())),
            CKA_PRIVATE => Some(bool_attr(match self.key_gate() {
                KeyGate::Login => CK_TRUE,
                KeyGate::Device => CK_FALSE,
            })),
            CKA_TOKEN
            | CKA_SIGN
            | CKA_SENSITIVE
            | CKA_NEVER_EXTRACTABLE
            | CKA_ALWAYS_SENSITIVE
            | CKA_LOCAL => Some(bool_attr(CK_TRUE)),
            CKA_ALWAYS_AUTHENTICATE
            | CKA_DECRYPT
            | CKA_EXTRACTABLE
            | CKA_SIGN_RECOVER
            | CKA_UNWRAP
            | CKA_DERIVE => Some(bool_attr(CK_FALSE)),
            CKA_LABEL => Some(AttrValue::Borrowed(self.auth_cert_label_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(self.auth_cert_id_bytes())),
            CKA_SUBJECT => Some(AttrValue::Encoded(self.auth_cert().view().subject.to_der())),
            CKA_VALUE => Some(AttrValue::Sensitive),
            _ => self.key_component(attr),
        }
    }
}
