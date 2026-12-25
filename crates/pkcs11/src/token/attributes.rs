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
use super::handles::ObjectKind;
use super::objects::{KeyGate, TokenKeyMaterial, TokenObjects};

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
    /// DER reconstructed for this one attribute request.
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

/// Reject empty byte slices by mapping them to `None`.
pub(super) fn non_empty(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.is_empty() { None } else { Some(bytes) }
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
            CKA_SERIAL_NUMBER => non_empty(ca.serial_der()).map(AttrValue::Borrowed),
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
            CKA_SERIAL_NUMBER => non_empty(ca.serial_der()).map(AttrValue::Borrowed),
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
            CKA_SERIAL_NUMBER => non_empty(self.auth_cert_serial_der()).map(AttrValue::Borrowed),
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
            CKA_MODULUS => match self.key_material() {
                TokenKeyMaterial::Rsa { modulus, .. } => Some(AttrValue::Borrowed(modulus)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_MODULUS_BITS => match self.key_material() {
                TokenKeyMaterial::Rsa { modulus_bits, .. } => Some(ulong_attr(*modulus_bits)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_PUBLIC_EXPONENT => match self.key_material() {
                TokenKeyMaterial::Rsa {
                    public_exponent, ..
                } => Some(AttrValue::Borrowed(public_exponent)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_EC_PARAMS => match self.key_material() {
                TokenKeyMaterial::Ec { params, .. } => Some(AttrValue::Borrowed(params)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            CKA_EC_POINT => match self.key_material() {
                TokenKeyMaterial::Ec { point, .. } => Some(AttrValue::Borrowed(point)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            _ => None,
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
            CKA_MODULUS => match self.key_material() {
                TokenKeyMaterial::Rsa { modulus, .. } => Some(AttrValue::Borrowed(modulus)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_MODULUS_BITS => match self.key_material() {
                TokenKeyMaterial::Rsa { modulus_bits, .. } => Some(ulong_attr(*modulus_bits)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_PUBLIC_EXPONENT => match self.key_material() {
                TokenKeyMaterial::Rsa {
                    public_exponent, ..
                } => Some(AttrValue::Borrowed(public_exponent)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_EC_PARAMS => match self.key_material() {
                TokenKeyMaterial::Ec { params, .. } => Some(AttrValue::Borrowed(params)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            CKA_EC_POINT => match self.key_material() {
                TokenKeyMaterial::Ec { point, .. } => Some(AttrValue::Borrowed(point)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            _ => None,
        }
    }
}
