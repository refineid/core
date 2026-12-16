// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Slot / token / object model over PC/SC.
//!
//! A FINEID or Estonian eID token exposes one profile object
//! ([`ObjectKind::Profile`],
//! handle [`OBJ_PROFILE`]) declaring that its certificates are readable
//! without a login, the authentication certificate
//! ([`ObjectKind::Certificate`], handle [`OBJ_CERTIFICATE`]), its
//! public key ([`ObjectKind::PublicKey`], handle [`OBJ_PUBLIC_KEY`],
//! for consumers such as p11tool / libp11 that enumerate public
//! keys), its auth private key ([`ObjectKind::PrivateKey`], handle
//! [`OBJ_PRIVATE_KEY`]), dynamic CA certificates in the leaf's chain
//! sourced from the verified EU Trusted List cache and optional
//! in-memory on-card CA slots ([`ObjectKind::Ca`], handles starting at
//! [`OBJ_CA_BASE`]), and for each CA certificate an NSS trust record
//! ([`ObjectKind::Trust`], the handle range after the CA certificates).
//! Only a CA certificate matching an active, unexpired `CA/QC` anchor
//! in the cryptographically verified EU Trusted List cache receives
//! `TrustedDelegator` for client authentication and email; every other
//! CA certificate is exposed strictly for chain building with
//! `MustVerifyTrust` across all four purposes. The profile object
//! is what lets NSS search the certificates and trust records as soon
//! as the card is present rather than after a login.
//! All authentication objects carry the same [`crate::ck::CKA_ID`] so NSS
//! pairs them.
//!
//! The card is opened only for the moment it takes to read the
//! certificate or run a signature, then dropped -- this module never
//! holds a PC/SC handle across PKCS#11 calls, so the desktop CLI
//! shares the reader.

use alloc::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use refineid_apdu::{Aid, CardTransport, StatusWord};
#[cfg(feature = "pin-change")]
use refineid_auth::PinManageOps as _;
use refineid_auth::{
    AuthError, CardPinParameters, CredentialRole, FlooredCredential, PasswordLengthRange,
    PinOps as _, PinReferenceScheme, PinSlot, PinStatus, RetryFloorRefusal, VerifyOutcome,
    check_retry_floor_with_scheme, pin1_status_permits_reusable_cache,
};
use refineid_cms::container::{EcdsaP384, RsaPkcs1Sha256, Signature};
use refineid_cms::x509::{
    Certificate, DateTime, EcCurve, Name, OwnedCert, PublicKeyAlgorithm, SpkiDer,
    extract_rsa_public_key,
};
use refineid_digest::{
    Md5, SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha1, Sha224, Sha256, Sha384, Sha512,
};
use refineid_doc_sign::verification::trusted_list::{
    cache::{ListCache, Refresh, certificate_issuing_ders, run_anchors},
    lotl_signers,
};
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId};
use refineid_pkcs15::{
    ApplicationLabel, CertSlot, ChipSerial, ESTONIAN_EID_APPLICATION_LABEL, ObjectIdentifier,
    Pkcs15Error, Pkcs15Ops as _, Pkcs15Path, TokenInfo, derive_printed_serial, render_chip_serial,
};

use refineid_remote::{DigestHash, DisplayText, RemoteOperationError, SignatureRequest};

use crate::pin::PinBytes;
use crate::pin_cache::PinSafetyCache;
use crate::remote::{REMOTE_SIGN_DEADLINE, RemoteSignError, RemoteTokenSource, SessionCertificate};
use crate::slot_kind::{RemoteSlotId, SlotKind};

use crate::ck::CKR_PIN_LEN_RANGE;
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
    CKC_X_509, CKK_EC, CKK_RSA, CKO_CERTIFICATE, CKO_NSS_TRUST, CKO_PRIVATE_KEY, CKO_PROFILE,
    CKO_PUBLIC_KEY, CKP_PUBLIC_CERTIFICATES_TOKEN, CKR_DATA_INVALID, CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR, CKR_MECHANISM_INVALID, CKR_OK, CKR_PIN_EXPIRED, CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED, CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE, CKR_USER_NOT_LOGGED_IN,
    CKT_NSS_MUST_VERIFY_TRUST, CKT_NSS_TRUSTED_DELEGATOR, CkAttributeType, CkBbool, CkObjectHandle,
    CkRv, CkTrust, CkUlong,
};
use crate::sign::{
    CardSignInput, DigestInfoHash, ECDSA_P384_SIGNATURE_BYTES, Mechanism, RSA3072_MODULUS_BITS,
    RSA3072_SIGNATURE_BYTES, parse_digest_info, reject_degenerate_digest, sign_with_card,
};

/// Object handle for the authentication certificate. Fixed for the
/// process; the session's slot disambiguates which card it belongs
/// to. Non-zero (0 is [`crate::ck::CK_INVALID_HANDLE`]).
pub const OBJ_CERTIFICATE: CkObjectHandle = 1;
/// Object handle for the authentication private key. Fixed for the
/// process; shares [`CKA_ID`] with the certificate so NSS pairs them.
pub const OBJ_PRIVATE_KEY: CkObjectHandle = 2;
/// Object handle for the authentication public key, derived from the
/// certificate SPKI. Shares [`CKA_ID`] with the other two objects.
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
const ON_CARD_CA_SLOTS: &[CertSlot] = &[CertSlot::IssuingCaEcc, CertSlot::RootCa];
/// The most CA certificate objects one token carries: the persisted
/// cache's bound plus the slots read from the card.
/// [`RefinedTrustStore`] holds no more, which keeps every
/// [`ObjectKind::Ca`] handle inside its range and every
/// [`ObjectKind::Trust`] handle inside the range that follows.
const MAX_CA_OBJECTS: usize = MAX_CA_CERTS + ON_CARD_CA_SLOTS.len();
/// One past the last handle offset, from [`OBJ_CA_BASE`], of a trust
/// record: the CA certificate range and the trust range together.
const CA_AND_TRUST_HANDLE_OFFSETS: usize = MAX_CA_OBJECTS * 2;
/// The handle range one raised token occupies. Each token the module
/// raises takes the next range, so a handle of a withdrawn token
/// names no object of the token that replaced it.
const TOKEN_HANDLE_SPACE: CkObjectHandle = 1 << 16;

/// Fixed human-readable token / object label used when the card's
/// certificate carries no usable common name. NSS shows it in the
/// certificate-selection UI.
const DEFAULT_LABEL: &str = "FINEID";

/// ASN.1 DER tag for `INTEGER` (X.690 s8.3; universal 2). Used to
/// rebuild the [`CKA_SERIAL_NUMBER`] TLV from the parsed value bytes.
const DER_TAG_INTEGER: u8 = 0x02;
/// ASN.1 DER tag for `OCTET STRING` (X.690 s8.7; universal 4). Wraps
/// the SEC1 point for [`CKA_EC_POINT`].
const DER_TAG_OCTET_STRING: u8 = 0x04;
/// X.690 s8.1.3.5 long-form length marker: a length octet with bit 8
/// set introduces long-form length. Values below it are short-form
/// (the length is the octet itself).
const DER_SHORT_FORM_LIMIT: usize = 0x80;
/// X.690 s8.1.3.5 long-form prefix for a length encoded in one
/// subsequent octet (`0x80 | 1`).
const DER_LONG_FORM_ONE_OCTET: u8 = 0x81;
/// X.690 s8.1.3.5 long-form prefix for a length encoded in two
/// subsequent octets (`0x80 | 2`).
const DER_LONG_FORM_TWO_OCTETS: u8 = 0x82;

/// ASN.1 `DigestInfo` prefix for SHA-256 (RFC 8017 s9.2 note 1):
/// `SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL },
/// OCTET STRING (32) }` minus the hash bytes. `CKM_RSA_PKCS`
/// callers pass `DigestInfo || hash` -- the same input shape the
/// sign path takes to the card.
const DIGEST_INFO_SHA256_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// DER encoding of the ANSI X9.62 named-curve OID for secp384r1 /
/// NIST P-384 (`1.3.132.0.34`): `OBJECT IDENTIFIER` TLV. This is the
/// value NSS expects for [`CKA_EC_PARAMS`] on the ECC FINEID card
/// (RFC 5480 s2.1.1; SEC2 v2 s2.6.1).
const EC_PARAMS_SECP384R1: [u8; 7] = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];

/// Which of the token's objects an attribute query refers to.
///
/// HARD LIMIT: the token claims exactly one profile,
/// [`CKP_PUBLIC_CERTIFICATES_TOKEN`], through [`Self::Profile`]. Never
/// add a second `CKO_PROFILE` object, and never one answering
/// `CKA_PROFILE_ID` = `CKP_AUTHENTICATION_TOKEN`: that profile invites
/// a client to log in proactively, and a PIN prompt must appear only
/// when a TLS handshake actually needs the key, never at browser
/// startup. The public-certificates profile asserts nothing about the
/// key or the login; it only says the certificates are readable
/// without one, which they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// The X.509 authentication certificate ([`CKO_CERTIFICATE`]).
    Certificate,
    /// The authentication public key ([`CKO_PUBLIC_KEY`]), from the
    /// certificate SPKI.
    PublicKey,
    /// The authentication private key ([`CKO_PRIVATE_KEY`]).
    PrivateKey,
    /// The profile object ([`CKO_PROFILE`]) claiming
    /// [`CKP_PUBLIC_CERTIFICATES_TOKEN`]: the token's certificates
    /// are readable without a login. Built from specification
    /// constants alone, so it exists on every token the module raises,
    /// local or phone-served, whatever the card carries.
    Profile,
    /// Dynamic CA certificate object at index `usize`.
    Ca(usize),
    /// The NSS trust record ([`CKO_NSS_TRUST`]) of the CA certificate
    /// at index `usize`; exists exactly when that [`Self::Ca`] does.
    Trust(usize),
}

/// A handle offset for a CA certificate or trust index; an index no
/// handle can carry saturates to a handle that names nothing.
fn handle_offset(index: usize) -> CkObjectHandle {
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

/// Result of an attribute lookup: either a borrowed slice from certificate
/// or token metadata, an inlined scalar byte buffer, or a marker that the
/// attribute exists but is sensitive (the private key's [`CKA_VALUE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrValue<'a> {
    /// Borrowed slice from certificate / key DER or token metadata.
    Borrowed(&'a [u8]),
    /// Inlined scalar bytes (for [`CkUlong`], [`CkBbool`]) with zero heap allocations.
    Inline([u8; 8], usize),
    /// The attribute exists but its value is sensitive and withheld.
    Sensitive,
}

impl AttrValue<'_> {
    /// Borrow the underlying attribute bytes if available.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Borrowed(slice) => Some(slice),
            Self::Inline(buf, len) => Some(&buf[..*len]),
            Self::Sensitive => None,
        }
    }
}

/// Length of the Estonian isikukood: eleven ASCII digits.
const ISIKUKOOD_CHARS: usize = 11;
/// Length of the Finnish SATU/PEUIN: eight digits and a check character.
const PEUIN_CHARS: usize = 9;
/// Digits the Finnish SATU/PEUIN carries before its check character.
const PEUIN_DIGITS: usize = 8;
/// Prefix ETSI EN 319 412-1 section 5.1.3 gives a natural person's
/// `serialNumber`: `PNO` (personal number), the ISO 3166-1 country code
/// `EE`, and a hyphen (NAT-5.1.3-02, NAT-5.1.3-03).
const SERIAL_NUMBER_PREFIX_ESTONIA: &str = "PNOEE-";

/// The holder's personal code, as the certificate subject states it.
///
/// A value exists only as the result of
/// [`PersonalCode::from_serial_number`] or
/// [`PersonalCode::from_subject_common_name`], so the predicate is
/// checked once at the certificate border.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PersonalCode(String);

impl PersonalCode {
    /// Take the code from the subject `serialNumber` attribute, the
    /// authoritative carrier: Estonian certificates write `PNOEE-` and
    /// the eleven-digit isikukood, Finnish certificates write the
    /// nine-character SATU/PEUIN directly. A `PNOEE-` prefix admits
    /// only an eleven-digit isikukood; returns `None` for any other
    /// shape, so the common name remains the fallback.
    fn from_serial_number(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if let Some(code) = trimmed.strip_prefix(SERIAL_NUMBER_PREFIX_ESTONIA) {
            Self::is_isikukood(code).then(|| Self(code.to_owned()))
        } else {
            Self::from_code(trimmed)
        }
    }

    /// Take the last identifier of the subject common name, for a
    /// certificate whose `serialNumber` carries no holder code.
    ///
    /// The Estonian form separates surname, given names and code with
    /// commas (`SN,GN,CODE`, GED24035 section 9); the FINEID form uses
    /// spaces (`SN GN CODE`, DVV S1 v4.0). Its code is the SATU/PEUIN,
    /// not the eleven-character HETU (PIC).
    fn from_subject_common_name(common_name: &str) -> Option<Self> {
        let trimmed = common_name.trim_end_matches([',', ' ']);
        Self::from_code(trimmed.rsplit([',', ' ']).next()?)
    }

    /// Eleven ASCII digits (Estonian isikukood).
    fn is_isikukood(code: &str) -> bool {
        let bytes = code.as_bytes();
        bytes.len() == ISIKUKOOD_CHARS && bytes.iter().all(u8::is_ascii_digit)
    }

    /// Eight ASCII digits followed by one ASCII alphanumeric check
    /// character (Finnish SATU/PEUIN).
    fn is_peuin(code: &str) -> bool {
        let bytes = code.as_bytes();
        match bytes.split_last() {
            Some((check, digits)) => {
                bytes.len() == PEUIN_CHARS
                    && digits.len() == PEUIN_DIGITS
                    && digits.iter().all(u8::is_ascii_digit)
                    && check.is_ascii_alphanumeric()
            }
            None => false,
        }
    }

    /// The two printed forms: eleven ASCII digits (Estonian isikukood)
    /// or eight digits and an ASCII alphanumeric check character
    /// (Finnish SATU/PEUIN).
    fn from_code(code: &str) -> Option<Self> {
        (Self::is_isikukood(code) || Self::is_peuin(code)).then(|| Self(code.to_owned()))
    }

    /// The code as the subject writes it.
    fn into_string(self) -> String {
        self.0
    }
}

/// A parsed CA certificate object on the token, with its NSS trust
/// record and the digests of its DER that NSS keys trust records on.
#[derive(Debug, Clone)]
pub struct CaObject {
    cert: OwnedCert,
    /// [`CKA_ID`]: SHA-1 of the SPKI DER.
    id: Sha1,
    label: String,
    serial_der: Vec<u8>,
    /// [`CKA_NSS_CERT_SHA1_HASH`]: SHA-1 of the whole certificate DER.
    der_sha1: Sha1,
    /// [`CKA_NSS_CERT_MD5_HASH`]: MD5 of the whole certificate DER, a
    /// lookup key NSS carries on every trust record and nothing more.
    der_md5: Md5,
    /// Per-purpose NSS trust levels asserted for this certificate.
    trust: NssTrustRecord,
}

/// `commonName` OID (X.520, 2.5.4.3).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// `serialNumber` OID (X.520, 2.5.4.5).
const OID_SERIAL_NUMBER: &[u8] = &[0x55, 0x04, 0x05];

fn extract_dn_attribute(name: &Name<'_>, wanted_oid: &[u8]) -> Option<String> {
    use spki::der::asn1::AnyRef;
    use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    let name = AnyRef::from_der(name.as_der()).ok()?;
    if name.tag() != Tag::Sequence {
        return None;
    }
    let mut rdns = SliceReader::new(name.value()).ok()?;
    while !rdns.is_finished() {
        let rdn = AnyRef::from_der(rdns.tlv_bytes().ok()?).ok()?;
        if rdn.tag() != Tag::Set {
            continue;
        }
        let mut atvs = SliceReader::new(rdn.value()).ok()?;
        while !atvs.is_finished() {
            let atv = AnyRef::from_der(atvs.tlv_bytes().ok()?).ok()?;
            if atv.tag() != Tag::Sequence {
                continue;
            }
            let mut fields = SliceReader::new(atv.value()).ok()?;
            let oid = AnyRef::from_der(fields.tlv_bytes().ok()?).ok()?;
            let val = AnyRef::from_der(fields.tlv_bytes().ok()?).ok()?;
            if oid.tag() == Tag::ObjectIdentifier && oid.value() == wanted_oid {
                match val.tag() {
                    Tag::Utf8String => {
                        return core::str::from_utf8(val.value()).ok().map(String::from);
                    }
                    Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => {
                        return val
                            .value()
                            .iter()
                            .all(u8::is_ascii)
                            .then(|| String::from_utf8_lossy(val.value()).into_owned());
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

fn extract_common_name(name: &Name<'_>) -> Option<String> {
    extract_dn_attribute(name, OID_COMMON_NAME)
}

impl CaObject {
    /// Construct a CA object exposed strictly for chain building,
    /// asserting no delegator trust on any NSS purpose.
    pub(crate) fn new(cert: OwnedCert) -> Self {
        Self::with_trust(cert, UNVERIFIED_CA_TRUST)
    }

    /// Construct a CA object that matched an active, unexpired `CA/QC`
    /// entry in the cryptographically verified EU Trusted List cache.
    pub(crate) fn eu_trusted_list_anchor(cert: OwnedCert) -> Self {
        Self::with_trust(cert, EU_TRUSTED_LIST_CA_TRUST)
    }

    fn with_trust(cert: OwnedCert, trust: NssTrustRecord) -> Self {
        let view = cert.view();
        let label =
            extract_common_name(&view.subject).unwrap_or_else(|| "CA Certificate".to_owned());
        let id = Sha1::of(view.spki.as_der());
        let serial_der = der_integer(view.serial_der.as_bytes());
        let der_sha1 = Sha1::of(cert.as_der());
        let der_md5 = Md5::of(cert.as_der());
        Self {
            cert,
            id,
            label,
            serial_der,
            der_sha1,
            der_md5,
            trust,
        }
    }

    #[must_use]
    const fn trust(&self) -> NssTrustRecord {
        self.trust
    }

    #[must_use]
    pub(crate) fn id_bytes(&self) -> &[u8] {
        self.id.as_bytes()
    }

    #[must_use]
    pub(crate) fn label_bytes(&self) -> &[u8] {
        self.label.as_bytes()
    }

    #[must_use]
    pub(crate) fn serial_der(&self) -> &[u8] {
        &self.serial_der
    }

    #[must_use]
    pub(crate) fn der_sha1_bytes(&self) -> &[u8] {
        self.der_sha1.as_bytes()
    }

    #[must_use]
    pub(crate) fn der_md5_bytes(&self) -> &[u8] {
        self.der_md5.as_bytes()
    }
}

/// An invariant-preserving trust store that guarantees:
/// 1. Zero duplicate certificates (enforced at insertion by DER comparison).
/// 2. Stable discovery order and sequential handle indexing (`OBJ_CA_BASE + index`).
/// 3. Total operations — no indexing panics, no out-of-bounds states.
/// 4. At most [`MAX_CA_OBJECTS`] certificates, so every index has a
///    certificate handle and a trust handle in their ranges; a
///    certificate offered to a full store is not admitted.
#[derive(Debug, Default, Clone)]
pub struct RefinedTrustStore {
    distinct_anchors: Vec<CaObject>,
}

impl RefinedTrustStore {
    /// Construct a store from an initial set of distinct CA objects.
    #[expect(
        dead_code,
        reason = "constructor for distinct CA sets used in tests and custom initialization"
    )]
    #[must_use]
    pub fn new(initial: impl IntoIterator<Item = CaObject>) -> Self {
        let mut store = Self {
            distinct_anchors: Vec::new(),
        };
        for obj in initial {
            store.push_anchor(obj);
        }
        store
    }

    /// Total, infallible prepending that preserves uniqueness by construction.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "prepends anchors for tests and dynamic updates")
    )]
    pub fn prepend_anchor(&mut self, anchor: CaObject) {
        if self.contains(&anchor.cert) || self.is_full() {
            return;
        }
        let mut updated = Vec::with_capacity(self.distinct_anchors.len().saturating_add(1));
        updated.push(anchor);
        updated.extend(core::mem::take(&mut self.distinct_anchors));
        self.distinct_anchors = updated;
    }

    /// Append an anchor if not already present and the store has room.
    pub fn push_anchor(&mut self, anchor: CaObject) {
        if self.contains(&anchor.cert) || self.is_full() {
            return;
        }
        self.distinct_anchors.push(anchor);
    }

    /// Whether the store holds [`MAX_CA_OBJECTS`] certificates.
    #[must_use]
    fn is_full(&self) -> bool {
        self.distinct_anchors.len() >= MAX_CA_OBJECTS
    }

    /// Check if a certificate is present in the store.
    #[must_use]
    pub fn contains(&self, cert: &OwnedCert) -> bool {
        self.distinct_anchors
            .iter()
            .any(|existing| existing.cert.as_der() == cert.as_der())
    }

    /// Number of distinct CA certificates in the store.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub fn len(&self) -> usize {
        self.distinct_anchors.len()
    }

    /// Whether the store is empty.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.distinct_anchors.is_empty()
    }

    /// Safe, total lookup by index.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&CaObject> {
        self.distinct_anchors.get(index)
    }

    /// Iterate over distinct CA certificates.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn iter(&self) -> core::slice::Iter<'_, CaObject> {
        self.distinct_anchors.iter()
    }
}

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
                let public = extract_rsa_public_key(spki.as_der()).ok_or(CKR_DEVICE_ERROR)?;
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

/// An NSS trust level this token asserts for one purpose; the two of
/// NSS's levels this module ever answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NssTrustLevel {
    /// [`CKT_NSS_TRUSTED_DELEGATOR`]: an anchor; certificates the CA
    /// issued are trusted for the purpose.
    TrustedDelegator,
    /// [`CKT_NSS_MUST_VERIFY_TRUST`]: nothing asserted; a chain must
    /// reach some other anchor. Not a distrust (that would be
    /// [`crate::ck::CKT_NSS_NOT_TRUSTED`]).
    MustVerifyTrust,
}

impl NssTrustLevel {
    /// The `CK_TRUST` value NSS reads.
    const fn ck_trust(self) -> CkTrust {
        match self {
            Self::TrustedDelegator => CKT_NSS_TRUSTED_DELEGATOR,
            Self::MustVerifyTrust => CKT_NSS_MUST_VERIFY_TRUST,
        }
    }
}

/// What a token asserts about a CA certificate, per NSS purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NssTrustRecord {
    /// [`CKA_NSS_TRUST_SERVER_AUTH`].
    server_auth: NssTrustLevel,
    /// [`CKA_NSS_TRUST_CLIENT_AUTH`].
    client_auth: NssTrustLevel,
    /// [`CKA_NSS_TRUST_CODE_SIGNING`].
    code_signing: NssTrustLevel,
    /// [`CKA_NSS_TRUST_EMAIL_PROTECTION`].
    email_protection: NssTrustLevel,
}

/// Trust record for any CA certificate not backed by an active,
/// unexpired `CA/QC` entry in the verified EU Trusted List cache:
/// exposed strictly for TLS chain building, asserting no delegator
/// trust on any NSS purpose (`,,,`).
const UNVERIFIED_CA_TRUST: NssTrustRecord = NssTrustRecord {
    server_auth: NssTrustLevel::MustVerifyTrust,
    client_auth: NssTrustLevel::MustVerifyTrust,
    code_signing: NssTrustLevel::MustVerifyTrust,
    email_protection: NssTrustLevel::MustVerifyTrust,
};

/// Trust record for a CA certificate that cryptographically matches an
/// active, unexpired `CA/QC` entry in the verified EU Trusted List
/// cache (anchored to the pinned EU Official Journal LOTL signers and
/// ETSI TS 119 612 pivot chains): trusted delegator for TLS client
/// authentication and email protection (`T,C,`), and no assertion for
/// TLS server authentication or code signing.
const EU_TRUSTED_LIST_CA_TRUST: NssTrustRecord = NssTrustRecord {
    server_auth: NssTrustLevel::MustVerifyTrust,
    client_auth: NssTrustLevel::TrustedDelegator,
    code_signing: NssTrustLevel::MustVerifyTrust,
    email_protection: NssTrustLevel::TrustedDelegator,
};

/// What authenticates the holder before the authentication key signs.
///
/// The token reports the answer twice, and both reports follow from
/// this one value: as [`crate::ck::CKF_LOGIN_REQUIRED`] in its token
/// information ("there are some cryptographic functions that a user
/// MUST be logged in to perform", PKCS#11 v3.1 section 3.2 table 6)
/// and as the private key's [`CKA_PRIVATE`] ("a user may not access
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

/// Card-published ISO/IEC 7816-15 directory parameters for an
/// authentication credential discovered from EF.DIR -> EF.ODF ->
/// EF.CDF + EF.PrKDF + EF.AOD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectoryAuthProfile {
    application_aid: Aid,
    auth_key_reference: refineid_pkcs15::AuthenticationKeyReference,
    aod_path: Pkcs15Path,
    pin1_auth_id: ObjectIdentifier,
    pin1: CardPinParameters,
}

impl DirectoryAuthProfile {
    pub(crate) const fn new(
        application_aid: Aid,
        auth_key_reference: refineid_pkcs15::AuthenticationKeyReference,
        aod_path: Pkcs15Path,
        pin1_auth_id: ObjectIdentifier,
        pin1: CardPinParameters,
    ) -> Self {
        Self {
            application_aid,
            auth_key_reference,
            aod_path,
            pin1_auth_id,
            pin1,
        }
    }

    /// Card-published application identifier selected for PIN and signing
    /// commands.
    pub(crate) const fn application_aid(&self) -> &Aid {
        &self.application_aid
    }

    /// Authentication private-key reference from EF.PrKDF for MSE:Set.
    pub(crate) const fn auth_key_reference(&self) -> refineid_pkcs15::AuthenticationKeyReference {
        self.auth_key_reference
    }

    /// EF.AOD path from EF.ODF, re-read live before credential APDUs.
    pub(crate) const fn aod_path(&self) -> &Pkcs15Path {
        &self.aod_path
    }

    /// Authentication-object identifier (`authId`) linking the
    /// authentication private key to its PIN1 record in EF.AOD.
    pub(crate) const fn pin1_auth_id(&self) -> &ObjectIdentifier {
        &self.pin1_auth_id
    }

    /// Exact EF.AOD PIN1 parameters (`pwdReference`, length range,
    /// `storedLength`, `padChar`) discovered from the card.
    pub(crate) const fn pin1(&self) -> CardPinParameters {
        self.pin1
    }
}

/// How a local card session selects its application, resolves PIN1
/// parameters, and addresses its authentication private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CardSessionProfile {
    /// FINEID citizen or organizational card: standard PKCS#15 AID,
    /// counter-safe scheme probe, and FINEID key reference.
    Fineid,
    /// ISO/IEC 7816-15 directory-discovered card (such as Estonian eID):
    /// card-published AID, EF.AOD path and PIN1 parameters re-confirmed
    /// live before every credential APDU, and EF.PrKDF key reference.
    Directory(DirectoryAuthProfile),
}

impl CardSessionProfile {
    /// Fixed credential numbering when directory discovery identified one.
    pub(crate) const fn pin_scheme(&self) -> Option<PinReferenceScheme> {
        match self {
            Self::Fineid => None,
            Self::Directory(profile) => Some(profile.pin1().scheme()),
        }
    }

    /// Card-published PIN1 digit-length bounds when directory discovery
    /// read EF.AOD.
    pub(crate) const fn pin1_length_range(&self) -> Option<PasswordLengthRange> {
        match self {
            Self::Fineid => None,
            Self::Directory(profile) => Some(profile.pin1().lengths()),
        }
    }
}

/// The token objects, parsed from the card's authentication
/// certificate and cached per slot while the same card stays present.
#[derive(Debug, Clone)]
pub struct TokenObjects {
    /// The parsed leaf authentication certificate.
    auth_cert: OwnedCert,
    /// [`CKA_ID`]: SHA-1 of the SPKI DER, shared by cert and key.
    auth_cert_id: Sha1,
    /// Human-readable label for [`CKA_LABEL`]: the holder's personal
    /// code from the common name, else the common name, else
    /// [`DEFAULT_LABEL`].
    auth_cert_label: String,
    /// Pre-encoded serial number DER INTEGER for the authentication certificate.
    auth_cert_serial_der: Vec<u8>,
    /// The identifier printed on the card body, reported in
    /// `CK_TOKEN_INFO.serialNumber`: the Estonian document number
    /// from EF.5007 / EF.D003, or the plastic-printed serial
    /// [`derive_printed_serial`] extracts from EF.TokenInfo (the
    /// form a citizen can check against the card body), falling back
    /// to the full rendered serial [`render_chip_serial`] returns;
    /// empty when the card reports none.
    token_serial: String,
    /// Key-type specific material extracted and validated from the SPKI.
    key_material: TokenKeyMaterial,
    /// Intermediate and root CA certificate store.
    ca_store: RefinedTrustStore,
    /// What authenticates the holder before the key signs.
    key_gate: KeyGate,
    /// Card session profile (FINEID or ISO/IEC 7816-15 directory-discovered).
    session_profile: CardSessionProfile,
    /// Which raised token these objects belong to; its handles are
    /// offset by this many [`TOKEN_HANDLE_SPACE`]s.
    generation: CkObjectHandle,
}

/// Encode a [`CkUlong`] attribute value into an inline zero-allocation buffer.
#[expect(
    clippy::host_endian_bytes,
    reason = "PKCS#11 CK_ULONG attribute values live in caller memory as a native-endian machine word; NSS reads them back as CK_ULONG, so the on-wire bytes must match the host byte order, not a fixed endianness"
)]
fn ulong_attr(value: CkUlong) -> AttrValue<'static> {
    let bytes = value.to_ne_bytes();
    let mut buf = [0u8; 8];
    buf[..bytes.len()].copy_from_slice(&bytes);
    AttrValue::Inline(buf, bytes.len())
}

/// Encode a [`CkBbool`] attribute value into an inline zero-allocation buffer.
fn bool_attr(value: CkBbool) -> AttrValue<'static> {
    let mut buf = [0u8; 8];
    buf[0] = value;
    AttrValue::Inline(buf, 1)
}

/// Number of bits per byte used for length shifts.
const BITS_PER_BYTE: u32 = 8;
/// Mask to extract a single low byte from an integer.
const BYTE_MASK: usize = 0xFF;

/// Append a DER length for `len` to `out` (X.690 s8.1.3). Handles the
/// short form and one/two-octet long forms; every value this module
/// encodes is far below 65536 bytes.
fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < DER_SHORT_FORM_LIMIT {
        if let Ok(short) = u8::try_from(len) {
            out.push(short);
        }
    } else if let Ok(one) = u8::try_from(len) {
        out.push(DER_LONG_FORM_ONE_OCTET);
        out.push(one);
    } else {
        let high =
            u8::try_from((len.checked_shr(BITS_PER_BYTE).unwrap_or(0)) & BYTE_MASK).unwrap_or(0);
        let low = u8::try_from(len & BYTE_MASK).unwrap_or(0);
        out.push(DER_LONG_FORM_TWO_OCTETS);
        out.push(high);
        out.push(low);
    }
}

/// Rebuild a DER `INTEGER` TLV from the certificate's serial value
/// bytes (`Certificate::serial_der` yields the INTEGER contents only,
/// no tag/length). NSS matches [`CKA_SERIAL_NUMBER`] against the full
/// TLV.
fn der_integer(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_add(2));
    out.push(DER_TAG_INTEGER);
    push_der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Wrap a SEC1 EC point in a DER `OCTET STRING` TLV for [`CKA_EC_POINT`]
/// per PKCS#11 v2.40 s2.3.4.
fn der_octet_string(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_add(2));
    out.push(DER_TAG_OCTET_STRING);
    push_der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Reject empty byte slices by mapping them to `None`.
fn non_empty(bytes: &[u8]) -> Option<&[u8]> {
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
    /// Build token objects from the card's leaf authentication certificate
    /// DER bytes, gated by `key_gate`. Initializes an empty trust store
    /// populated dynamically from persisted cache and on-card CA slots.
    ///
    /// # Errors
    /// [`CKR_DEVICE_ERROR`] if the DER does not parse or the key
    /// algorithm is neither RSA nor secp384r1 EC (the only two FINEID
    /// auth profiles).
    pub(crate) fn from_cert_der(cert_der: Vec<u8>, key_gate: KeyGate) -> Result<Self, CkRv> {
        let auth_cert = OwnedCert::from_der(&cert_der).map_err(|_parse_err| CKR_DEVICE_ERROR)?;
        let view = auth_cert.view();
        let key_material = TokenKeyMaterial::extract(&view.spki)?;
        let auth_cert_id = Sha1::of(view.spki.as_der());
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
            auth_cert,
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

    /// The authentication certificate's DER, as the token carries it.
    #[must_use]
    pub(crate) fn auth_cert_der(&self) -> &[u8] {
        self.auth_cert.as_der()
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
            ObjectKind::Ca(idx) | ObjectKind::Trust(idx) => self.ca_store.get(idx),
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
        let view = ca.cert.view();
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_NSS_TRUST)),
            CKA_TOKEN => Some(bool_attr(CK_TRUE)),
            CKA_PRIVATE | CKA_MODIFIABLE | CKA_NSS_TRUST_STEP_UP_APPROVED => {
                Some(bool_attr(CK_FALSE))
            }
            CKA_LABEL => Some(AttrValue::Borrowed(ca.label_bytes())),
            CKA_ISSUER => non_empty(view.issuer.as_der()).map(AttrValue::Borrowed),
            CKA_SUBJECT => non_empty(view.subject.as_der()).map(AttrValue::Borrowed),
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
    fn ca_attribute(&self, kind: ObjectKind, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        let ca = self.ca_object_for_kind(kind)?;
        let view = ca.cert.view();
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
            CKA_VALUE => Some(AttrValue::Borrowed(ca.cert.as_der())),
            CKA_ISSUER => non_empty(view.issuer.as_der()).map(AttrValue::Borrowed),
            CKA_SUBJECT => non_empty(view.subject.as_der()).map(AttrValue::Borrowed),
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
        let view = self.auth_cert.view();
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_CERTIFICATE)),
            CKA_CERTIFICATE_TYPE => Some(ulong_attr(CKC_X_509)),
            CKA_CERTIFICATE_CATEGORY => Some(ulong_attr(CK_CERTIFICATE_CATEGORY_TOKEN_USER)),
            CKA_KEY_TYPE => Some(ulong_attr(self.key_material.key_type())),
            CKA_TOKEN => Some(bool_attr(CK_TRUE)),
            CKA_PRIVATE | CKA_TRUSTED | CKA_LOCAL => Some(bool_attr(CK_FALSE)),
            CKA_LABEL => Some(AttrValue::Borrowed(self.auth_cert_label.as_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(self.auth_cert_id.as_bytes())),
            CKA_VALUE => Some(AttrValue::Borrowed(self.auth_cert.as_der())),
            CKA_ISSUER => non_empty(view.issuer.as_der()).map(AttrValue::Borrowed),
            CKA_SUBJECT => non_empty(view.subject.as_der()).map(AttrValue::Borrowed),
            CKA_SERIAL_NUMBER => non_empty(&self.auth_cert_serial_der).map(AttrValue::Borrowed),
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
            CKA_KEY_TYPE => Some(ulong_attr(self.key_material.key_type())),
            CKA_TOKEN | CKA_VERIFY | CKA_LOCAL => Some(bool_attr(CK_TRUE)),
            CKA_PRIVATE | CKA_ENCRYPT | CKA_WRAP | CKA_DERIVE | CKA_VERIFY_RECOVER => {
                Some(bool_attr(CK_FALSE))
            }
            CKA_LABEL => Some(AttrValue::Borrowed(self.auth_cert_label.as_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(self.auth_cert_id.as_bytes())),
            CKA_SUBJECT => {
                non_empty(self.auth_cert.view().subject.as_der()).map(AttrValue::Borrowed)
            }
            CKA_MODULUS => match &self.key_material {
                TokenKeyMaterial::Rsa { modulus, .. } => Some(AttrValue::Borrowed(modulus)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_MODULUS_BITS => match &self.key_material {
                TokenKeyMaterial::Rsa { modulus_bits, .. } => Some(ulong_attr(*modulus_bits)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_PUBLIC_EXPONENT => match &self.key_material {
                TokenKeyMaterial::Rsa {
                    public_exponent, ..
                } => Some(AttrValue::Borrowed(public_exponent)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_EC_PARAMS => match &self.key_material {
                TokenKeyMaterial::Ec { params, .. } => Some(AttrValue::Borrowed(params)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            CKA_EC_POINT => match &self.key_material {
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
            CKA_KEY_TYPE => Some(ulong_attr(self.key_material.key_type())),
            CKA_PRIVATE => Some(bool_attr(match self.key_gate {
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
            CKA_LABEL => Some(AttrValue::Borrowed(self.auth_cert_label.as_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(self.auth_cert_id.as_bytes())),
            CKA_SUBJECT => {
                non_empty(self.auth_cert.view().subject.as_der()).map(AttrValue::Borrowed)
            }
            CKA_VALUE => Some(AttrValue::Sensitive),
            CKA_MODULUS => match &self.key_material {
                TokenKeyMaterial::Rsa { modulus, .. } => Some(AttrValue::Borrowed(modulus)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_MODULUS_BITS => match &self.key_material {
                TokenKeyMaterial::Rsa { modulus_bits, .. } => Some(ulong_attr(*modulus_bits)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_PUBLIC_EXPONENT => match &self.key_material {
                TokenKeyMaterial::Rsa {
                    public_exponent, ..
                } => Some(AttrValue::Borrowed(public_exponent)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_EC_PARAMS => match &self.key_material {
                TokenKeyMaterial::Ec { params, .. } => Some(AttrValue::Borrowed(params)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            CKA_EC_POINT => match &self.key_material {
                TokenKeyMaterial::Ec { point, .. } => Some(AttrValue::Borrowed(point)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            _ => None,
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

    /// Software signature verification against the cached
    /// certificate public key -- pure host-side computation, no
    /// card IO, no PIN. Serves `C_Verify` so `pkcs11-tool
    /// --verify` and libp11-style consumers work without the
    /// caller re-extracting the public key.
    ///
    /// Input shapes mirror the sign path exactly:
    /// `CKM_RSA_PKCS` takes `DigestInfo || SHA-256 hash`;
    /// `CKM_ECDSA` takes a raw digest (SHA-1/224/256/384/512
    /// lengths accepted) with raw `r || s` signatures.
    pub(crate) fn verify_signature(
        &self,
        mechanism: Mechanism,
        data: &[u8],
        signature: &[u8],
    ) -> CkRv {
        if signature.len() != mechanism.signature_len() {
            return CKR_SIGNATURE_LEN_RANGE;
        }
        match mechanism {
            Mechanism::RsaPkcs => self.verify_rsa_pkcs(data, signature),
            Mechanism::Ecdsa => self.verify_ecdsa(data, signature),
        }
    }

    /// `CKM_RSA_PKCS` software verify: strict `DigestInfo`
    /// (SHA-256) input, PKCS#1 v1.5 padding check in lib-core.
    fn verify_rsa_pkcs(&self, data: &[u8], signature: &[u8]) -> CkRv {
        let Some(hash) = data.strip_prefix(&DIGEST_INFO_SHA256_PREFIX) else {
            return CKR_DATA_INVALID;
        };
        let Ok(digest) = <[u8; 32]>::try_from(hash) else {
            return CKR_DATA_INVALID;
        };
        let Some(key) = extract_rsa_public_key(self.auth_cert.view().spki.as_der()) else {
            return CKR_DEVICE_ERROR;
        };
        let sig = Signature::<RsaPkcs1Sha256>::new(signature.to_vec());
        match key.verify_pkcs1v15_sha256_digest(&digest, &sig) {
            Ok(()) => CKR_OK,
            Err(_mismatch) => CKR_SIGNATURE_INVALID,
        }
    }

    /// `CKM_ECDSA` software verify: the digest length selects the
    /// hash family (PKCS#11 attaches no hash to `CKM_ECDSA`; the
    /// caller already hashed), the signature is card-native raw
    /// `r || s`.
    fn verify_ecdsa(&self, data: &[u8], signature: &[u8]) -> CkRv {
        let Some(point) = self.auth_cert.view().spki.ec_public_key_point() else {
            return CKR_DEVICE_ERROR;
        };
        let sig = Signature::<EcdsaP384>::new(signature.to_vec());
        let outcome = if let Ok(digest) = <[u8; 20]>::try_from(data) {
            point.verify_p384_sha1_raw(sig, Sha1::from_bytes(digest))
        } else if let Ok(digest) = <[u8; 28]>::try_from(data) {
            point.verify_p384_sha224_raw(sig, Sha224::from_bytes(digest))
        } else if let Ok(digest) = <[u8; 32]>::try_from(data) {
            point.verify_p384_sha256_raw(sig, Sha256::from_bytes(digest))
        } else if let Ok(digest) = <[u8; 48]>::try_from(data) {
            point.verify_p384_sha384_raw(sig, Sha384::from_bytes(digest))
        } else if let Ok(digest) = <[u8; 64]>::try_from(data) {
            point.verify_p384_sha512_raw(sig, Sha512::from_bytes(digest))
        } else {
            return CKR_DATA_LEN_RANGE;
        };
        match outcome {
            Ok(()) => CKR_OK,
            Err(_mismatch) => CKR_SIGNATURE_INVALID,
        }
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

/// Maximum CA chain depth / store capacity admitted into a token's CA
/// store.
const MAX_CA_CERTS: usize = 16;

/// Resolve the per-user EU Trusted List cache directory maintained by
/// the RefineID desktop/CLI applications, returning `None` when running
/// privileged or when no cache directory is configured.
///
/// Even when pointed at an arbitrary directory via
/// `REFINEID_TRUSTED_LISTS_DIR`, every list inside is cryptographically
/// verified offline from the pinned EU Official Journal LOTL signers
/// (and valid ETSI TS 119 612 pivot chains) with `NextUpdate` freshness
/// enforcement, so an untrusted directory can never inject an anchor.
fn trusted_lists_dir() -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    if crate::privilege::current_process_is_privileged() {
        return None;
    }
    if let Ok(dir) = std::env::var("REFINEID_TRUSTED_LISTS_DIR")
        && !dir.is_empty()
    {
        return Some(std::path::PathBuf::from(dir));
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            return Some(
                std::path::PathBuf::from(local_app_data)
                    .join("RefineID")
                    .join("trusted-lists"),
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return Some(
                std::path::PathBuf::from(home).join("Library/Caches/fi.refineid/trusted-lists"),
            );
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg_cache) = std::env::var("XDG_CACHE_HOME")
            && !xdg_cache.is_empty()
        {
            return Some(
                std::path::PathBuf::from(xdg_cache)
                    .join("refineid")
                    .join("trusted-lists"),
            );
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return Some(std::path::PathBuf::from(home).join(".cache/refineid/trusted-lists"));
        }
    }
    None
}

/// Check if an X.509 certificate's validity window includes `now` (fail closed).
///
/// Citing RFC 5280 §4.1.2.5: "The validity period for a certificate is the period
/// of time from notBefore through notAfter, inclusive."
fn is_cert_valid_at(cert: &OwnedCert, now: std::time::Duration) -> bool {
    let view = cert.view();
    view.not_before.unix_duration() <= now && now <= view.not_after.unix_duration()
}

/// Check if an X.509 certificate's validity window is currently valid (fail closed).
fn is_cert_valid(cert: &OwnedCert) -> bool {
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    is_cert_valid_at(cert, now)
}

/// Check if an X.509 certificate asserts certificate authority status via `BasicConstraints` CA:TRUE.
///
/// Citing RFC 5280 §4.2.1.9: "The cA boolean indicates whether the certified public key
/// may be used to verify certificate signatures. ... If the basic constraints extension
/// is not present in a version 3 certificate, or the extension is present but the cA
/// boolean is not asserted, then the certified public key MUST NOT be used to verify
/// certificate signatures."
fn is_ca_cert(cert: &OwnedCert) -> bool {
    let view = cert.view();
    view.extensions
        .is_some_and(|exts| refineid_cms::x509::extract_basic_constraints(exts).ca)
}

/// Load active, unexpired `CA/QC` certificates offline from the EU
/// Trusted List cache at `dir`, verified under `signers` at `now`.
///
/// Performs zero network I/O (`Refresh::CacheOnly`). Lists past their
/// `NextUpdate` yield no anchors, and any unreadable or forged cache
/// fails closed to an empty list.
fn load_eu_trusted_list_cas_from(
    dir: &std::path::Path,
    signers: &[OwnedCert],
    now: DateTime,
) -> Vec<OwnedCert> {
    let cache = ListCache::at(dir.to_path_buf());
    let run = run_anchors(
        Some(&cache),
        now,
        Refresh::CacheOnly,
        signers,
        |_| None,
        &mut |_| {},
    );
    let now_duration = now.unix_duration();
    certificate_issuing_ders(&run.anchors, now)
        .into_iter()
        .filter_map(|der| OwnedCert::from_der(&der).ok())
        .filter(|cert| is_ca_cert(cert) && is_cert_valid_at(cert, now_duration))
        .collect()
}

/// Load active, unexpired `CA/QC` certificates offline from the user's
/// verified EU Trusted List cache under the pinned Official Journal
/// Commission signers.
fn load_eu_trusted_list_cas() -> Vec<OwnedCert> {
    let Some(dir) = trusted_lists_dir() else {
        return Vec::new();
    };
    let Ok(now_duration) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
    else {
        return Vec::new();
    };
    let Ok(now) = DateTime::from_unix_duration(now_duration) else {
        return Vec::new();
    };
    load_eu_trusted_list_cas_from(&dir, &lotl_signers(), now)
}

/// Populate `objects`'s CA store from `selected_chain`, granting
/// [`EU_TRUSTED_LIST_CA_TRUST`] only to certificates that match an
/// entry in `eu_trusted_cas` and [`UNVERIFIED_CA_TRUST`] to every other
/// certificate in the chain.
fn attach_ca_chain(
    objects: &mut TokenObjects,
    selected_chain: Vec<OwnedCert>,
    eu_trusted_cas: &[OwnedCert],
) {
    for ca in selected_chain {
        if eu_trusted_cas
            .iter()
            .any(|trusted| trusted.as_der() == ca.as_der())
        {
            objects.push_eu_trusted_ca_cert(ca);
        } else {
            objects.push_ca_cert(ca);
        }
    }
}

/// Bound on DFS exploration states when building a CA chain from
/// cached and on-card candidates, preventing exponential blowup on
/// adversarial cross-signed graphs.
const MAX_CA_CHAIN_SEARCH_STEPS: usize = 64;

/// Check whether `candidate` is a verified CA issuer of `child`:
///
/// 1. `child.issuer` semantically matches `candidate.subject` (RFC 5280 §7.1);
/// 2. `candidate` asserts `BasicConstraints` `cA:TRUE` (RFC 5280 §4.2.1.9);
/// 3. when both `child`'s `AuthorityKeyIdentifier.keyIdentifier` and
///    `candidate`'s `SubjectKeyIdentifier` are present, they match
///    (RFC 5280 §4.2.1.1 / §4.2.1.2);
/// 4. `child`'s signature verifies under `candidate`'s public key.
fn is_verified_issuer(child: Certificate<'_>, candidate: Certificate<'_>) -> bool {
    if !child.issuer.semantically_eq(candidate.subject) {
        return false;
    }
    if !candidate
        .extensions
        .is_some_and(|exts| refineid_cms::x509::extract_basic_constraints(exts).ca)
    {
        return false;
    }
    if let (Some(aki), Some(ski)) = (
        child.authority_key_identifier_key_id(),
        candidate.subject_key_identifier(),
    ) && aki != ski
    {
        return false;
    }
    child.verify_signed_by(candidate).is_ok()
}

/// Check whether `cert` is a self-signed CA certificate.
fn is_self_signed_ca(cert: Certificate<'_>) -> bool {
    is_verified_issuer(cert, cert)
}

/// Select the CA certificates that cryptographically link `leaf` toward a
/// root, in chain order.
///
/// Links are established by semantic DN match (RFC 5280 §7.1),
/// `BasicConstraints cA:TRUE`, matching `AKI.keyIdentifier` / `SKI` when
/// both are present, and cryptographic signature verification. When
/// multiple cross-signed paths exist, a path terminating in a self-signed
/// root is preferred over an incomplete path, breaking ties by longest
/// chain and then earlier candidate order. Cached CAs belong to the user
/// profile rather than to one card, so a card never receives certificates
/// from another card's chain or from a superseded CA key with the same DN.
fn ca_chain_for_leaf(leaf: &OwnedCert, candidates: &[OwnedCert]) -> Vec<OwnedCert> {
    struct SearchState {
        best_indices: Vec<usize>,
        best_reaches_root: bool,
        steps: usize,
    }

    fn dfs(
        leaf_der: &[u8],
        current: Certificate<'_>,
        candidates: &[OwnedCert],
        path: &mut Vec<usize>,
        state: &mut SearchState,
    ) {
        if state.steps >= MAX_CA_CHAIN_SEARCH_STEPS {
            return;
        }
        state.steps = state.steps.saturating_add(1);

        let reached_root = !path.is_empty() && is_self_signed_ca(current);
        let better = if reached_root != state.best_reaches_root {
            reached_root
        } else {
            path.len() > state.best_indices.len()
        };
        if better {
            state.best_indices.clone_from(path);
            state.best_reaches_root = reached_root;
        }
        if reached_root || path.len() >= MAX_CA_CERTS {
            return;
        }

        for (index, candidate) in candidates.iter().enumerate() {
            if candidate.as_der() == leaf_der
                || path.iter().any(|&chosen| {
                    chosen == index
                        || candidates
                            .get(chosen)
                            .is_some_and(|cert| cert.as_der() == candidate.as_der())
                })
            {
                continue;
            }
            let cand_view = candidate.view();
            if is_verified_issuer(current, cand_view) {
                path.push(index);
                dfs(leaf_der, cand_view, candidates, path, state);
                path.pop();
            }
        }
    }

    let mut path = Vec::new();
    let mut state = SearchState {
        best_indices: Vec::new(),
        best_reaches_root: false,
        steps: 0,
    };
    dfs(
        leaf.as_der(),
        leaf.view(),
        candidates,
        &mut path,
        &mut state,
    );
    state
        .best_indices
        .into_iter()
        .filter_map(|index| candidates.get(index).cloned())
        .collect()
}

/// Attempt to read and parse an optional CA certificate from a card slot.
///
/// Returns `Some(OwnedCert)` when the slot is populated on the card profile
/// and contains a valid DER X.509 certificate; returns `None` when the slot
/// is absent on older card generations or unreadable.
fn read_optional_ca_cert<T: CardTransport>(card: &mut T, slot: CertSlot) -> Option<OwnedCert> {
    let raw = match card.read_certificate(slot) {
        Ok(raw) => raw,
        Err(_read_err) => return None,
    };
    OwnedCert::from_der(raw.as_bytes()).ok()
}

/// Extract the plastic-printed or rendered chip serial from a parsed
/// EF.TokenInfo, if present.
fn token_info_serial(info: Option<TokenInfo>) -> Option<String> {
    info.as_ref()
        .and_then(TokenInfo::serial_number_hex)
        .cloned()
        .map(render_chip_serial)
        .map(|full| {
            derive_printed_serial(&full).map_or_else(
                || full.as_str().to_owned(),
                |printed| printed.as_str().to_owned(),
            )
        })
}

/// Build the token objects for `reader`: open the card once, resolve
/// either the FINEID authentication certificate or the ISO/IEC 7816-15
/// directory-discovered Estonian eID authentication profile, read the
/// serial / document number and chain CAs, drop the card, and parse.
///
/// A missing or unreadable EF.TokenInfo or document number is tolerated;
/// the authentication certificate and (for directory-discovered cards)
/// its EF.DIR / EF.ODF / EF.CDF / EF.PrKDF / EF.AOD chain are mandatory.
///
/// # Errors
/// [`CKR_DEVICE_ERROR`] if the reader cannot be opened, directory
/// discovery fails or omits required EF.AOD parameters, or the
/// certificate cannot be read or parsed.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling state module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn build_token_objects(reader: &ReaderId) -> Result<TokenObjects, CkRv> {
    let backend = PcscBackend;
    let mut card = backend
        .open_session(reader, ReaderAccessCap::Read)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    let eu_tl_cas = load_eu_trusted_list_cas();
    let objects = build_token_objects_from_card(&mut card, &eu_tl_cas)?;
    drop(card);
    Ok(objects)
}

/// Transport-generic core of [`build_token_objects`], testable without
/// PC/SC hardware.
fn build_token_objects_from_card<T: CardTransport>(
    card: &mut T,
    eu_tl_cas: &[OwnedCert],
) -> Result<TokenObjects, CkRv> {
    let (cert_der, directory_profile, token_serial) =
        match card.read_certificate(CertSlot::Authentication) {
            Ok(cert) => {
                let serial = token_info_serial(card.read_token_info().ok());
                (cert.as_bytes().to_vec(), None, serial)
            }
            Err(
                Pkcs15Error::Transport(_)
                | Pkcs15Error::Outcome(_)
                | Pkcs15Error::Status(
                    StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
                ),
            ) => return Err(CKR_DEVICE_ERROR),
            Err(_) => {
                let label = ApplicationLabel::try_from(ESTONIAN_EID_APPLICATION_LABEL)
                    .map_err(|_empty| CKR_DEVICE_ERROR)?;
                match card.discover_application_by_label(&label) {
                    Ok(aid) => {
                        let discovered = card
                            .discover_authentication_profile(&aid)
                            .map_err(|_disc_err| CKR_DEVICE_ERROR)?;
                        let pin1 = CardPinParameters::from_aod(
                            PinReferenceScheme::Estonian,
                            discovered.pin1(),
                        )
                        .map_err(|_param_err| CKR_DEVICE_ERROR)?;
                        if pin1.lengths().max() < crate::state::PIN1_MIN_DIGITS
                            || pin1.lengths().min() > crate::state::PIN1_MAX_DIGITS
                        {
                            return Err(CKR_DEVICE_ERROR);
                        }
                        let cert = card
                            .read_certificate_at(discovered.auth_cert_path())
                            .map_err(|_cert_err| CKR_DEVICE_ERROR)?;
                        let document_number = card.read_document_number().ok();
                        let serial = if let Some(number) = document_number {
                            Some(number.as_str().to_owned())
                        } else {
                            token_info_serial(
                                card.read_token_info_in_application(discovered.application_aid())
                                    .ok(),
                            )
                        };
                        let profile = DirectoryAuthProfile::new(
                            discovered.application_aid().clone(),
                            discovered.auth_key_reference(),
                            discovered.aod_path().clone(),
                            discovered.pin1_auth_id().clone(),
                            pin1,
                        );
                        (cert.as_bytes().to_vec(), Some(profile), serial)
                    }
                    Err(
                        Pkcs15Error::Transport(_)
                        | Pkcs15Error::Outcome(_)
                        | Pkcs15Error::Status(
                            StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
                        ),
                    ) => return Err(CKR_DEVICE_ERROR),
                    Err(_) => {
                        let cert = card
                            .read_certificate(CertSlot::AuthenticationAlt)
                            .map_err(|_read_err| CKR_DEVICE_ERROR)?;
                        let serial = token_info_serial(card.read_token_info().ok());
                        (cert.as_bytes().to_vec(), None, serial)
                    }
                }
            }
        };

    let mut objects = TokenObjects::from_cert_der(cert_der, KeyGate::Login)?;
    let is_directory = directory_profile.is_some();
    if let Some(profile) = directory_profile {
        objects.set_directory_profile(profile);
    }
    if let Some(serial) = token_serial {
        objects.token_serial = serial;
    }

    // Build the CA chain from EU Trusted List CA/QC anchors plus
    // optional in-memory on-card CA certificates (never written to
    // disk). Only CAs present in `eu_tl_cas` receive NSS delegator
    // trust; any on-card-only CA stays `MustVerifyTrust`.
    let eu_chain = ca_chain_for_leaf(&objects.auth_cert, eu_tl_cas);
    let selected_chain = if !is_directory {
        let on_card_cas: Vec<OwnedCert> = ON_CARD_CA_SLOTS
            .iter()
            .filter_map(|slot| read_optional_ca_cert(card, *slot))
            .filter(|cert| is_cert_valid(cert) && is_ca_cert(cert))
            .collect();
        let mut combined = Vec::with_capacity(eu_tl_cas.len().saturating_add(on_card_cas.len()));
        for ca in eu_tl_cas {
            if !combined
                .iter()
                .any(|existing: &OwnedCert| existing.as_der() == ca.as_der())
            {
                combined.push(ca.clone());
            }
        }
        for ca in on_card_cas {
            if !combined
                .iter()
                .any(|existing: &OwnedCert| existing.as_der() == ca.as_der())
            {
                combined.push(ca);
            }
        }
        ca_chain_for_leaf(&objects.auth_cert, &combined)
    } else {
        eu_chain
    };

    attach_ca_chain(&mut objects, selected_chain, eu_tl_cas);
    Ok(objects)
}

/// Re-read the card's live EF.AOD at `profile.aod_path()` inside the
/// current card transaction, validate the PIN1 record identified by
/// `profile.pin1_auth_id()`, confirm that its live parameters match the
/// discovered `profile.pin1()`, and select `profile.application_aid()`.
///
/// Fails closed with [`CKR_DEVICE_ERROR`] before any credential APDU is
/// sent if EF.AOD is unreadable, omits `padChar` when `needs-padding` is
/// set, or disagrees with the cached discovery profile.
fn confirm_live_directory_pin1<T: CardTransport>(
    card: &mut T,
    profile: &DirectoryAuthProfile,
) -> Result<CardPinParameters, CkRv> {
    if !profile.aod_path().is_absolute_from_mf() {
        card.select_application(profile.application_aid())
            .map_err(|_select_err| CKR_DEVICE_ERROR)?;
    }
    let aod = card
        .read_authentication_objects_at(profile.aod_path())
        .map_err(|_aod_err| CKR_DEVICE_ERROR)?;
    let pin_obj = aod
        .unique_by_auth_id(profile.pin1_auth_id())
        .ok_or(CKR_DEVICE_ERROR)?;
    if pin_obj.flags().unblocking_password() {
        return Err(CKR_DEVICE_ERROR);
    }
    let live = CardPinParameters::from_aod(profile.pin1().scheme(), pin_obj)
        .map_err(|_param_err| CKR_DEVICE_ERROR)?;
    if live != profile.pin1() {
        return Err(CKR_DEVICE_ERROR);
    }
    card.select_application(profile.application_aid())
        .map_err(|_select_err| CKR_DEVICE_ERROR)?;
    Ok(live)
}

/// Probe the live PIN1 retry state without consuming a retry.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling api module; plain pub would violate the public-surface typing grep"
)]
#[cfg(test)]
pub(super) fn card_pin1_status(kind: &SlotKind) -> Result<PinStatus, CkRv> {
    card_pin1_status_with_profile(kind, &CardSessionProfile::Fineid)
}

/// Probe the live PIN1 retry state under `profile`.
pub(super) fn card_pin1_status_with_profile(
    kind: &SlotKind,
    profile: &CardSessionProfile,
) -> Result<PinStatus, CkRv> {
    // A remote reader reports its own PIN1 state over an authenticated
    // pairing, and this computer has no card to ask. Reaching this arm
    // requires a host-admitted pairing, not a reader name.
    let Some(reader) = kind.local_reader() else {
        return Ok(PinStatus::Verified);
    };
    let backend = PcscBackend;
    let mut card = backend
        .open_session(reader, ReaderAccessCap::Read)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    match profile {
        CardSessionProfile::Fineid => {
            card.select_pkcs15_application()
                .map_err(|_select_err| CKR_DEVICE_ERROR)?;
            card.pin_status(PinSlot::Pin1)
                .map_err(|_status_err| CKR_DEVICE_ERROR)
        }
        CardSessionProfile::Directory(directory) => {
            let live = confirm_live_directory_pin1(&mut card, directory)?;
            card.pin_status_for_parameters(&live)
                .map_err(|_status_err| CKR_DEVICE_ERROR)
        }
    }
}

/// Run a signature on the card of a local reader.
///
/// Mirrors the proven FINEID chain: open the card, select the
/// PKCS#15 application, VERIFY PIN1 in that application context (the
/// card refuses VERIFY from MF context with `SW=6985`), then run the
/// pre-hashed PSO chain via [`sign_with_card`]. The whole sequence
/// runs inside one PC/SC transaction ([`PcscCard::pin_sequence`])
/// that ends with a card reset, so no other PC/SC client can slip a
/// command between the VERIFY and the signature or use the verified
/// state afterwards.
///
/// PIN1 is presented for every signature: the card drops its PIN1
/// verification after each signature with the authentication key
/// (FINEID S4-1 v4.2 section 8.1.7). The held PIN1 is checked out for
/// the card's token serial and the reader's card insertion and removal
/// count, under the retry state the card reports, all read in the same
/// card session, settled by the card's answer to the VERIFY
/// ([`crate::pin_cache::CheckedOutPin1::settle_verify`]), and an
/// accepted value settled again by what became of the card in the
/// signature ([`crate::pin_cache::AcceptedPin1::settle_operation`]).
/// The reader's card lane is held from before the checkout until the
/// value is settled.
///
/// # Errors
/// [`CKR_DATA_INVALID`] / [`CKR_DATA_LEN_RANGE`] on bad input, before
/// the card is opened; [`CKR_USER_NOT_LOGGED_IN`] when no usable PIN1
/// is held; [`CKR_PIN_INCORRECT`] / [`CKR_PIN_LOCKED`] on PIN failure;
/// [`CKR_DEVICE_ERROR`] on any other card / transport failure.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling api module; plain pub would violate the public-surface typing grep"
)]
#[cfg(test)]
pub(super) fn card_sign(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    mechanism: Mechanism,
    input: &[u8],
) -> Result<Vec<u8>, CkRv> {
    card_sign_with_profile(
        kind,
        pin_cache,
        mechanism,
        input,
        &CardSessionProfile::Fineid,
    )
}

/// Run a signature under `profile`.
pub(super) fn card_sign_with_profile(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    mechanism: Mechanism,
    input: &[u8],
    profile: &CardSessionProfile,
) -> Result<Vec<u8>, CkRv> {
    let request = CardSignInput::parse(mechanism, input)?;
    let backend = PcscBackend;
    // A remote slot has no local reader; its signatures go through
    // `remote_card_sign`.
    let Some(reader) = kind.local_reader() else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    // The lane keeps this process's other PIN-bearing operations on
    // this reader waiting until the held PIN1 is settled. The PIN is
    // already in the cache -- no prompt or non-card wait happens while
    // the card is open.
    let lane = card_lane(reader).inspect_err(|_lane_err| clear_positive(pin_cache))?;
    let _turn = lane
        .lock()
        .inspect_err(|_poisoned| clear_positive(pin_cache))
        .map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    let Ok(card) = backend.open_session(reader, ReaderAccessCap::PinSequence) else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    card.pin_sequence(|mut card| {
        run_card_sign_with_profile(
            &mut card,
            || {
                backend
                    .card_events(reader)
                    .map_err(|_status_err| CKR_DEVICE_ERROR)
            },
            pin_cache,
            profile,
            request,
        )
    })
    .inspect_err(|_transaction_err| clear_positive(pin_cache))
    .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
}

#[cfg(test)]
fn run_card_sign<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    request: CardSignInput,
) -> Result<Vec<u8>, CkRv>
where
    T: CardTransport,
    T::Error: refineid_apdu::TransportErrorExt,
    F: FnOnce() -> Result<u32, CkRv>,
{
    run_card_sign_with_profile(
        card,
        read_card_events,
        pin_cache,
        &CardSessionProfile::Fineid,
        request,
    )
}

fn run_card_sign_with_profile<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    profile: &CardSessionProfile,
    request: CardSignInput,
) -> Result<Vec<u8>, CkRv>
where
    T: CardTransport,
    T::Error: refineid_apdu::TransportErrorExt,
    F: FnOnce() -> Result<u32, CkRv>,
{
    let (live_directory, resolved_scheme, pin1_status) = match profile {
        CardSessionProfile::Fineid => {
            if card.select_pkcs15_application().is_err() {
                clear_positive(pin_cache);
                return Err(CKR_DEVICE_ERROR);
            }
            let (scheme, status) = match card.pin1_status_and_scheme() {
                Ok(resolved) => resolved,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (None, scheme, status)
        }
        CardSessionProfile::Directory(directory) => {
            let live = match confirm_live_directory_pin1(card, directory) {
                Ok(live) => live,
                Err(error) => {
                    clear_positive(pin_cache);
                    return Err(error);
                }
            };
            let status = match card.pin_status_for_parameters(&live) {
                Ok(status) => status,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (Some((directory, live)), live.scheme(), status)
        }
    };
    if !pin1_status_permits_reusable_cache(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
    }
    if let Err(error) = pin1_verify_guard(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
        return Err(error);
    }
    let serial = match live_token_serial_in_application(
        card,
        live_directory.map(|(dir, _)| dir.application_aid()),
        resolved_scheme,
    ) {
        Ok(serial) => serial,
        Err(error) => {
            clear_positive(pin_cache);
            return Err(error);
        }
    };
    // The count is read while the transaction holds the card: a
    // card that leaves now ends this handle, so an unmoved count
    // proves no card left the reader since the card accepted the
    // held value.
    let Ok(card_events) = read_card_events() else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    // A blocked PIN 1 is the card's to answer, but a held value is
    // never handed out for one; the lock is reported as the reason.
    let no_pin_to_present = match pin1_status {
        PinStatus::Locked => CKR_PIN_LOCKED,
        PinStatus::Verified | PinStatus::Remaining(_) | PinStatus::NoInfo | PinStatus::Other(_) => {
            CKR_USER_NOT_LOGGED_IN
        }
    };
    let checkout = {
        let mut cache = pin_cache.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
        match live_directory {
            Some((_, live)) => {
                cache.checkout_pin1_with_parameters(&serial, card_events, live, pin1_status)
            }
            None => cache.checkout_pin1(&serial, card_events, resolved_scheme, pin1_status),
        }
    }
    .ok_or(no_pin_to_present)?;
    let secret =
        refineid_auth::UnvalidatedSecret::from_owned_bytes(checkout.pin().as_bytes().to_vec());
    let Ok(pin1) = refineid_auth::Pin1::reconstruct(secret) else {
        return Err(CKR_DEVICE_ERROR);
    };
    let answer = match live_directory {
        Some((_, live)) => card.verify_pin1_with_parameters(&live, pin1),
        None => card.verify_pin1_with_scheme(resolved_scheme, pin1),
    };
    let accepted = checkout.settle_verify(
        &mut pin_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        &answer,
    );
    let accepted = match (answer, accepted) {
        (Ok(VerifyOutcome::Ok), Some(accepted)) => accepted,
        (Ok(VerifyOutcome::WrongPin { .. }), _) => return Err(CKR_PIN_INCORRECT),
        (Ok(VerifyOutcome::Locked), _) => return Err(CKR_PIN_LOCKED),
        (Err(AuthError::RetryFloor(refusal)), _) => return Err(retry_floor_rv(refusal)),
        _ => return Err(CKR_DEVICE_ERROR),
    };
    let signed = sign_with_card(
        card,
        refineid_sign::SignScheme::from(resolved_scheme),
        live_directory.map(|(dir, _)| dir.auth_key_reference()),
        request,
    );
    accepted.settle_operation(
        &mut pin_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        signed.as_ref().err(),
    );
    signed.map_err(|_card_err| CKR_DEVICE_ERROR)
}

/// The card lane of each local reader this process has signed or
/// logged in on, by reader name.
pub(crate) static CARD_LANES: Mutex<BTreeMap<String, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());

/// Drop all per-reader card lane locks after `fork(2)`.
pub(crate) fn clear_card_lanes() {
    CARD_LANES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

/// The card lane of `reader`: held by one PIN-bearing card operation at
/// a time, from before its PIN1 is checked out or verified until the
/// PIN1 is settled, so a concurrent operation on the same card waits
/// instead of finding the PIN1 out or interleaving its commands.
fn card_lane(reader: &ReaderId) -> Result<Arc<Mutex<()>>, CkRv> {
    let mut lanes = CARD_LANES.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    Ok(Arc::clone(
        lanes.entry(reader.as_str().to_owned()).or_default(),
    ))
}

/// Ask the paired phone of `pair_id` for the signature of `input`
/// under `mechanism`.
///
/// The request is built once at this border: for `CKM_RSA_PKCS` the
/// caller's `DigestInfo` names the hash and carries the digest; for
/// `CKM_ECDSA` the mechanism names no hash, so the request carries the
/// raw digest and its byte length as a length alone, with nothing about
/// the key or curve. The phone verifies PIN 1 on the device, so no
/// credential leaves this computer. One call per `C_Sign`; an answer
/// that misses [`REMOTE_SIGN_DEADLINE`], a signature of the wrong
/// length, or an unclassifiable outcome is reported and never retried.
///
/// # Errors
/// [`CKR_DATA_INVALID`] / [`CKR_DATA_LEN_RANGE`] on bad input, the
/// [`RemoteSignError::ck_rv`] of the source's answer, or
/// [`CKR_DEVICE_ERROR`] when the signature is not the length the
/// key produces.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling api module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn remote_card_sign(
    source: &dyn RemoteTokenSource,
    pair_id: &RemoteSlotId,
    key: RemoteKey,
    context: &DisplayText,
    mechanism: Mechanism,
    input: &[u8],
) -> Result<Vec<u8>, CkRv> {
    let request = remote_signature_request(key, mechanism, input)?;
    let started = Instant::now();
    let signature = source
        .sign(pair_id, &request, context, REMOTE_SIGN_DEADLINE)
        .map_err(RemoteSignError::ck_rv)?;
    if started.elapsed() > REMOTE_SIGN_DEADLINE {
        crate::diag::diag!("remote_card_sign: the answer missed the deadline");
        return Err(RemoteSignError::Expired.ck_rv());
    }
    if signature.len() != key.signature_len() {
        crate::diag::diag!("remote_card_sign: signature length is not the key's");
        return Err(CKR_DEVICE_ERROR);
    }
    Ok(signature)
}

/// Build the typed request a phone signs, from the caller's PKCS#11
/// input shape.
///
/// # Errors
/// [`CKR_DATA_INVALID`] on a malformed or degenerate digest,
/// [`CKR_DATA_LEN_RANGE`] on an ECDSA digest of no SHA-2 length,
/// [`CKR_MECHANISM_INVALID`] when the mechanism does not fit the key.
fn remote_signature_request(
    key: RemoteKey,
    mechanism: Mechanism,
    input: &[u8],
) -> Result<SignatureRequest, CkRv> {
    let request = match (key, mechanism) {
        (RemoteKey::Rsa3072, Mechanism::RsaPkcs) => {
            let (hash, digest) = parse_digest_info(input)?;
            let hash = match hash {
                DigestInfoHash::Sha256 => DigestHash::Sha256,
                DigestInfoHash::Sha384 => DigestHash::Sha384,
                DigestInfoHash::Sha512 => DigestHash::Sha512,
            };
            SignatureRequest::rsa_pkcs1(hash, digest.to_vec())
        }
        (RemoteKey::EcdsaP384, Mechanism::Ecdsa) => {
            match input.len() {
                SHA256_LEN | SHA384_LEN | SHA512_LEN => {}
                _ => return Err(CKR_DATA_LEN_RANGE),
            }
            reject_degenerate_digest(input)?;
            SignatureRequest::ecdsa_raw(input.to_vec())
        }
        (RemoteKey::Rsa3072, Mechanism::Ecdsa) | (RemoteKey::EcdsaP384, Mechanism::RsaPkcs) => {
            return Err(CKR_MECHANISM_INVALID);
        }
    };
    request.map_err(|error| match error {
        RemoteOperationError::UnsupportedScheme => CKR_MECHANISM_INVALID,
        RemoteOperationError::DigestLength { .. }
        | RemoteOperationError::UnsupportedDigestLength { .. } => CKR_DATA_LEN_RANGE,
        RemoteOperationError::UnknownName
        | RemoteOperationError::EmptyDisplayText
        | RemoteOperationError::DisplayTextTooLong
        | RemoteOperationError::InvalidDisplayText => CKR_DEVICE_ERROR,
    })
}

/// The key a remote token serves: one of the two authentication key
/// profiles a FINEID card carries, decided from the certificate's
/// public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteKey {
    /// RSA-3072 (FINEID S4-1 v3.1).
    Rsa3072,
    /// ECDSA over P-384 (FINEID S4-1 v4.0).
    EcdsaP384,
}

impl RemoteKey {
    /// The length of every signature the key produces: the PKCS#1
    /// block for RSA, the fixed-width `r || s` for ECDSA.
    #[must_use]
    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Self::Rsa3072 => RSA3072_SIGNATURE_BYTES,
            Self::EcdsaP384 => ECDSA_P384_SIGNATURE_BYTES,
        }
    }
}

/// Token objects for a phone-served card, from the certificate the
/// source checked on its session; the serial names the pairing, the
/// persisted CA certificates complete the chain, and the phone gates
/// the key ([`KeyGate::Device`]).
///
/// # Errors
/// [`CKR_DEVICE_ERROR`] if the certificate does not parse or carries
/// a key outside the two FINEID authentication profiles.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling state module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn remote_token_objects(
    pair_id: &RemoteSlotId,
    certificate: &SessionCertificate,
) -> Result<TokenObjects, CkRv> {
    let eu_tl_cas = load_eu_trusted_list_cas();
    remote_token_objects_with_eu_cas(pair_id, certificate, &eu_tl_cas)
}

fn remote_token_objects_with_eu_cas(
    pair_id: &RemoteSlotId,
    certificate: &SessionCertificate,
    eu_tl_cas: &[OwnedCert],
) -> Result<TokenObjects, CkRv> {
    let mut objects = TokenObjects::from_cert_der(certificate.as_der().to_vec(), KeyGate::Device)?;
    objects.remote_key()?;
    objects.set_token_serial(pair_id.token_serial());
    let chain = ca_chain_for_leaf(&objects.auth_cert, eu_tl_cas);
    attach_ca_chain(&mut objects, chain, eu_tl_cas);
    Ok(objects)
}

/// Verify a `C_Login` PIN on the live card and hold it once the card
/// accepts it ([`PinSafetyCache::store_pin1`]): an accepted VERIFY
/// restores PIN1's retry counter to its five-try limit (FINEID S1 v4.2
/// section 3.5), while the retry floor refuses one try left or
/// an unreadable counter before any VERIFY is sent.
///
/// The held value is bound to the card's token serial and the reader's
/// card insertion and removal count, both read in the same card session
/// before the VERIFY; a failed pre-VERIFY read destroys any held PIN1
/// and refuses the login before any credential command is sent.
///
/// The VERIFY runs inside one PC/SC transaction that ends with a card
/// reset ([`PcscCard::pin_sequence`]): the login proves the PIN to this
/// module and leaves no verified state on the card for another PC/SC
/// client to use. Each signature presents PIN1 again.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling api module; plain pub would violate the public-surface typing grep"
)]
#[cfg(test)]
pub(super) fn card_login(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
) -> Result<(), CkRv> {
    card_login_with_profile(kind, pin_cache, pin1, &CardSessionProfile::Fineid)
}

/// Log in under `profile`.
pub(super) fn card_login_with_profile(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    // Protected authentication path: the paired device verifies PIN1 in
    // its own protected storage, so there is no secret for this
    // computer to accept or check. Reaching this arm requires a
    // host-admitted pairing, not a reader name.
    if kind.is_remote() {
        return Ok(());
    }
    let backend = PcscBackend;
    let Some(reader) = kind.local_reader() else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    // The reader to open is this one; a remote slot has no local
    // reader and never reaches here. The lane keeps this process's
    // other PIN-bearing operations on this reader waiting until the
    // VERIFY is settled; the PIN arrived with the call, so nothing
    // non-card happens while the card is open.
    let lane = card_lane(reader).inspect_err(|_lane_err| clear_positive(pin_cache))?;
    let _turn = lane
        .lock()
        .inspect_err(|_poisoned| clear_positive(pin_cache))
        .map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    let Ok(card) = backend.open_session(reader, ReaderAccessCap::PinSequence) else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    card.pin_sequence(|mut card| {
        run_card_login_with_profile(
            &mut card,
            || {
                backend
                    .card_events(reader)
                    .map_err(|_status_err| CKR_DEVICE_ERROR)
            },
            pin_cache,
            pin1,
            profile,
        )
    })
    .inspect_err(|_transaction_err| clear_positive(pin_cache))
    .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
}

/// Run the card-session steps of [`card_login`] against `card` and
/// `read_card_events`, destroying any held PIN1 when a pre-VERIFY read,
/// the retry floor, or the VERIFY itself fails.
#[cfg(test)]
fn run_card_login<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
) -> Result<(), CkRv>
where
    T: CardTransport,
    F: FnOnce() -> Result<u32, CkRv>,
{
    run_card_login_with_profile(
        card,
        read_card_events,
        pin_cache,
        pin1,
        &CardSessionProfile::Fineid,
    )
}

fn run_card_login_with_profile<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv>
where
    T: CardTransport,
    F: FnOnce() -> Result<u32, CkRv>,
{
    let (live_directory, resolved_scheme, pin1_status) = match profile {
        CardSessionProfile::Fineid => {
            if card.select_pkcs15_application().is_err() {
                clear_positive(pin_cache);
                return Err(CKR_DEVICE_ERROR);
            }
            let (scheme, status) = match card.pin1_status_and_scheme() {
                Ok(resolved) => resolved,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (None, scheme, status)
        }
        CardSessionProfile::Directory(directory) => {
            let live = match confirm_live_directory_pin1(card, directory) {
                Ok(live) => live,
                Err(error) => {
                    clear_positive(pin_cache);
                    return Err(error);
                }
            };
            let status = match card.pin_status_for_parameters(&live) {
                Ok(status) => status,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (Some((directory, live)), live.scheme(), status)
        }
    };
    if !pin1_status_permits_reusable_cache(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
    }
    if let Err(error) = pin1_verify_guard(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
        return Err(error);
    }
    let serial = match live_token_serial_in_application(
        card,
        live_directory.map(|(dir, _)| dir.application_aid()),
        resolved_scheme,
    ) {
        Ok(serial) => serial,
        Err(error) => {
            clear_positive(pin_cache);
            return Err(error);
        }
    };
    let card_events = match read_card_events() {
        Ok(events) => events,
        Err(error) => {
            clear_positive(pin_cache);
            return Err(error);
        }
    };
    // The cache mutex is bookkeeping and is never held across a card
    // exchange: rejection memory is consulted and released before
    // the VERIFY, and the answer is settled under a second lock. The
    // reader's lane, held by `card_login`, serialises PIN-bearing
    // operations.
    {
        let mut cache = pin_cache.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
        if cache.is_rejected(&serial, &pin1) {
            cache.clear_positive();
            return Err(CKR_PIN_INCORRECT);
        }
    }
    let secret = refineid_auth::UnvalidatedSecret::from_owned_bytes(pin1.as_bytes().to_vec());
    let Ok(pin1_val) = refineid_auth::Pin1::reconstruct(secret) else {
        clear_positive(pin_cache);
        return Err(CKR_PIN_INCORRECT);
    };
    if let Some((_, live)) = live_directory
        && live
            .check_length(CredentialRole::Pin1, pin1_val.digit_count())
            .is_err()
    {
        clear_positive(pin_cache);
        return Err(CKR_PIN_LEN_RANGE);
    }
    let outcome = match live_directory {
        Some((_, live)) => card.verify_pin1_with_parameters(&live, pin1_val),
        None => card.verify_pin1_with_scheme(resolved_scheme, pin1_val),
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(AuthError::RetryFloor(refusal)) => {
            clear_positive(pin_cache);
            return Err(retry_floor_rv(refusal));
        }
        Err(AuthError::PinLength(_)) => {
            clear_positive(pin_cache);
            return Err(CKR_PIN_LEN_RANGE);
        }
        Err(AuthError::Pin2ChangeRequired) => {
            clear_positive(pin_cache);
            return Err(CKR_PIN_EXPIRED);
        }
        Err(
            AuthError::Transport(_)
            | AuthError::Outcome(_)
            | AuthError::Command(_)
            | AuthError::UnsupportedSlot { .. }
            | AuthError::PinNotAwaitingActivation(_),
        ) => {
            clear_positive(pin_cache);
            return Err(CKR_DEVICE_ERROR);
        }
    };
    let mut cache = pin_cache.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    match live_directory {
        Some((_, live)) => {
            settle_directory_login(&mut cache, serial, card_events, live, pin1, outcome)
        }
        None => settle_login(
            &mut cache,
            serial,
            card_events,
            resolved_scheme,
            pin1,
            outcome,
        ),
    }
}

/// Settle a `C_Login` VERIFY by the card's answer: hold an accepted
/// value under `scheme` (whose counter the card has restored to its
/// profile's retry limit); remember a refused value as rejected;
/// clear any held value for a blocked PIN or any other status word.
fn settle_login(
    cache: &mut PinSafetyCache,
    serial: ChipSerial,
    card_events: u32,
    scheme: PinReferenceScheme,
    pin1: PinBytes,
    outcome: VerifyOutcome,
) -> Result<(), CkRv> {
    match outcome {
        VerifyOutcome::Ok => cache
            .store_pin1(serial, card_events, scheme, pin1)
            .inspect_err(|_rejected| cache.clear_positive())
            .map_err(|_rejected| CKR_PIN_INCORRECT),
        VerifyOutcome::WrongPin { .. } => {
            cache.record_rejected(&serial, &pin1);
            Err(CKR_PIN_INCORRECT)
        }
        VerifyOutcome::Locked => {
            cache.clear_positive();
            Err(CKR_PIN_LOCKED)
        }
        VerifyOutcome::Other(_sw) => {
            cache.clear_positive();
            Err(CKR_DEVICE_ERROR)
        }
    }
}

/// Settle a `C_Login` VERIFY for an ISO/IEC 7816-15 directory-discovered
/// card, binding the held PIN1 to the exact live [`CardPinParameters`].
fn settle_directory_login(
    cache: &mut PinSafetyCache,
    serial: ChipSerial,
    card_events: u32,
    parameters: CardPinParameters,
    pin1: PinBytes,
    outcome: VerifyOutcome,
) -> Result<(), CkRv> {
    match outcome {
        VerifyOutcome::Ok => cache
            .store_pin1_with_parameters(serial, card_events, parameters, pin1)
            .inspect_err(|_rejected| cache.clear_positive())
            .map_err(|_rejected| CKR_PIN_INCORRECT),
        VerifyOutcome::WrongPin { .. } => {
            cache.record_rejected(&serial, &pin1);
            Err(CKR_PIN_INCORRECT)
        }
        VerifyOutcome::Locked => {
            cache.clear_positive();
            Err(CKR_PIN_LOCKED)
        }
        VerifyOutcome::Other(_sw) => {
            cache.clear_positive();
            Err(CKR_DEVICE_ERROR)
        }
    }
}

/// Apply the shared retry floor to the PIN 1 status login and signing
/// read for the cache's sake, so a refusal is reported before the held
/// or typed value is consulted. The VERIFY applies the same rule itself
/// on its own probe; this is the same answer earlier, not a second
/// rule. A PIN 1 at one try left answers as locked, since this
/// module never spends the last attempt (on a three-try Estonian eID
/// card, two wrong entries drop the counter to one and hit this floor on
/// the next login, intentionally surfacing `CKR_PIN_LOCKED` rather than
/// risking lockout); a counter above the profile's limit or unreadable is
/// a device error. At no tries left or blocked the VERIFY goes to the
/// card, whose answer is reported.
const fn pin1_verify_guard(status: PinStatus, scheme: PinReferenceScheme) -> Result<(), CkRv> {
    match check_retry_floor_with_scheme(FlooredCredential::Pin1, status, scheme) {
        Ok(()) => Ok(()),
        Err(refusal) => Err(retry_floor_rv(refusal)),
    }
}

/// The return value a retry-floor refusal answers: `CKR_PIN_LOCKED` at
/// one try left, `CKR_DEVICE_ERROR` at a counter the card did
/// not report.
const fn retry_floor_rv(refusal: RetryFloorRefusal) -> CkRv {
    match refusal {
        RetryFloorRefusal::TriesBelowFloor { .. } => CKR_PIN_LOCKED,
        RetryFloorRefusal::CounterUnreadable { .. } => CKR_DEVICE_ERROR,
    }
}

/// Read the live card's binding serial for [`PinSafetyCache`].
///
/// Prefers EF.TokenInfo under `aid` (or the standard PKCS#15 AID when
/// `aid` is `None`). If an Estonian card lacks a usable EF.TokenInfo
/// serial (non-transport, non-security-status failure), falls back to
/// its printed document number (matching [`build_token_objects`]) and
/// immediately re-selects `aid` (or the PKCS#15 application) because
/// `read_document_number` traverses from the MF.
fn live_token_serial_in_application<T: CardTransport>(
    card: &mut T,
    aid: Option<&Aid>,
    scheme: PinReferenceScheme,
) -> Result<ChipSerial, CkRv> {
    let token_info = match aid {
        Some(aid) => card.read_token_info_in_application(aid),
        None => card.read_token_info(),
    };
    match token_info {
        Ok(info) => {
            if let Some(serial) = info
                .serial_number_hex()
                .cloned()
                .map(render_chip_serial)
                .filter(|serial| !serial.as_str().is_empty())
            {
                return Ok(serial);
            }
        }
        Err(
            Pkcs15Error::Transport(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Status(
                StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
            ),
        ) => {
            return Err(CKR_DEVICE_ERROR);
        }
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => {}
    }
    if scheme == PinReferenceScheme::Estonian {
        let number = card
            .read_document_number()
            .map_err(|_read_err| CKR_DEVICE_ERROR)?;
        match aid {
            Some(aid) => card.select_application(aid),
            None => card.select_pkcs15_application(),
        }
        .map_err(|_select_err| CKR_DEVICE_ERROR)?;
        let serial = ChipSerial::new(number.as_str().to_owned());
        if !serial.as_str().is_empty() {
            return Ok(serial);
        }
    }
    Err(CKR_DEVICE_ERROR)
}

fn clear_positive(pin_cache: &Arc<Mutex<PinSafetyCache>>) {
    pin_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear_positive();
}

/// Change PIN1 on the card at `reader` under `profile`.
///
/// Only compiled into the `pin-change` build; the default
/// (login-only) beta stubs `C_SetPIN`, so this has no caller there.
///
/// # Errors
/// [`CKR_PIN_INCORRECT`] when the current PIN is wrong,
/// [`CKR_PIN_LOCKED`] when the slot is blocked or the retry floor
/// refuses the change at one try left,
/// [`CKR_PIN_LEN_RANGE`] when the new PIN's length is outside the
/// card's accepted bounds,
/// [`CKR_DEVICE_ERROR`] on any card / transport failure, an unreadable
/// counter, or a directory EF.AOD confirmation failure.
#[cfg(feature = "pin-change")]
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is called from sibling api module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn card_change_pin1_with_profile(
    reader: &ReaderId,
    current_pin1: PinBytes,
    new_pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    let lane = card_lane(reader)?;
    let _lane_guard = lane.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    let backend = PcscBackend;
    // SELECT -> probe -> length read -> CHANGE REFERENCE DATA is one
    // held transaction, ended with a card reset; both PINs arrived
    // with the call.
    let card = backend
        .open_session(reader, ReaderAccessCap::PinSequence)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    card.pin_sequence(|mut card| {
        run_card_change_pin1_with_profile(&mut card, current_pin1, new_pin1, profile)
    })
    .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
}

#[cfg(feature = "pin-change")]
fn run_card_change_pin1_with_profile<T: CardTransport>(
    card: &mut T,
    current_pin1: PinBytes,
    new_pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    let curr_secret =
        refineid_auth::UnvalidatedSecret::from_owned_bytes(current_pin1.as_bytes().to_vec());
    let Ok(curr_pin) = refineid_auth::Pin1::reconstruct(curr_secret) else {
        return Err(CKR_PIN_INCORRECT);
    };
    let new_secret =
        refineid_auth::UnvalidatedSecret::from_owned_bytes(new_pin1.as_bytes().to_vec());
    let Ok(new_pin) = refineid_auth::Pin1::reconstruct(new_secret) else {
        return Err(CKR_PIN_LEN_RANGE);
    };
    let outcome = match profile {
        CardSessionProfile::Fineid => {
            card.select_pkcs15_application()
                .map_err(|_select_err| CKR_DEVICE_ERROR)?;
            // The empty-body VERIFY probe consumes no retry and resolves the
            // numbering the length read and the change address. The change
            // itself probes PIN 1's counter again and applies the retry
            // floor before CHANGE REFERENCE DATA.
            let scheme = card
                .resolve_pin_reference_scheme()
                .map_err(|_probe_err| CKR_DEVICE_ERROR)?;
            // Reads only; no retry counter is touched.
            let lengths = card
                .read_card_pin_lengths_with_scheme(scheme)
                .map_err(|_lengths_err| CKR_DEVICE_ERROR)?;
            // A current PIN of a length the card does not accept cannot be
            // the card's PIN1, so it is refused as incorrect, as above;
            // the length refusal left for `change_pin1` is the new PIN's.
            if lengths.check_pin1(&curr_pin).is_err() {
                return Err(CKR_PIN_INCORRECT);
            }
            card.change_pin1(&lengths, curr_pin, new_pin)
        }
        CardSessionProfile::Directory(directory) => {
            let live = confirm_live_directory_pin1(card, directory)?;
            if live
                .check_length(CredentialRole::Pin1, curr_pin.digit_count())
                .is_err()
            {
                return Err(CKR_PIN_INCORRECT);
            }
            if live
                .check_length(CredentialRole::Pin1, new_pin.digit_count())
                .is_err()
            {
                return Err(CKR_PIN_LEN_RANGE);
            }
            card.change_pin1_with_parameters(&live, curr_pin, new_pin)
        }
    }
    .map_err(|change_err| match change_err {
        AuthError::PinLength(_) => CKR_PIN_LEN_RANGE,
        AuthError::RetryFloor(refusal) => retry_floor_rv(refusal),
        AuthError::Pin2ChangeRequired => CKR_PIN_EXPIRED,
        AuthError::Transport(_)
        | AuthError::Outcome(_)
        | AuthError::Command(_)
        | AuthError::UnsupportedSlot { .. }
        | AuthError::PinNotAwaitingActivation(_) => CKR_DEVICE_ERROR,
    })?;
    match outcome {
        refineid_auth::ManageOutcome::Ok => Ok(()),
        refineid_auth::ManageOutcome::WrongCredential { .. } => Err(CKR_PIN_INCORRECT),
        refineid_auth::ManageOutcome::Locked => Err(CKR_PIN_LOCKED),
        refineid_auth::ManageOutcome::Other(_sw) => Err(CKR_DEVICE_ERROR),
    }
}

#[cfg(test)]
mod personal_code_tests;

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests assert on fixed offsets of compile-time-known byte fixtures; production code stays panic-free."
)]
mod tests;
