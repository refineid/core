//! RFC 3161 timestamps: turning a claimed time into an attested one.
//!
//! A signature carries the time its maker says it was made. Nothing in
//! the card, the certificate or the signature proves that claim -- the
//! clock it came from is the signer's, and a signer who can set their
//! own clock can date a signature whenever they like.
//!
//! A timestamp replaces the claim with someone else's assertion. A
//! Time Stamp Authority signs "this digest existed at this time", and
//! because the digest is over the signature, the signature must have
//! existed by then. That is what raises a baseline signature from level
//! B to level T.
//!
//! # Why it matters after the certificate expires
//!
//! Without a timestamp a signature is only checkable while the signing
//! certificate is valid. Afterwards a verifier cannot tell a signature
//! made in good time from one made after the key was revoked, and has
//! to treat both the same. With one, the verifier has a trusted time to
//! evaluate the certificate against, and the signature keeps its
//! meaning past the certificate's expiry.
//!
//! # What is checked, and what is not
//!
//! [`verified_token`] (and the [`token`] wrapper over it) checks
//! that the token answers *this* request: that its
//! `messageImprint` is the digest that was sent, and that the nonce
//! comes back unchanged. [`verify_token`] checks a token found in a
//! document, whose own `TSTInfo` names the imprint algorithm. Both
//! verify the token's CMS signature
//! with the one embedded TSA certificate selected by CMS
//! `SignerIdentifier` and the signed ESS certificate hash. The
//! certificate must be an end entity whose sole critical Extended Key
//! Usage is `id-kp-timeStamping`, with compatible Key Usage, and it must
//! be valid at the token's `genTime`. Transport security remains useful
//! defence in depth, but none of these checks relies on it.
//!
//! What is not checked in this core parser is the dynamic trust path:
//! whether the authenticated TSA certificate chains to an anchor the
//! caller trusts for timestamping. [`verified_token`] returns the
//! signer certificate and `genTime` so the client can apply its own
//! authority trust decision without weakening the cryptographic checks
//! performed here.
//!
//! # Conformance
//!
//! - RFC 3161: `TimeStampReq`, `TimeStampResp`, `PKIStatusInfo`.
//! - `ETSI EN 319 122-1` / `EN 319 142-1`: the token travels as the
//!   unsigned attribute `id-aa-signatureTimeStampToken`, over the
//!   signature value.

use crate::ber::{
    BerTag, BerTlv, BerTlvAny, BerTlvIter, BitString, Boolean, Integer, OctetString, Oid as BerOid,
    Sequence, Utf8String, tlv,
};
use crate::cades::DigestAlgorithm;
use crate::cms::{CmsAttribute, RevocationInfoChoice, SignedData, SignerIdentifier};
use crate::validation::ValidationMaterial;
use refineid_cms::oid::{Oid, known};
use refineid_cms::x509::{Certificate, DateTime, Name, OwnedCert};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha384, Sha512};
use spki::der::Decode as _;
use spki::der::asn1::GeneralizedTime;

/// Universal SEQUENCE (`0x30`).
const TAG_SEQUENCE: u8 = 0x30;

/// Universal INTEGER (`0x02`).
const TAG_INTEGER: u8 = 0x02;

/// Universal OCTET STRING (`0x04`).
const TAG_OCTET_STRING: u8 = 0x04;

/// Universal BOOLEAN (`0x01`).
const TAG_BOOLEAN: u8 = 0x01;

/// Universal `GeneralizedTime` (`0x18`).
const TAG_GENERALIZED_TIME: u8 = 0x18;

/// Context-specific constructed tag zero.
const TAG_CONTEXT_0_CONSTRUCTED: u16 = 0xA0;

/// Context-specific constructed tag one.
const TAG_CONTEXT_1_CONSTRUCTED: u16 = 0xA1;

/// `GeneralName.directoryName [4]`.
const TAG_DIRECTORY_NAME: u16 = 0xA4;

/// `GeneralName.rfc822Name [1]`.
const TAG_RFC822_NAME: u16 = 0x81;

/// `Accuracy.millis [0] IMPLICIT INTEGER`.
const TAG_ACCURACY_MILLIS: u16 = 0x80;

/// `Accuracy.micros [1] IMPLICIT INTEGER`.
const TAG_ACCURACY_MICROS: u16 = 0x81;

/// Universal NULL.
const TAG_NULL: u16 = 0x05;

/// `TimeStampReq` version 1, the only version RFC 3161 defines.
const VERSION_V1: u8 = 0x01;

/// DER TRUE. X.690 sec.11.1 allows exactly this encoding.
const DER_TRUE: u8 = 0xFF;

/// BER FALSE value.
const BER_FALSE: u8 = 0x00;

/// `PKIStatus` granted (RFC 3161 sec.2.4.2).
const STATUS_GRANTED: u64 = 0;

/// `PKIStatus` granted with modifications. The token is still usable;
/// the TSA is saying it did not honour every field of the request.
const STATUS_GRANTED_WITH_MODS: u64 = 1;

/// What can go wrong between asking for a timestamp and having one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampError {
    /// The response is not a well-formed `TimeStampResp`.
    Malformed(&'static str),
    /// The TSA refused. Carries the `PKIStatus` it returned.
    Rejected {
        /// `PKIStatus` from RFC 3161 sec.2.4.2: 2 rejection,
        /// 3 waiting, 4 revocation warning, 5 revocationNotification.
        status: u64,
    },
    /// The status said granted but no token came with it.
    NoToken,
    /// The token attests a digest other than the one requested. Over
    /// plain HTTP, this is what a substituted answer looks like.
    ImprintMismatch,
    /// The nonce did not come back, or came back changed: the answer
    /// belongs to some other request.
    NonceMismatch,
    /// The token's CMS signature did not verify under any embedded
    /// certificate.
    TokenSignatureInvalid,
    /// No embedded certificate matched the CMS `SignerIdentifier`.
    NoMatchingTsaCertificate,
    /// More than one distinct embedded certificate matched the CMS
    /// `SignerIdentifier`.
    AmbiguousTsaCertificate,
    /// The signed ESS certificate-binding attribute was absent,
    /// ambiguous, malformed, or did not identify the selected signer.
    SigningCertificateAttributeInvalid,
    /// `TSTInfo.tsa`, when present, did not exactly identify the CMS signer.
    TsaNameMismatch,
    /// The token did not carry an embedded TSA certificate that is valid
    /// for timestamp signing at `genTime`.
    NoUsableTsaCertificate,
}

impl core::fmt::Display for TimestampError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Malformed(what) => write!(f, "malformed timestamp response: {what}"),
            Self::Rejected { status } => {
                write!(f, "the timestamp authority refused (PKIStatus {status})")
            }
            Self::NoToken => f.write_str("the timestamp authority granted but sent no token"),
            Self::ImprintMismatch => {
                f.write_str("the token attests a digest other than the one requested")
            }
            Self::NonceMismatch => f.write_str("the token does not echo the nonce sent"),
            Self::TokenSignatureInvalid => f.write_str("the token's CMS signature does not verify"),
            Self::NoMatchingTsaCertificate => {
                f.write_str("the token has no certificate matching its signer identifier")
            }
            Self::AmbiguousTsaCertificate => {
                f.write_str("the token has multiple certificates matching its signer identifier")
            }
            Self::SigningCertificateAttributeInvalid => f.write_str(
                "the token's signed ESS certificate binding is absent, malformed, or mismatched",
            ),
            Self::TsaNameMismatch => {
                f.write_str("the token's TSTInfo tsa name does not identify its signer")
            }
            Self::NoUsableTsaCertificate => {
                f.write_str("the token has no embedded TSA certificate valid for timestamp signing")
            }
        }
    }
}

impl core::error::Error for TimestampError {}

/// A cryptographically verified RFC 3161 token and its authenticated
/// signer metadata.
///
/// The CMS signature, signer identifier, ESS certificate binding, TSA
/// certificate profile, and certificate validity at `generated_at` have
/// all been checked. This does not prove that the signer chains to a
/// caller-approved trust anchor or is authorised by a trusted list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTimestampToken {
    /// Original `TimeStampToken` CMS `ContentInfo` DER, in transit to
    /// the unsigned attribute it is embedded as.
    token: Vec<u8>,
    /// The certificate that authenticated the token.
    signer_certificate: OwnedCert,
    /// Every distinct, parseable X.509 certificate embedded in the CMS
    /// `SignedData`, in encoded order. This includes the signer certificate;
    /// byte-identical duplicates are removed. Trust-path validation remains
    /// the caller's responsibility.
    embedded_certificates: Vec<OwnedCert>,
    /// The CRLs and `id-ri-ocsp-response` entries of the token's
    /// `SignedData.crls`, for the caller's path judgement.
    embedded_revocation: ValidationMaterial,
    /// Authenticated `TSTInfo.genTime`.
    generated_at: DateTime,
}

impl VerifiedTimestampToken {
    /// The CRLs and OCSP responses the token's `SignedData.crls`
    /// carries (RFC 5652 sec.10.2.1, RFC 5940), unverified: evidence
    /// for the caller judging the authority's path.
    #[must_use]
    pub const fn embedded_revocation(&self) -> &ValidationMaterial {
        &self.embedded_revocation
    }

    /// The `TimeStampToken` `ContentInfo` DER, in transit to the
    /// unsigned attribute it is embedded as.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The certificate that authenticated the token.
    #[must_use]
    pub const fn signer_certificate(&self) -> &OwnedCert {
        &self.signer_certificate
    }

    /// Every distinct, parseable certificate the token embeds, the
    /// signer's included, in encoded order.
    #[must_use]
    pub fn embedded_certificates(&self) -> &[OwnedCert] {
        &self.embedded_certificates
    }

    /// Authenticated `TSTInfo.genTime`.
    #[must_use]
    pub const fn generated_at(&self) -> DateTime {
        self.generated_at
    }

    /// A token assembled from its parts without verification, for
    /// tests of the code that consumes verified tokens; compiled for
    /// this crate's tests and behind the `testkit` feature.
    #[cfg(any(test, feature = "testkit"))]
    #[must_use]
    pub fn from_parts_for_test(
        token: Vec<u8>,
        signer_certificate: OwnedCert,
        embedded_certificates: Vec<OwnedCert>,
        generated_at: DateTime,
    ) -> Self {
        Self {
            token,
            signer_certificate,
            embedded_certificates,
            embedded_revocation: ValidationMaterial::default(),
            generated_at,
        }
    }
}

/// Authenticated fields recovered while checking one timestamp token.
struct VerifiedBinding {
    /// The CMS signer certificate.
    signer_certificate: OwnedCert,
    /// Distinct parseable certificates carried by CMS.
    embedded_certificates: Vec<OwnedCert>,
    /// The revocation answers carried by CMS.
    embedded_revocation: ValidationMaterial,
    /// Authenticated `TSTInfo.genTime`.
    generated_at: DateTime,
}

/// Build a `TimeStampReq` over `digest`.
///
/// `digest` is the hash of the signature value, under `algorithm`.
///
/// `nonce` is passed to the TSA, which uses it to keep from replaying
/// an older token. Omitting it is legal and some TSAs ignore it.
///
/// `request_certificate` asks the TSA to embed its own certificate in
/// the token. Say yes: a token whose signer certificate has to be
/// fetched separately is a token that stops verifying the day that
/// fetch fails, which defeats the point of having one.
#[must_use]
pub fn request(
    digest: &[u8],
    algorithm: DigestAlgorithm,
    nonce: Option<&[u8]>,
    request_certificate: bool,
) -> Vec<u8> {
    // MessageImprint ::= SEQUENCE { hashAlgorithm, hashedMessage }
    let mut imprint = algorithm.algorithm_identifier();
    imprint.extend_from_slice(&tlv(TAG_OCTET_STRING, digest));

    let mut body = tlv(TAG_INTEGER, &[VERSION_V1]);
    body.extend_from_slice(&tlv(TAG_SEQUENCE, &imprint));
    if let Some(nonce) = nonce {
        body.extend_from_slice(&tlv(TAG_INTEGER, &positive_integer(nonce)));
    }
    // DEFAULT FALSE, so the field is only written when it is true.
    if request_certificate {
        body.extend_from_slice(&tlv(TAG_BOOLEAN, &[DER_TRUE]));
    }
    tlv(TAG_SEQUENCE, &body)
}

/// Make `bytes` a valid non-negative DER INTEGER body.
///
/// A nonce is a bag of random bits, and half of them have the top bit
/// set, which DER would read as a negative number. A leading zero octet
/// keeps it positive without changing the value.
fn positive_integer(bytes: &[u8]) -> Vec<u8> {
    // Strip leading zero octets first. A nonce is random, so one byte
    // in 256 starts with 0x00, and prepending a sign octet to that
    // yields 00 00 ... -- a non-minimal INTEGER, which DER forbids and
    // a strict TSA may reject. Minimise, then re-add the sign octet
    // only when the top bit actually needs it.
    let magnitude = bytes
        .iter()
        .position(|byte| *byte != 0)
        .map_or(&[][..], |first| bytes.get(first..).unwrap_or_default());
    if magnitude.is_empty() {
        // All zero, or empty. A DER INTEGER always has one content
        // octet, and zero is written as a single 0x00.
        return vec![0];
    }
    let mut out = Vec::with_capacity(magnitude.len().saturating_add(1));
    if magnitude.first().is_some_and(|byte| *byte & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(magnitude);
    out
}

/// Extract the `TimeStampToken` from a `TimeStampResp`.
///
/// The token is returned as its own DER, ready to be attached as an
/// unsigned attribute. It is a CMS `ContentInfo` in its own right.
///
/// # Errors
/// [`TimestampError::Rejected`] when the TSA refused,
/// [`TimestampError::NoToken`] when it granted without sending one, and
/// [`TimestampError::Malformed`] when the response does not parse.
pub fn token(
    response: &[u8],
    expected_digest: &[u8],
    expected_algorithm: DigestAlgorithm,
    nonce: Option<&[u8]>,
) -> Result<Vec<u8>, TimestampError> {
    verified_token(response, expected_digest, expected_algorithm, nonce)
        .map(|verified| verified.token)
}

/// Extract and cryptographically verify a `TimeStampToken`, retaining
/// the authenticated signer certificate and generation time.
///
/// # Errors
/// Returns [`TimestampError`] for malformed responses, request-binding
/// failures, ambiguous signer selection, signature or ESS failures, and
/// TSA certificates outside the required RFC 3161 profile.
pub fn verified_token(
    response: &[u8],
    expected_digest: &[u8],
    expected_algorithm: DigestAlgorithm,
    nonce: Option<&[u8]>,
) -> Result<VerifiedTimestampToken, TimestampError> {
    // TimeStampResp ::= SEQUENCE { status PKIStatusInfo,
    //                              timeStampToken TimeStampToken OPTIONAL }
    let response_tlv = BerTlv::<Sequence>::parse(response)
        .map_err(|_ignored| TimestampError::Malformed("not a SEQUENCE"))?;
    if response_tlv.size() != response.len() {
        return Err(TimestampError::Malformed(
            "trailing bytes after TimeStampResp",
        ));
    }
    let body = response_tlv.value();

    let status_info = BerTlvAny::parse(body)
        .map_err(|_ignored| TimestampError::Malformed("no PKIStatusInfo"))?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::Malformed("PKIStatusInfo is not a SEQUENCE"))?;
    let status = parse_status_info(status_info)?;

    // Whatever follows the status is the token, and it is wanted whole
    // -- tag and length included -- because it gets re-emitted as an
    // attribute value rather than taken apart.
    let after_status = body
        .get(status_info_size(body)?..)
        .ok_or(TimestampError::Malformed("truncated after status"))?;
    let token = if after_status.is_empty() {
        None
    } else {
        let token_tlv = BerTlvAny::parse(after_status)
            .map_err(|_ignored| TimestampError::Malformed("token does not parse"))?;
        if token_tlv.size() != after_status.len() {
            return Err(TimestampError::Malformed(
                "trailing bytes after timestamp token",
            ));
        }
        Some(
            after_status
                .get(..token_tlv.size())
                .ok_or(TimestampError::Malformed("token truncated"))?,
        )
    };
    if status != STATUS_GRANTED && status != STATUS_GRANTED_WITH_MODS {
        return Err(TimestampError::Rejected { status });
    }
    let token = token.ok_or(TimestampError::NoToken)?;
    let binding = check_binding(token, expected_digest, expected_algorithm, nonce)?;
    Ok(VerifiedTimestampToken {
        token: token.to_vec(),
        signer_certificate: binding.signer_certificate,
        embedded_certificates: binding.embedded_certificates,
        embedded_revocation: binding.embedded_revocation,
        generated_at: binding.generated_at,
    })
}

/// Verify a `TimeStampToken` found in a document, where the token
/// itself names the imprint algorithm.
///
/// A verifier reading a signature does not know which digest the
/// authority was asked for; the token's `TSTInfo.messageImprint` says.
/// `imprint_of` computes the digest of the timestamped data under that
/// algorithm, and the token is accepted when it matches. The signer
/// certificate, its ESS binding and its fitness for timestamping at
/// `genTime` are checked as for a fresh response; chaining the signer
/// to a trust anchor remains the caller's work.
///
/// # Errors
/// [`TimestampError::Malformed`] for a malformed token, an imprint
/// algorithm this crate does not digest under, or an imprint whose
/// length is not that algorithm's; [`TimestampError::ImprintMismatch`]
/// for an imprint over other data; the signer errors of
/// [`verified_token`] for a token whose signer does not authenticate.
pub fn verify_token(
    token: &[u8],
    imprint_of: impl FnOnce(DigestAlgorithm) -> Vec<u8>,
) -> Result<VerifiedTimestampToken, TimestampError> {
    let (signed_data, tst_info) = parse_token(token)?;
    let algorithm = DigestAlgorithm::from_oid(
        Oid::new(tst_info.imprint_algorithm_oid)
            .map_err(|_ignored| TimestampError::Malformed("imprint algorithm is not an OID"))?,
    )
    .ok_or(TimestampError::Malformed("imprint algorithm unsupported"))?;
    if tst_info.message_imprint.len() != algorithm.digest_len() {
        return Err(TimestampError::Malformed(
            "messageImprint length differs from its hash algorithm",
        ));
    }
    if tst_info.message_imprint != imprint_of(algorithm).as_slice() {
        return Err(TimestampError::ImprintMismatch);
    }
    let binding = authenticate_signer(&signed_data, &tst_info)?;
    Ok(VerifiedTimestampToken {
        token: token.to_vec(),
        signer_certificate: binding.signer_certificate,
        embedded_certificates: binding.embedded_certificates,
        embedded_revocation: binding.embedded_revocation,
        generated_at: binding.generated_at,
    })
}

/// Check the token answers this request and no other.
fn check_binding(
    token: &[u8],
    expected_digest: &[u8],
    expected_algorithm: DigestAlgorithm,
    nonce: Option<&[u8]>,
) -> Result<VerifiedBinding, TimestampError> {
    let (signed_data, tst_info) = parse_token(token)?;
    if tst_info.imprint_algorithm_oid != expected_algorithm.oid().as_bytes()
        || tst_info.message_imprint != expected_digest
    {
        return Err(TimestampError::ImprintMismatch);
    }
    if let Some(nonce) = nonce
        && tst_info.nonce != Some(positive_integer(nonce).as_slice())
    {
        return Err(TimestampError::NonceMismatch);
    }
    authenticate_signer(&signed_data, &tst_info)
}

/// The `TSTInfo.genTime` a token claims, read without verifying the
/// token: what it says, not what it proves. `None` when the token does
/// not parse as far as its `TSTInfo` (RFC 3161 sec.2.4.2).
#[must_use]
pub fn claimed_generation_time(token: &[u8]) -> Option<DateTime> {
    parse_token(token)
        .ok()
        .map(|(_signed_data, tst_info)| tst_info.gen_time)
}

/// Parse the token as an attached `SignedData` over a `TSTInfo` with
/// signed attributes, the shape RFC 3161 sec.2.4.2 requires.
fn parse_token(token: &[u8]) -> Result<(SignedData<'_>, TstInfo<'_>), TimestampError> {
    let signed_data = SignedData::parse(token)
        .map_err(|_ignored| TimestampError::Malformed("token is not CMS SignedData"))?;
    if signed_data.econtent_type() != crate::oids::TST_INFO {
        return Err(TimestampError::Malformed(
            "token eContentType is not TSTInfo",
        ));
    }
    if signed_data.signer().signed_attributes_der().is_none() {
        return Err(TimestampError::Malformed(
            "token signerInfo has no signed attributes",
        ));
    }
    let tst_info = parse_tst_info(
        signed_data
            .econtent()
            .ok_or(TimestampError::Malformed("token carries no TSTInfo"))?,
    )?;
    Ok((signed_data, tst_info))
}

/// Select the signer the token names, check that it signed the token,
/// that the ESS attribute binds it, and that it was fit to timestamp
/// at `genTime`.
fn authenticate_signer(
    signed_data: &SignedData<'_>,
    tst_info: &TstInfo<'_>,
) -> Result<VerifiedBinding, TimestampError> {
    let signer = select_signer_certificate(signed_data)?;
    {
        let certificate = signer.view();
        if let Some(tsa) = tst_info.tsa
            && !tsa_name_matches_certificate(tsa, certificate)?
        {
            return Err(TimestampError::TsaNameMismatch);
        }
        signed_data
            .verify(certificate.spki)
            .map_err(|_ignored| TimestampError::TokenSignatureInvalid)?;
        verify_signing_certificate_attribute(signed_data, &certificate)?;
        tsa_certificate_is_usable(&certificate, tst_info.gen_time)?;
    }
    let mut embedded_revocation = ValidationMaterial::default();
    for choice in signed_data.revocation_info() {
        match choice.choice() {
            RevocationInfoChoice::Crl(der) => embedded_revocation.crls.push(der.to_vec()),
            RevocationInfoChoice::OcspResponse(der) => {
                embedded_revocation.ocsp_responses.push(der.to_vec());
            }
            RevocationInfoChoice::Other { .. } => {}
        }
    }
    Ok(VerifiedBinding {
        signer_certificate: signer,
        embedded_certificates: parseable_embedded_certificates(signed_data),
        embedded_revocation,
        generated_at: tst_info.gen_time,
    })
}

/// Retain parseable CMS certificates while removing byte-identical repeats.
fn parseable_embedded_certificates(signed_data: &SignedData<'_>) -> Vec<OwnedCert> {
    let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    signed_data
        .certificates()
        .iter()
        .filter(|der| seen.insert(der))
        .filter_map(|der| OwnedCert::from_der(der).ok())
        .collect()
}

/// Parsed RFC 3161 `TSTInfo` fields this module needs.
struct TstInfo<'a> {
    /// `messageImprint.hashAlgorithm.algorithm`.
    imprint_algorithm_oid: &'a [u8],
    /// `messageImprint.hashedMessage`.
    message_imprint: &'a [u8],
    /// `genTime`.
    gen_time: DateTime,
    /// Optional nonce INTEGER value, as canonical DER content bytes.
    nonce: Option<&'a [u8]>,
    /// Optional authority name, retained for exact signer binding.
    tsa: Option<TsaName<'a>>,
}

/// `GeneralName` forms this verifier can compare exactly to a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TsaName<'a> {
    /// Exact DER `Name`, compared byte-for-byte with the signer subject.
    DirectoryName(&'a [u8]),
    /// Validated UTF-8 mailbox, compared byte-for-byte with a SAN rfc822Name.
    Rfc822Name(&'a [u8]),
}

/// Parsed optional `TSTInfo` tail.
struct TstInfoOptionalFields<'a> {
    nonce: Option<&'a [u8]>,
    tsa: Option<TsaName<'a>>,
}

/// Parse the signed `TSTInfo` eContent.
fn parse_tst_info(econtent: &[u8]) -> Result<TstInfo<'_>, TimestampError> {
    let outer = BerTlv::<Sequence>::parse(econtent)
        .map_err(|_ignored| TimestampError::Malformed("TSTInfo is not a SEQUENCE"))?;
    if outer.size() != econtent.len() {
        return Err(TimestampError::Malformed("trailing bytes after TSTInfo"));
    }
    let mut it = outer.iter_children();

    let version = next_integer(&mut it, "TSTInfo missing version")?;
    if unsigned_integer(version.value()) != Some(u64::from(VERSION_V1)) {
        return Err(TimestampError::Malformed("TSTInfo version is not v1"));
    }
    let policy = next_oid(&mut it, "TSTInfo missing policy")?;
    Oid::new(policy.value())
        .map_err(|_ignored| TimestampError::Malformed("TSTInfo policy OID malformed"))?;
    let imprint = next_sequence(&mut it, "TSTInfo missing messageImprint")?;
    let (imprint_algorithm_oid, message_imprint) = parse_message_imprint(imprint.value())?;
    let serial = next_integer(&mut it, "TSTInfo missing serialNumber")?;
    if !nonnegative_der_integer(serial.value()) {
        return Err(TimestampError::Malformed(
            "TSTInfo serialNumber is not a non-negative DER INTEGER",
        ));
    }
    let gen_time = next_any(&mut it, "TSTInfo missing genTime")?;
    if gen_time.tag() != u16::from(TAG_GENERALIZED_TIME) {
        return Err(TimestampError::Malformed(
            "TSTInfo genTime is not GeneralizedTime",
        ));
    }
    let gen_time = parse_generalized_time(gen_time.value())?;

    let mut optional = Vec::new();
    for child in it {
        optional.push(
            child.map_err(|_ignored| {
                TimestampError::Malformed("TSTInfo optional field malformed")
            })?,
        );
    }
    let optional = parse_tst_info_optional_fields(&optional)?;

    Ok(TstInfo {
        imprint_algorithm_oid,
        message_imprint,
        gen_time,
        nonce: optional.nonce,
        tsa: optional.tsa,
    })
}

/// Parse the optional tail of `TSTInfo` in ASN.1 field order.
fn parse_tst_info_optional_fields<'a>(
    optional: &[BerTlvAny<'a>],
) -> Result<TstInfoOptionalFields<'a>, TimestampError> {
    let mut index = 0_usize;
    let mut tsa_name = None;
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == <Sequence as BerTag>::TAG)
    {
        parse_accuracy(
            optional
                .get(index)
                .ok_or(TimestampError::Malformed("TSTInfo accuracy missing"))?
                .value(),
        )?;
        index = index.saturating_add(1);
    }
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == <Boolean as BerTag>::TAG)
    {
        let ordering = optional
            .get(index)
            .ok_or(TimestampError::Malformed("TSTInfo ordering missing"))?;
        if ordering.value() != [DER_TRUE] {
            return Err(TimestampError::Malformed(
                "TSTInfo ordering is not canonical DER TRUE",
            ));
        }
        index = index.saturating_add(1);
    }
    let mut nonce = None;
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == <Integer as BerTag>::TAG)
    {
        let value = optional
            .get(index)
            .ok_or(TimestampError::Malformed("TSTInfo nonce missing"))?
            .value();
        if !nonnegative_der_integer(value) {
            return Err(TimestampError::Malformed(
                "TSTInfo nonce is not a non-negative DER INTEGER",
            ));
        }
        nonce = Some(value);
        index = index.saturating_add(1);
    }
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == TAG_CONTEXT_0_CONSTRUCTED)
    {
        let tsa = optional
            .get(index)
            .ok_or(TimestampError::Malformed("TSTInfo tsa missing"))?;
        let name = BerTlvAny::parse(tsa.value())
            .map_err(|_ignored| TimestampError::Malformed("TSTInfo tsa malformed"))?;
        if name.size() != tsa.value().len() {
            return Err(TimestampError::Malformed("TSTInfo tsa has trailing bytes"));
        }
        tsa_name = Some(match name.tag() {
            TAG_DIRECTORY_NAME => {
                Name::try_from(name.value()).map_err(|_ignored| {
                    TimestampError::Malformed("TSTInfo tsa directoryName malformed")
                })?;
                TsaName::DirectoryName(name.value())
            }
            TAG_RFC822_NAME => {
                let mailbox = core::str::from_utf8(name.value()).map_err(|_ignored| {
                    TimestampError::Malformed("TSTInfo tsa rfc822Name is not UTF-8")
                })?;
                crate::email::EmailAddress::new(mailbox).map_err(|_ignored| {
                    TimestampError::Malformed("TSTInfo tsa rfc822Name malformed")
                })?;
                TsaName::Rfc822Name(name.value())
            }
            _ => {
                return Err(TimestampError::Malformed(
                    "unsupported TSTInfo tsa GeneralName",
                ));
            }
        });
        index = index.saturating_add(1);
    }
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == TAG_CONTEXT_1_CONSTRUCTED)
    {
        let extensions = optional
            .get(index)
            .ok_or(TimestampError::Malformed("TSTInfo extensions missing"))?;
        parse_timestamp_extensions(extensions.value())?;
        index = index.saturating_add(1);
    }
    if index != optional.len() {
        return Err(TimestampError::Malformed(
            "TSTInfo has duplicate, unknown, or out-of-order optional fields",
        ));
    }
    Ok(TstInfoOptionalFields {
        nonce,
        tsa: tsa_name,
    })
}

/// Parse `MessageImprint`.
fn parse_message_imprint(imprint: &[u8]) -> Result<(&[u8], &[u8]), TimestampError> {
    let mut it = BerTlvIter::new(imprint);
    let algorithm = next_sequence(&mut it, "messageImprint missing hashAlgorithm")?;
    let algorithm_oid = parse_algorithm_identifier(algorithm.value())?;
    let hashed = next_octet_string(&mut it, "messageImprint missing hashedMessage")?;
    if it.next().is_some() {
        return Err(TimestampError::Malformed(
            "messageImprint has trailing fields",
        ));
    }
    Ok((algorithm_oid.value(), hashed.value()))
}

/// Decode RFC 3161 `genTime`.
fn parse_generalized_time(value: &[u8]) -> Result<DateTime, TimestampError> {
    let encoded = tlv(TAG_GENERALIZED_TIME, value);
    GeneralizedTime::from_der(&encoded)
        .map(|time| time.to_date_time())
        .map_err(|_ignored| TimestampError::Malformed("TSTInfo genTime is invalid"))
}

/// Select exactly one distinct embedded certificate by CMS SID.
///
/// Returns the owned certificate; callers bind its borrowed view
/// (`owned.view()`) once.
pub(crate) fn select_signer_certificate(
    signed_data: &SignedData<'_>,
) -> Result<OwnedCert, TimestampError> {
    let mut matches = Vec::new();
    for cert_der in signed_data.certificates() {
        let Ok(owned) = OwnedCert::from_der(cert_der) else {
            continue;
        };
        let certificate = owned.view();
        if !certificate_matches_sid(&certificate, signed_data.signer().signer_identifier())? {
            continue;
        }
        if !matches
            .iter()
            .any(|existing: &OwnedCert| existing.as_der() == *cert_der)
        {
            matches.push(owned);
        }
    }
    if matches.len() > 1 {
        return Err(TimestampError::AmbiguousTsaCertificate);
    }
    matches
        .pop()
        .ok_or(TimestampError::NoMatchingTsaCertificate)
}

/// Match the two CMS `SignerIdentifier` alternatives.
fn certificate_matches_sid(
    certificate: &Certificate<'_>,
    sid: SignerIdentifier<'_>,
) -> Result<bool, TimestampError> {
    match sid {
        SignerIdentifier::IssuerAndSerialNumber {
            issuer_der,
            serial_number,
        } => Ok(certificate.issuer.as_der() == issuer_der
            && certificate.serial_der.as_bytes() == serial_number),
        SignerIdentifier::SubjectKeyIdentifier(wanted) => {
            let Some(extensions) = certificate.extensions else {
                return Ok(false);
            };
            let parsed = parse_extensions(extensions)?;
            Ok(parsed.subject_key_identifier == Some(wanted))
        }
    }
}

/// Enforce the RFC 3161 TSA certificate profile at authenticated genTime.
fn tsa_certificate_is_usable(
    certificate: &Certificate<'_>,
    gen_time: DateTime,
) -> Result<(), TimestampError> {
    if gen_time < certificate.not_before || certificate.not_after < gen_time {
        return Err(TimestampError::NoUsableTsaCertificate);
    }
    let extensions = certificate
        .extensions
        .ok_or(TimestampError::NoUsableTsaCertificate)?;
    let extensions =
        parse_extensions(extensions).map_err(|_ignored| TimestampError::NoUsableTsaCertificate)?;
    if extensions.basic_constraints_ca {
        return Err(TimestampError::NoUsableTsaCertificate);
    }
    let eku = extensions
        .extended_key_usage
        .ok_or(TimestampError::NoUsableTsaCertificate)?;
    if !eku.critical || eku.oids.as_slice() != [known::KP_TIME_STAMPING] {
        return Err(TimestampError::NoUsableTsaCertificate);
    }
    if let Some(usage) = extensions.key_usage
        && (!usage.allows_timestamp_signature || usage.allows_ca_signing)
    {
        return Err(TimestampError::NoUsableTsaCertificate);
    }
    Ok(())
}

/// Validate the complete `PKIStatusInfo` and return its status code.
fn parse_status_info(status_info: BerTlv<'_, Sequence>) -> Result<u64, TimestampError> {
    let mut fields = Vec::new();
    for field in status_info.iter_children() {
        fields
            .push(field.map_err(|_ignored| TimestampError::Malformed("PKIStatusInfo malformed"))?);
    }
    let status = fields
        .first()
        .ok_or(TimestampError::Malformed("no PKIStatus"))?
        .expect::<Integer>()
        .map_err(|_ignored| TimestampError::Malformed("PKIStatus is not INTEGER"))?;
    let status = unsigned_integer(status.value())
        .ok_or(TimestampError::Malformed("PKIStatus out of range"))?;

    let mut index = 1_usize;
    if fields
        .get(index)
        .is_some_and(|field| field.tag() == <Sequence as BerTag>::TAG)
    {
        let free_text = fields
            .get(index)
            .ok_or(TimestampError::Malformed("statusString missing"))?
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::Malformed("statusString malformed"))?;
        let mut count = 0_usize;
        for text in free_text.iter_children() {
            text.map_err(|_ignored| TimestampError::Malformed("statusString malformed"))?
                .expect::<Utf8String>()
                .map_err(|_ignored| {
                    TimestampError::Malformed("statusString entry is not UTF8String")
                })?;
            count = count.saturating_add(1);
        }
        if count == 0 {
            return Err(TimestampError::Malformed("statusString is empty"));
        }
        index = index.saturating_add(1);
    }
    if fields
        .get(index)
        .is_some_and(|field| field.tag() == <BitString as BerTag>::TAG)
    {
        validate_bit_string(
            fields
                .get(index)
                .ok_or(TimestampError::Malformed("failInfo missing"))?
                .value(),
            "failInfo BIT STRING malformed",
        )?;
        index = index.saturating_add(1);
    }
    if index != fields.len() {
        return Err(TimestampError::Malformed(
            "PKIStatusInfo has unknown or duplicate fields",
        ));
    }
    Ok(status)
}

/// Parse an `AlgorithmIdentifier` body, allowing only absent or NULL
/// parameters, and return its validated OID TLV.
fn parse_algorithm_identifier(body: &[u8]) -> Result<BerTlv<'_, BerOid>, TimestampError> {
    let mut it = BerTlvIter::new(body);
    let oid = next_oid(&mut it, "AlgorithmIdentifier missing OID")?;
    Oid::new(oid.value())
        .map_err(|_ignored| TimestampError::Malformed("AlgorithmIdentifier OID malformed"))?;
    if let Some(parameters) = it.next() {
        let parameters = parameters
            .map_err(|_ignored| TimestampError::Malformed("AlgorithmIdentifier malformed"))?;
        if parameters.tag() != TAG_NULL || !parameters.value().is_empty() {
            return Err(TimestampError::Malformed(
                "AlgorithmIdentifier parameters are not NULL",
            ));
        }
        if it.next().is_some() {
            return Err(TimestampError::Malformed(
                "AlgorithmIdentifier has trailing fields",
            ));
        }
    }
    Ok(oid)
}

/// Validate RFC 3161 `Accuracy` optional fields and ranges.
fn parse_accuracy(body: &[u8]) -> Result<(), TimestampError> {
    let mut fields = Vec::new();
    for field in BerTlvIter::new(body) {
        fields.push(field.map_err(|_ignored| TimestampError::Malformed("Accuracy malformed"))?);
    }
    let mut index = 0_usize;
    if fields
        .get(index)
        .is_some_and(|field| field.tag() == <Integer as BerTag>::TAG)
    {
        let seconds = unsigned_integer(
            fields
                .get(index)
                .ok_or(TimestampError::Malformed("Accuracy seconds missing"))?
                .value(),
        )
        .ok_or(TimestampError::Malformed("Accuracy seconds malformed"))?;
        if seconds == 0 {
            return Err(TimestampError::Malformed("Accuracy seconds is zero"));
        }
        index = index.saturating_add(1);
    }
    for (tag, label) in [
        (TAG_ACCURACY_MILLIS, "Accuracy millis malformed"),
        (TAG_ACCURACY_MICROS, "Accuracy micros malformed"),
    ] {
        if fields.get(index).is_some_and(|field| field.tag() == tag) {
            let value = unsigned_integer(
                fields
                    .get(index)
                    .ok_or(TimestampError::Malformed(label))?
                    .value(),
            )
            .ok_or(TimestampError::Malformed(label))?;
            if !(1..=999).contains(&value) {
                return Err(TimestampError::Malformed(label));
            }
            index = index.saturating_add(1);
        }
    }
    if index != fields.len() || fields.is_empty() {
        return Err(TimestampError::Malformed(
            "Accuracy has unknown, duplicate, or out-of-order fields",
        ));
    }
    Ok(())
}

/// Compare a retained `TSTInfo.tsa` name to the selected CMS signer.
/// Only name forms with an exact comparison are retained by the parser.
fn tsa_name_matches_certificate(
    tsa: TsaName<'_>,
    certificate: Certificate<'_>,
) -> Result<bool, TimestampError> {
    match tsa {
        TsaName::DirectoryName(name_der) => Ok(name_der == certificate.subject.as_der()),
        TsaName::Rfc822Name(mailbox) => {
            let Some(extensions) = certificate.extensions else {
                return Ok(false);
            };
            let parsed = parse_extensions(extensions)?;
            Ok(parsed.subject_alt_rfc822_names.contains(&mailbox))
        }
    }
}

/// Relevant fields from a strictly parsed X.509 `Extensions` value.
struct ParsedExtensions<'a> {
    /// Unique subject-key-identifier value.
    subject_key_identifier: Option<&'a [u8]>,
    /// Whether Basic Constraints asserts `cA`.
    basic_constraints_ca: bool,
    /// Optional Key Usage.
    key_usage: Option<ParsedKeyUsage>,
    /// Optional Extended Key Usage.
    extended_key_usage: Option<ParsedExtendedKeyUsage<'a>>,
    /// Validated SAN rfc822Name values, retained as exact wire bytes.
    subject_alt_rfc822_names: Vec<&'a [u8]>,
}

/// Timestamp-relevant Key Usage bits.
#[derive(Debug, Clone, Copy)]
struct ParsedKeyUsage {
    /// `digitalSignature` or `nonRepudiation` / `contentCommitment`.
    allows_timestamp_signature: bool,
    /// `keyCertSign` or `cRLSign`.
    allows_ca_signing: bool,
}

/// Strict EKU value and extension criticality.
struct ParsedExtendedKeyUsage<'a> {
    /// `KeyPurposeId` values.
    oids: Vec<Oid<'a>>,
    /// Extension critical flag.
    critical: bool,
}

/// Parse every Extension, reject duplicates, and retain the fields used
/// by signer selection and the TSA profile.
fn parse_extensions(extensions: &[u8]) -> Result<ParsedExtensions<'_>, TimestampError> {
    parse_extensions_with_policy(extensions, ExtensionBooleanPolicy::StrictDer)
}

/// Parse the extensions carried inside `TSTInfo`.
///
/// Sectigo's deployed qualified service writes the DEFAULT FALSE critical
/// field explicitly. Its meaning is unambiguous, but DER would omit it. Keep
/// that compatibility here; certificate extensions remain strict above.
fn parse_timestamp_extensions(extensions: &[u8]) -> Result<ParsedExtensions<'_>, TimestampError> {
    parse_extensions_with_policy(extensions, ExtensionBooleanPolicy::AllowExplicitFalse)
}

/// BOOLEAN compatibility permitted at one precisely chosen boundary.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtensionBooleanPolicy {
    /// RFC 5280 DER: absent is FALSE and the only encoded value is TRUE.
    StrictDer,
    /// Also admit an explicitly encoded FALSE in `TSTInfo` extensions.
    AllowExplicitFalse,
}

/// Parse extensions under the selected BOOLEAN encoding policy.
fn parse_extensions_with_policy(
    extensions: &[u8],
    boolean_policy: ExtensionBooleanPolicy,
) -> Result<ParsedExtensions<'_>, TimestampError> {
    let mut seen = Vec::new();
    let mut subject_key_identifier = None;
    let mut basic_constraints_ca = false;
    let mut key_usage = None;
    let mut extended_key_usage = None;
    let mut subject_alt_rfc822_names = Vec::new();

    for extension in BerTlvIter::new(extensions) {
        let extension = extension
            .map_err(|_ignored| TimestampError::Malformed("extension malformed"))?
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::Malformed("extension is not SEQUENCE"))?;
        let mut fields = extension.iter_children();
        let oid = next_oid(&mut fields, "extension missing OID")?;
        let oid = Oid::new(oid.value())
            .map_err(|_ignored| TimestampError::Malformed("extension OID malformed"))?;
        if seen.contains(&oid) {
            return Err(TimestampError::Malformed("duplicate certificate extension"));
        }
        seen.push(oid);

        let next = next_any(&mut fields, "extension missing extnValue")?;
        let (critical, value) = if next.tag() == <Boolean as BerTag>::TAG {
            let critical = match next.value() {
                [DER_TRUE] => true,
                [BER_FALSE] if boolean_policy == ExtensionBooleanPolicy::AllowExplicitFalse => {
                    false
                }
                _ => {
                    return Err(TimestampError::Malformed(
                        "extension critical flag is not canonical DER TRUE",
                    ));
                }
            };
            let value = next_octet_string(&mut fields, "extension missing extnValue")?;
            (critical, value)
        } else {
            let value = next
                .expect::<OctetString>()
                .map_err(|_ignored| TimestampError::Malformed("extnValue is not OCTET STRING"))?;
            (false, value)
        };
        if fields.next().is_some() {
            return Err(TimestampError::Malformed("extension has trailing fields"));
        }

        if oid == crate::oids::SUBJECT_KEY_IDENTIFIER {
            let ski = parse_exact::<OctetString>(
                value.value(),
                "subjectKeyIdentifier extension malformed",
            )?;
            if ski.value().is_empty() {
                return Err(TimestampError::Malformed(
                    "subjectKeyIdentifier extension is empty",
                ));
            }
            subject_key_identifier = Some(ski.value());
        } else if oid == known::BASIC_CONSTRAINTS {
            basic_constraints_ca = parse_basic_constraints(value.value())?;
        } else if oid == known::KEY_USAGE {
            key_usage = Some(parse_key_usage(value.value())?);
        } else if oid == known::EXT_KEY_USAGE {
            extended_key_usage = Some(parse_extended_key_usage(value.value(), critical)?);
        } else if oid == known::SUBJECT_ALT_NAME {
            subject_alt_rfc822_names = parse_subject_alt_names(value.value(), critical)?;
        } else if critical {
            return Err(TimestampError::Malformed(
                "unsupported critical TSA certificate extension",
            ));
        }
    }
    if seen.is_empty() {
        return Err(TimestampError::Malformed("Extensions is empty"));
    }
    Ok(ParsedExtensions {
        subject_key_identifier,
        basic_constraints_ca,
        key_usage,
        extended_key_usage,
        subject_alt_rfc822_names,
    })
}

/// Strictly parse SANs and retain the one name form this verifier compares.
fn parse_subject_alt_names(value: &[u8], critical: bool) -> Result<Vec<&[u8]>, TimestampError> {
    let outer = parse_exact::<Sequence>(value, "Subject Alternative Name malformed")?;
    let mut mailboxes = Vec::new();
    let mut saw_name = false;
    for name in outer.iter_children() {
        let name = name.map_err(|_ignored| TimestampError::Malformed("GeneralName malformed"))?;
        saw_name = true;
        if name.tag() == TAG_RFC822_NAME {
            let mailbox = core::str::from_utf8(name.value())
                .map_err(|_ignored| TimestampError::Malformed("SAN rfc822Name is not UTF-8"))?;
            crate::email::EmailAddress::new(mailbox)
                .map_err(|_ignored| TimestampError::Malformed("SAN rfc822Name malformed"))?;
            mailboxes.push(name.value());
        } else if critical {
            return Err(TimestampError::Malformed(
                "unsupported GeneralName in critical TSA SAN",
            ));
        }
    }
    if !saw_name {
        return Err(TimestampError::Malformed(
            "Subject Alternative Name is empty",
        ));
    }
    Ok(mailboxes)
}

/// Parse Basic Constraints and return its `cA` flag.
fn parse_basic_constraints(value: &[u8]) -> Result<bool, TimestampError> {
    let outer = parse_exact::<Sequence>(value, "Basic Constraints malformed")?;
    let mut fields = outer.iter_children();
    let mut ca = false;
    let mut next = fields
        .next()
        .transpose()
        .map_err(|_ignored| TimestampError::Malformed("Basic Constraints child malformed"))?;
    if next.is_some_and(|field| field.tag() == <Boolean as BerTag>::TAG) {
        let flag = next.ok_or(TimestampError::Malformed("Basic Constraints cA missing"))?;
        if flag.value() != [DER_TRUE] {
            return Err(TimestampError::Malformed(
                "Basic Constraints cA is not canonical DER TRUE",
            ));
        }
        ca = true;
        next = fields
            .next()
            .transpose()
            .map_err(|_ignored| TimestampError::Malformed("Basic Constraints pathLen malformed"))?;
    }
    if let Some(path_len) = next {
        let path_len = path_len.expect::<Integer>().map_err(|_ignored| {
            TimestampError::Malformed("Basic Constraints pathLen is not INTEGER")
        })?;
        if !ca || unsigned_integer(path_len.value()).is_none() {
            return Err(TimestampError::Malformed(
                "Basic Constraints pathLen invalid",
            ));
        }
    }
    if fields.next().is_some() {
        return Err(TimestampError::Malformed(
            "Basic Constraints has trailing fields",
        ));
    }
    Ok(ca)
}

/// Parse Key Usage with DER named-bit-list canonicality checks.
fn parse_key_usage(value: &[u8]) -> Result<ParsedKeyUsage, TimestampError> {
    /// Any signing-capable bit accepted for a TSA key.
    const TIMESTAMP_SIGNATURE_MASK: u8 = 0xC0;
    /// CA-signing bits forbidden on a TSA end entity.
    const CA_SIGNING_MASK: u8 = 0x06;
    /// Only `decipherOnly` is defined in the second Key Usage octet.
    const SECOND_OCTET_UNKNOWN_MASK: u8 = 0x7F;

    let bit_string = parse_exact::<BitString>(value, "Key Usage malformed")?;
    validate_bit_string(bit_string.value(), "Key Usage BIT STRING malformed")?;
    let unused = bit_string
        .value()
        .first()
        .copied()
        .ok_or(TimestampError::Malformed("Key Usage BIT STRING empty"))?;
    let bits = bit_string
        .value()
        .get(1..)
        .ok_or(TimestampError::Malformed("Key Usage BIT STRING empty"))?;
    if bits.is_empty() || bits.len() > 2 {
        return Err(TimestampError::Malformed("Key Usage width invalid"));
    }
    let last = bits
        .last()
        .copied()
        .ok_or(TimestampError::Malformed("Key Usage BIT STRING empty"))?;
    if last == 0 || last.trailing_zeros() != u32::from(unused) {
        return Err(TimestampError::Malformed(
            "Key Usage named bits are not DER-minimal",
        ));
    }
    let first = bits.first().copied().unwrap_or(0);
    let second = bits.get(1).copied().unwrap_or(0);
    if second & SECOND_OCTET_UNKNOWN_MASK != 0 {
        return Err(TimestampError::Malformed("Key Usage has unknown bits"));
    }
    Ok(ParsedKeyUsage {
        allows_timestamp_signature: first & TIMESTAMP_SIGNATURE_MASK != 0,
        allows_ca_signing: first & CA_SIGNING_MASK != 0,
    })
}

/// Parse Extended Key Usage.
fn parse_extended_key_usage(
    value: &[u8],
    critical: bool,
) -> Result<ParsedExtendedKeyUsage<'_>, TimestampError> {
    let outer = parse_exact::<Sequence>(value, "Extended Key Usage malformed")?;
    let mut oids = Vec::new();
    for oid in outer.iter_children() {
        let oid = oid
            .map_err(|_ignored| TimestampError::Malformed("EKU entry malformed"))?
            .expect::<BerOid>()
            .map_err(|_ignored| TimestampError::Malformed("EKU entry is not OID"))?;
        let oid = Oid::new(oid.value())
            .map_err(|_ignored| TimestampError::Malformed("EKU OID malformed"))?;
        if oids.contains(&oid) {
            return Err(TimestampError::Malformed("duplicate EKU OID"));
        }
        oids.push(oid);
    }
    if oids.is_empty() {
        return Err(TimestampError::Malformed("Extended Key Usage is empty"));
    }
    Ok(ParsedExtendedKeyUsage { oids, critical })
}

/// ESS certificate-hash algorithm.
#[derive(Debug, Clone, Copy)]
enum EssHashAlgorithm {
    /// SHA-1, fixed by `ESSCertID`.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl EssHashAlgorithm {
    /// Digest a complete certificate DER value.
    fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            // ESSCertID (RFC 5035 s4) fixes SHA-1 as the
            // signer-cert identifier; verifiers must implement it
            // to check existing signatures. New signatures use
            // SHA-256 (see `cades` ESSCertIDv2).
            // codeql[rust/weak-sensitive-data-hashing]: RFC 5035 s4 ESSCertID verifies legacy public-certificate hashes.
            Self::Sha1 => Sha1::digest(input).to_vec(),
            Self::Sha256 => Sha256::digest(input).to_vec(),
            Self::Sha384 => Sha384::digest(input).to_vec(),
            Self::Sha512 => Sha512::digest(input).to_vec(),
        }
    }
}

/// Parsed ESS certificate reference.
struct EssCertificateReference<'a> {
    /// Certificate digest algorithm.
    hash_algorithm: EssHashAlgorithm,
    /// Certificate digest bytes.
    cert_hash: &'a [u8],
    /// Optional `IssuerSerial` SEQUENCE body.
    issuer_serial: Option<&'a [u8]>,
}

/// Verify the unique signed `signingCertificate` or
/// `signingCertificateV2` attribute against the selected signer.
pub(crate) fn verify_signing_certificate_attribute(
    signed_data: &SignedData<'_>,
    certificate: &Certificate<'_>,
) -> Result<(), TimestampError> {
    let v1: Vec<&CmsAttribute<'_>> = signed_data
        .signer()
        .signed_attributes()
        .iter()
        .filter(|attribute| attribute.oid == crate::oids::SIGNING_CERTIFICATE)
        .collect();
    let v2: Vec<&CmsAttribute<'_>> = signed_data
        .signer()
        .signed_attributes()
        .iter()
        .filter(|attribute| attribute.oid == crate::oids::SIGNING_CERTIFICATE_V2)
        .collect();
    let (attribute, v2) = match (v1.as_slice(), v2.as_slice()) {
        ([attribute], []) => (*attribute, false),
        ([], [attribute]) => (*attribute, true),
        _ => return Err(TimestampError::SigningCertificateAttributeInvalid),
    };

    let value = parse_exact::<Sequence>(
        attribute.values_der,
        "ESS attribute must have exactly one value",
    )
    .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let mut fields = value.iter_children();
    let certs = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;

    let mut references = certs.iter_children();
    let first = references
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let first = parse_ess_certificate_reference(first.value(), v2)?;
    if first.hash_algorithm.digest(certificate.raw_der) != first.cert_hash {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    if let Some(issuer_serial) = first.issuer_serial
        && !issuer_serial_matches(issuer_serial, certificate)?
    {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    for reference in references {
        let reference = reference
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        parse_ess_certificate_reference(reference.value(), v2)?;
    }

    if let Some(policies) = fields.next() {
        let policies = policies
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        let mut count = 0_usize;
        for policy in policies.iter_children() {
            policy
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
                .expect::<Sequence>()
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
            count = count.saturating_add(1);
        }
        if count == 0 {
            return Err(TimestampError::SigningCertificateAttributeInvalid);
        }
    }
    if fields.next().is_some() {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    Ok(())
}

/// Parse one `ESSCertID` or `ESSCertIDv2`.
fn parse_ess_certificate_reference(
    body: &[u8],
    v2: bool,
) -> Result<EssCertificateReference<'_>, TimestampError> {
    let mut fields = BerTlvIter::new(body);
    let first = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let (hash_algorithm, cert_hash) = if v2 && first.tag() == <Sequence as BerTag>::TAG {
        let algorithm = first
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        let oid = parse_algorithm_identifier(algorithm.value())
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        let algorithm = match oid.value() {
            value if value == known::SHA256.as_bytes() => EssHashAlgorithm::Sha256,
            value if value == known::SHA384.as_bytes() => EssHashAlgorithm::Sha384,
            value if value == known::SHA512.as_bytes() => EssHashAlgorithm::Sha512,
            _ => return Err(TimestampError::SigningCertificateAttributeInvalid),
        };
        let hash = fields
            .next()
            .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
            .expect::<OctetString>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        (algorithm, hash.value())
    } else {
        let hash = first
            .expect::<OctetString>()
            .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        (
            if v2 {
                EssHashAlgorithm::Sha256
            } else {
                EssHashAlgorithm::Sha1
            },
            hash.value(),
        )
    };
    if cert_hash.is_empty() {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    let issuer_serial = match fields.next() {
        None => None,
        Some(issuer_serial) => Some(
            issuer_serial
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
                .expect::<Sequence>()
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
                .value(),
        ),
    };
    if fields.next().is_some() {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    if let Some(issuer_serial) = issuer_serial {
        validate_issuer_serial(issuer_serial)?;
    }
    Ok(EssCertificateReference {
        hash_algorithm,
        cert_hash,
        issuer_serial,
    })
}

/// Validate an ESS `IssuerSerial` structurally.
fn validate_issuer_serial(body: &[u8]) -> Result<(), TimestampError> {
    let mut fields = BerTlvIter::new(body);
    let names = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let mut name_count = 0_usize;
    for name in names.iter_children() {
        let name = name.map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        if name.tag() == TAG_DIRECTORY_NAME {
            parse_exact::<Sequence>(name.value(), "ESS directoryName malformed")
                .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
        }
        name_count = name_count.saturating_add(1);
    }
    let serial = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Integer>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    if name_count == 0 || !nonnegative_der_integer(serial.value()) || fields.next().is_some() {
        return Err(TimestampError::SigningCertificateAttributeInvalid);
    }
    Ok(())
}

/// Compare an optional ESS `IssuerSerial` with the selected certificate.
fn issuer_serial_matches(
    body: &[u8],
    certificate: &Certificate<'_>,
) -> Result<bool, TimestampError> {
    validate_issuer_serial(body)?;
    let mut fields = BerTlvIter::new(body);
    let names = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    let issuer_matches = names.iter_children().any(|name| {
        name.is_ok_and(|name| {
            name.tag() == TAG_DIRECTORY_NAME && name.value() == certificate.issuer.as_der()
        })
    });
    let serial = fields
        .next()
        .ok_or(TimestampError::SigningCertificateAttributeInvalid)?
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?
        .expect::<Integer>()
        .map_err(|_ignored| TimestampError::SigningCertificateAttributeInvalid)?;
    Ok(issuer_matches && serial.value() == certificate.serial_der.as_bytes())
}

/// Parse one exact typed TLV.
fn parse_exact<'a, T: BerTag>(
    input: &'a [u8],
    malformed: &'static str,
) -> Result<BerTlv<'a, T>, TimestampError> {
    let value =
        BerTlv::<T>::parse(input).map_err(|_ignored| TimestampError::Malformed(malformed))?;
    if value.size() != input.len() {
        return Err(TimestampError::Malformed(malformed));
    }
    Ok(value)
}

/// Validate a DER BIT STRING body, including unused-bit zeroing.
fn validate_bit_string(value: &[u8], malformed: &'static str) -> Result<(), TimestampError> {
    let unused = value
        .first()
        .copied()
        .ok_or(TimestampError::Malformed(malformed))?;
    if unused > 7 {
        return Err(TimestampError::Malformed(malformed));
    }
    let bits = value.get(1..).ok_or(TimestampError::Malformed(malformed))?;
    if bits.is_empty() {
        return (unused == 0)
            .then_some(())
            .ok_or(TimestampError::Malformed(malformed));
    }
    let mask = if unused == 0 {
        0
    } else {
        (1_u8 << unused).saturating_sub(1)
    };
    if bits.last().is_none_or(|last| last & mask != 0) {
        return Err(TimestampError::Malformed(malformed));
    }
    Ok(())
}

/// Whether an INTEGER body is canonical DER and non-negative.
fn nonnegative_der_integer(value: &[u8]) -> bool {
    let Some((&first, rest)) = value.split_first() else {
        return false;
    };
    if first & 0x80 != 0 {
        return false;
    }
    if first == 0 && rest.first().is_some_and(|second| second & 0x80 == 0) {
        return false;
    }
    true
}

fn next_any<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlvAny<'a>, TimestampError> {
    it.next()
        .ok_or(TimestampError::Malformed(missing))?
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

fn next_integer<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlv<'a, Integer>, TimestampError> {
    next_any(it, missing)?
        .expect::<Integer>()
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

fn next_oid<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlv<'a, BerOid>, TimestampError> {
    next_any(it, missing)?
        .expect::<BerOid>()
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

fn next_sequence<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlv<'a, Sequence>, TimestampError> {
    next_any(it, missing)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

fn next_octet_string<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlv<'a, OctetString>, TimestampError> {
    next_any(it, missing)?
        .expect::<OctetString>()
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

/// Total encoded length of the `PKIStatusInfo` at the front of `body`.
fn status_info_size(body: &[u8]) -> Result<usize, TimestampError> {
    BerTlvAny::parse(body)
        .map(|tlv| tlv.size())
        .map_err(|_ignored| TimestampError::Malformed("no PKIStatusInfo"))
}

/// A small DER INTEGER as a `u64`, or `None` if it will not fit.
fn unsigned_integer(value: &[u8]) -> Option<u64> {
    /// Widest INTEGER body a `u64` can hold, allowing a sign octet.
    const MAX_BODY: usize = 9;
    if !nonnegative_der_integer(value) || value.len() > MAX_BODY {
        return None;
    }
    let mut out = 0_u64;
    for byte in value {
        out = out.checked_mul(0x100)?.checked_add(u64::from(*byte))?;
    }
    Some(out)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod verify_token_tests;
