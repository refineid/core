// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::ber::tlv;
use crate::digest::{Sha256, Sha384, Sha512};
use refineid_cms::oid;
use refineid_cms::x509::Certificate;

/// Universal SEQUENCE tag.
pub(super) const TAG_SEQUENCE: u8 = 0x30;

/// Universal SET / SET OF tag. Also the tag the signed attributes
/// carry while being signed, per RFC 5652 section 5.4.
pub(super) const TAG_SET: u8 = 0x31;

/// Universal OBJECT IDENTIFIER tag.
pub(super) const TAG_OID: u8 = 0x06;

/// Universal OCTET STRING tag.
pub(super) const TAG_OCTET_STRING: u8 = 0x04;

/// Universal INTEGER tag.
pub(super) const TAG_INTEGER: u8 = 0x02;

/// Universal `UTCTime` tag.
pub(super) const TAG_UTC_TIME: u8 = 0x17;

/// Context-specific constructed `[1]` tag, the implicit tag on
/// `unsignedAttrs` in `SignerInfo`.
pub(super) const TAG_CONTEXT_1: u8 = 0xA1;

/// Context-specific constructed `[0]` tag.
///
/// Three different things in this module wear this tag: the explicit
/// wrapper around `SignedData` in `ContentInfo`, the implicit
/// `certificates` field, and the implicit `signedAttrs` field. The
/// parent structure decides which; the byte is the same.
pub(super) const TAG_CONTEXT_0: u8 = 0xA0;

/// CMS version 1: `SignerInfo` identified by issuer and serial, and an
/// `eContentType` of `id-data` (RFC 5652 section 5.1).
pub(super) const CMS_VERSION_V1: u8 = 0x01;

/// CMS version 5, required once `certificates` or `crls` carries an
/// entry of the `other` choice (RFC 5652 section 5.1).
pub(super) const CMS_VERSION_V5: u8 = 0x05;

/// DER NULL encoding: tag byte 5, length 0.
const DER_NULL: &[u8] = &[0x05, 0x00];

/// Which digest the content and the attributes are hashed under.
///
/// FINEID cards sign SHA-256 under RSA and both SHA-256 and SHA-384
/// under ECDSA; SHA-512 is read in documents other signers make.
/// Nothing here offers MD5 or SHA-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// SHA-384 (FIPS 180-4).
    Sha384,
    /// SHA-512 (FIPS 180-4).
    Sha512,
}

impl DigestAlgorithm {
    /// Digest of `input` under this algorithm.
    #[must_use]
    pub fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::of(input).as_bytes().to_vec(),
            Self::Sha384 => Sha384::of(input).as_bytes().to_vec(),
            Self::Sha512 => Sha512::of(input).as_bytes().to_vec(),
        }
    }

    /// The digest algorithm `oid` names, `None` for any other than
    /// SHA-256, SHA-384 and SHA-512 (OIDs from RFC 5754 sec.2).
    #[must_use]
    pub fn from_oid(oid: oid::Oid<'_>) -> Option<Self> {
        if oid == oid::known::SHA256 {
            Some(Self::Sha256)
        } else if oid == oid::known::SHA384 {
            Some(Self::Sha384)
        } else if oid == oid::known::SHA512 {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    /// Output length in octets (FIPS 180-4 sec.1).
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => crate::digest::SHA256_LEN,
            Self::Sha384 => crate::digest::SHA384_LEN,
            Self::Sha512 => crate::digest::SHA512_LEN,
        }
    }

    /// The digest algorithm a CMS `SignerInfo` names, whose border
    /// admits the SHA-2 algorithms only.
    #[must_use]
    pub const fn from_cms(algorithm: refineid_cms::signed_data::HashAlgorithm) -> Self {
        match algorithm {
            refineid_cms::signed_data::HashAlgorithm::Sha256 => Self::Sha256,
            refineid_cms::signed_data::HashAlgorithm::Sha384 => Self::Sha384,
            refineid_cms::signed_data::HashAlgorithm::Sha512 => Self::Sha512,
        }
    }

    /// The OID for this digest algorithm.
    #[must_use]
    pub(crate) const fn oid(self) -> oid::Oid<'static> {
        match self {
            Self::Sha256 => oid::known::SHA256,
            Self::Sha384 => oid::known::SHA384,
            Self::Sha512 => oid::known::SHA512,
        }
    }

    /// The `AlgorithmIdentifier` SEQUENCE for this digest.
    ///
    /// The parameters field is absent rather than NULL: RFC 5754
    /// section 2 requires the absent form for the SHA-2 family, and
    /// some verifiers reject the NULL form.
    pub(crate) fn algorithm_identifier(self) -> Vec<u8> {
        let oid_der = match self {
            Self::Sha256 => tlv(TAG_OID, oid::known::SHA256.as_bytes()),
            Self::Sha384 => tlv(TAG_OID, oid::known::SHA384.as_bytes()),
            Self::Sha512 => tlv(TAG_OID, oid::known::SHA512.as_bytes()),
        };
        tlv(TAG_SEQUENCE, &oid_der)
    }
}

/// Which signature the card will produce over the attribute digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017).
    RsaPkcs1Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384 (RFC 8017).
    RsaPkcs1Sha384,
    /// ECDSA with SHA-256 (FIPS 186-4).
    EcdsaSha256,
    /// ECDSA with SHA-384 (FIPS 186-4).
    EcdsaSha384,
}

impl SignatureAlgorithm {
    /// The digest this signature is computed over.
    #[must_use]
    pub const fn digest_algorithm(self) -> DigestAlgorithm {
        match self {
            Self::RsaPkcs1Sha256 | Self::EcdsaSha256 => DigestAlgorithm::Sha256,
            Self::RsaPkcs1Sha384 | Self::EcdsaSha384 => DigestAlgorithm::Sha384,
        }
    }

    /// The `AlgorithmIdentifier` SEQUENCE for `signatureAlgorithm`.
    ///
    /// RSA carries an explicit NULL parameter (RFC 8017 appendix A.2.4);
    /// ECDSA omits parameters entirely (RFC 5758 section 3.2). The
    /// difference is not cosmetic -- verifiers check it.
    pub(super) fn algorithm_identifier(self) -> Vec<u8> {
        match self {
            Self::RsaPkcs1Sha256 => Self::rsa_identifier(oid::known::SHA256_WITH_RSA),
            Self::RsaPkcs1Sha384 => Self::rsa_identifier(oid::known::SHA384_WITH_RSA),
            Self::EcdsaSha256 => tlv(
                TAG_SEQUENCE,
                &tlv(TAG_OID, oid::known::ECDSA_WITH_SHA256.as_bytes()),
            ),
            Self::EcdsaSha384 => tlv(
                TAG_SEQUENCE,
                &tlv(TAG_OID, oid::known::ECDSA_WITH_SHA384.as_bytes()),
            ),
        }
    }

    /// An RSA `AlgorithmIdentifier`: OID plus the mandatory NULL.
    fn rsa_identifier(algorithm: oid::Oid<'_>) -> Vec<u8> {
        let mut body = tlv(TAG_OID, algorithm.as_bytes());
        // NULL is written as a literal pair rather than through `tlv`
        // because there is no value to pass.
        body.extend_from_slice(DER_NULL);
        tlv(TAG_SEQUENCE, &body)
    }
}

/// Whether the signed content travels inside the structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encapsulation {
    /// `eContent` omitted. The verifier is given the document
    /// separately -- what `PAdES` and `ASiC` both need, because the
    /// document is the PDF or the container entry itself.
    Detached,
    /// `eContent` carried inside the `SignedData`. Self-contained, at
    /// the cost of storing the document twice if it is also kept
    /// alongside.
    Attached,
}

/// The exact octets the card must sign.
///
/// Carries the DER SET form, which is what RFC 5652 section 5.4 signs
/// -- not the `[0]` implicit form the same attributes wear inside
/// `SignerInfo`. Keeping the two apart in the type system is the point
/// of this wrapper existing at all.
#[derive(Debug, Clone)]
pub struct ToBeSigned {
    /// Attributes as a universal SET, ready to hash.
    der: Vec<u8>,
}

impl ToBeSigned {
    /// Wrap a DER-encoded SET of signed attributes.
    pub(super) fn from_der(der: Vec<u8>) -> Self {
        Self { der }
    }

    /// The octets to hash and send to the card.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.der
    }

    /// The digest the card signs, under `algorithm`.
    #[must_use]
    pub fn digest(&self, algorithm: DigestAlgorithm) -> Vec<u8> {
        algorithm.digest(&self.der)
    }
}

/// Signing time, as the `UTCTime` CMS wants.
///
/// `YYMMDDHHMMSSZ`, which is what RFC 5652 section 11.3 requires for
/// years before 2050. The caller supplies the parts rather than a clock:
/// this crate has no ambient time source, and a signature's claimed time
/// is the caller's assertion to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningTime {
    /// Year, four digits. Must be 1950..=2049 for the `UTCTime` form.
    pub year: u16,
    /// Month, 1..=12.
    pub month: u8,
    /// Day of month, 1..=31.
    pub day: u8,
    /// Hour, 0..=23.
    pub hour: u8,
    /// Minute, 0..=59.
    pub minute: u8,
    /// Second, 0..=59.
    pub second: u8,
}

impl SigningTime {
    /// Claimed signing time read from the system clock (UTC).
    ///
    /// The GUI and CLI layers call this at click time so the
    /// service core stays deterministic. Before the epoch the
    /// clock reads zero and this reports the epoch itself.
    #[must_use]
    pub fn now() -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self::from_unix_secs(secs)
    }

    /// Calendar fields for `secs` past the Unix epoch (UTC).
    ///
    /// Howard Hinnant's days-to-civil algorithm (public domain):
    /// the day count walks the 400-year Gregorian cycle, so leap
    /// years need no table. Field widths always fit for any clock
    /// value a live system reports; the fallbacks only exist to
    /// keep the conversion total.
    #[must_use]
    pub fn from_unix_secs(secs: u64) -> Self {
        const DAYS_TO_CIVIL_SHIFT: u64 = 719_468;
        const DAYS_PER_ERA: u64 = 146_097;
        const DAYS_PER_4_YEARS: u64 = 1460;
        const DAYS_PER_CENTURY: u64 = 36_524;
        const LAST_DAY_OF_ERA: u64 = 146_096;
        const DAYS_PER_YEAR: u64 = 365;
        const YEARS_PER_ERA: u64 = 400;
        const LEAP_PERIOD_YEARS: u64 = 4;
        const YEARS_PER_CENTURY: u64 = 100;
        const MONTHS_SHIFT: u64 = 153;
        const MONTH_SCALE: u64 = 5;
        const MONTH_BIAS: u64 = 2;
        const MARCH_OFFSET: u64 = 3;
        const JAN_FEB_THRESHOLD: u64 = 10;
        const JAN_FEB_ADJUST: u64 = 9;
        const FEBRUARY: u64 = 2;
        const SECS_PER_DAY: u64 = 86_400;
        const SECS_PER_HOUR: u64 = 3600;
        const SECS_PER_MINUTE: u64 = 60;
        const EPOCH_YEAR: u16 = 1970;
        let days = secs / SECS_PER_DAY;
        let day_secs = secs % SECS_PER_DAY;
        let z = days + DAYS_TO_CIVIL_SHIFT;
        let era = z / DAYS_PER_ERA;
        let day_of_era = z - era * DAYS_PER_ERA;
        let year_of_era = (day_of_era - day_of_era / DAYS_PER_4_YEARS
            + day_of_era / DAYS_PER_CENTURY
            - day_of_era / LAST_DAY_OF_ERA)
            / DAYS_PER_YEAR;
        let mut year = year_of_era + era * YEARS_PER_ERA;
        let day_of_year = day_of_era
            - (DAYS_PER_YEAR * year_of_era + year_of_era / LEAP_PERIOD_YEARS
                - year_of_era / YEARS_PER_CENTURY);
        let month_prime = (MONTH_SCALE * day_of_year + MONTH_BIAS) / MONTHS_SHIFT;
        let day = day_of_year - (MONTHS_SHIFT * month_prime + MONTH_BIAS) / MONTH_SCALE + 1;
        let month = if month_prime < JAN_FEB_THRESHOLD {
            month_prime + MARCH_OFFSET
        } else {
            month_prime - JAN_FEB_ADJUST
        };
        if month <= FEBRUARY {
            year += 1;
        }
        Self {
            year: u16::try_from(year).unwrap_or(EPOCH_YEAR),
            month: u8::try_from(month).unwrap_or(1),
            day: u8::try_from(day).unwrap_or(1),
            hour: u8::try_from(day_secs / SECS_PER_HOUR).unwrap_or(0),
            minute: u8::try_from(day_secs / SECS_PER_MINUTE % SECS_PER_MINUTE).unwrap_or(0),
            second: u8::try_from(day_secs % SECS_PER_MINUTE).unwrap_or(0),
        }
    }

    /// Lowest year the `UTCTime` two-digit form can express unambiguously.
    const UTC_TIME_FIRST_YEAR: u16 = 1950;

    /// First year that needs `GeneralizedTime` instead.
    const UTC_TIME_LAST_YEAR: u16 = 2050;

    /// Century divisor for the two-digit year.
    const YEAR_MODULO: u16 = 100;

    /// Length of `YYMMDDHHMMSSZ`.
    const UTC_TIME_LEN: usize = 13;

    /// The `UTCTime` body, or `None` outside the representable range.
    pub(super) fn to_utc_time(self) -> Option<Vec<u8>> {
        if self.year < Self::UTC_TIME_FIRST_YEAR || self.year >= Self::UTC_TIME_LAST_YEAR {
            return None;
        }
        let two_digit_year = self.year % Self::YEAR_MODULO;
        let mut text = Vec::with_capacity(Self::UTC_TIME_LEN);
        Self::push_pair(&mut text, two_digit_year);
        Self::push_pair(&mut text, u16::from(self.month));
        Self::push_pair(&mut text, u16::from(self.day));
        Self::push_pair(&mut text, u16::from(self.hour));
        Self::push_pair(&mut text, u16::from(self.minute));
        Self::push_pair(&mut text, u16::from(self.second));
        text.push(b'Z');
        Some(text)
    }

    /// Two zero-padded ASCII digits of `value`.
    fn push_pair(out: &mut Vec<u8>, value: u16) {
        /// Radix for the decimal pair.
        const TEN: u16 = 10;
        let tens = (value / TEN) % TEN;
        let units = value % TEN;
        // `u8::try_from` cannot fail: both operands are < 10 by the
        // modulo above.
        out.push(b'0'.saturating_add(tens as u8));
        out.push(b'0'.saturating_add(units as u8));
    }
}

/// What the signature is being made over and by whom.
#[derive(Debug, Clone, Copy)]
pub struct SignerParameters<'a> {
    /// The signer's certificate, DER, as read from the card.
    pub certificate: &'a Certificate<'a>,
    /// Digest for the content and the attributes.
    pub digest_algorithm: DigestAlgorithm,
    /// Signature the card will produce.
    pub signature_algorithm: SignatureAlgorithm,
    /// Claimed signing time, if one is asserted.
    pub signing_time: Option<SigningTime>,
}
