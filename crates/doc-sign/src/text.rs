// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Tiny text-codec helpers shared across CLI modules: PEM `CERTIFICATE`
//! auto-detect (RFC 7468) over [`crate::base64`] and RFC 3339 timestamp
//! formatting.

/// ITU-T X.690 section 8.9, DER SEQUENCE tag byte (universal class, constructed, tag 16).
/// A DER-encoded `Certificate`, `SubjectPublicKeyInfo`, etc. all
/// start with this byte.
const DER_SEQUENCE_TAG: u8 = 0x30;

/// Certificate input after removal of its RFC 7468 envelope, if any.
/// Neither branch establishes that the bytes form a valid certificate.
/// Pass them to the X.509 parser before accessing certificate fields.
#[derive(PartialEq, Eq)]
pub enum UnvalidatedCertificate<'a> {
    /// Raw input beginning with a SEQUENCE tag.
    Der(&'a [u8]),
    /// Decoded body of a CERTIFICATE block.
    Pem(Vec<u8>),
}

impl<'a> UnvalidatedCertificate<'a> {
    /// Decode the envelope once, retaining the original wire form.
    #[must_use]
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.first() == Some(&DER_SEQUENCE_TAG) {
            return Some(Self::Der(bytes));
        }
        let s = core::str::from_utf8(bytes).ok()?;
        let begin_marker = "-----BEGIN CERTIFICATE-----";
        let end_marker = "-----END CERTIFICATE-----";
        let begin = s.find(begin_marker)?;
        let body_start = begin.checked_add(begin_marker.len())?;
        let tail = s.get(begin..)?;
        let end_offset = tail.find(end_marker)?;
        let body_end = begin.checked_add(end_offset)?;
        if body_end < body_start {
            return None;
        }
        let body = s.get(body_start..body_end)?;
        let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        crate::base64::decode(&cleaned).ok().map(Self::Pem)
    }

    /// Take the input for a separate X.509 parse.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Der(bytes) => bytes.to_vec(),
            Self::Pem(bytes) => bytes,
        }
    }
}

/// Decode a certificate envelope for the X.509 parser.
pub(crate) fn decode_cert_pem_or_der(bytes: &[u8]) -> Option<Vec<u8>> {
    UnvalidatedCertificate::decode(bytes).map(UnvalidatedCertificate::into_bytes)
}

/// Render a [`DateTime`](refineid_cms::x509::DateTime) as
/// RFC 3339 `YYYY-MM-DDTHH:MM:SSZ` for the `card`/`cert` reports.
///
/// The trailing `Z` is fixed: `der::DateTime` is always UTC (RFC
/// 5280 sec.4.1.2.5 -- certs encode `UTCTime` / `GeneralizedTime`
/// in UTC). Zero-padding keeps report columns aligned.
#[must_use]
#[expect(
    dead_code,
    reason = "timestamp rendering for the GUI Verify/Documents report lands with the Documents tab; the unfulfilled expectation will flag this for removal at wiring"
)]
pub(crate) fn fmt_rfc3339(t: refineid_cms::x509::DateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minutes(),
        t.seconds()
    )
}

#[cfg(test)]
mod tests;
