// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Canonical XML escaping, URI path encoding, and ECDSA signature conversion.

use crate::ber::{BerTlv, Integer, Sequence};

/// Percent-encode a container entry name for use as a reference URI.
///
/// The name goes into `ds:Reference/@URI`, which RFC 3986 reads as a
/// URI and not as a file name. `a#b.txt` unencoded is the URI `a` with
/// the fragment `b.txt`, so a verifier digests the wrong file or none;
/// `?`, space and `%` mislead in the same way. Only the unreserved set
/// plus `/` survives, which leaves ordinary names untouched.
pub(crate) fn percent_encode_path(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for byte in name.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/');
        if unreserved {
            out.push(char::from(byte));
        } else {
            let _ignored = core::fmt::Write::write_str(&mut out, &format!("%{byte:02X}"));
        }
    }
    out
}

/// Escape an attribute value the way canonicalisation would write it.
///
/// `&`, `<` and `"`, plus the three whitespace characters a parser would
/// otherwise fold into spaces. Deliberately *not* `>` or `'`: both are
/// legal raw in an attribute value, and a canonicaliser writes them raw.
/// Escaping them anyway yields valid XML whose canonical form differs
/// from what was written -- which is the one failure this module exists
/// to prevent.
pub(crate) fn escape_attribute(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
    out
}

/// Escape text content the way canonicalisation would write it.
///
/// `&`, `<`, `>` and carriage return. `>` is escaped here and not in an
/// attribute value; the asymmetry is in `Canonical XML 1.0 sec.2.3` and
/// is not a mistake.
pub(super) fn escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
    out
}

/// Convert a DER ECDSA signature to the `r || s` form XML signatures use.
///
/// CMS carries `SEQUENCE { r INTEGER, s INTEGER }`; XML-DSig carries the
/// two coordinates concatenated, each left-padded to the field size
/// (RFC 4051 sec.2.3). Cards and PKCS#11 return the DER form, so this
/// sits between them and [`super::SignaturePlan::finish`].
///
/// `coordinate_octets` is the field size of the curve the key is on --
/// 32 for P-256, 48 for P-384 -- and must come from the key, not from
/// the digest: a P-384 key signing a SHA-256 digest is legal and would
/// be padded wrongly if inferred.
///
/// Returns `None` if `der` is not a two-INTEGER SEQUENCE, or if either
/// coordinate does not fit in `coordinate_octets`.
#[must_use]
pub fn ecdsa_signature_to_xml(der: &[u8], coordinate_octets: usize) -> Option<Vec<u8>> {
    /// Two coordinates (`r` and `s`) concatenated in XML-DSig ECDSA signatures (RFC 4051 sec.2.3).
    const ECDSA_COORDINATE_COUNT: usize = 2;
    /// Leading zero octet padding a positive DER INTEGER whose high bit is set (ITU-T X.690 sec.8.3.2).
    const DER_INTEGER_SIGN_PAD: u8 = 0x00;
    /// Most-significant-bit mask testing the two's-complement sign bit (ITU-T X.690 sec.8.3.2).
    const DER_SIGN_BIT_MASK: u8 = 0x80;

    let sequence = BerTlv::<Sequence>::parse_exact(der).ok()?;
    let mut children = sequence.iter_children();
    let r = children.next()?.ok()?.expect::<Integer>().ok()?;
    let s = children.next()?.ok()?.expect::<Integer>().ok()?;
    if children.next().is_some() {
        return None;
    }

    let mut out = Vec::with_capacity(coordinate_octets.saturating_mul(ECDSA_COORDINATE_COUNT));
    for coordinate in [r, s] {
        let raw = coordinate.value();
        let magnitude = match raw {
            // Empty INTEGER or negative sign bit is invalid for positive ECDSA coordinates.
            [] => return None,
            [DER_INTEGER_SIGN_PAD, first, ..] if first & DER_SIGN_BIT_MASK != 0 => &raw[1..],
            [DER_INTEGER_SIGN_PAD, ..] => return None,
            [first, ..] if first & DER_SIGN_BIT_MASK != 0 => return None,
            whole => whole,
        };
        // Reject zero coordinates (`r = 0` or `s = 0` is invalid per FIPS 186-5).
        if magnitude.iter().all(|&byte| byte == 0) {
            return None;
        }
        let pad = coordinate_octets.checked_sub(magnitude.len())?;
        out.extend(core::iter::repeat_n(0_u8, pad));
        out.extend_from_slice(magnitude);
    }
    Some(out)
}
