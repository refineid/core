// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Minimal ASN.1 DER TLV encoding and X.509 DN attribute helpers.

use refineid_cms::x509::Name;

/// ASN.1 DER tag for `INTEGER` (X.690 s8.3; universal 2). Used to
/// rebuild the [`crate::ck::CKA_SERIAL_NUMBER`] TLV from the parsed value bytes.
pub(super) const DER_TAG_INTEGER: u8 = 0x02;
/// ASN.1 DER tag for `OCTET STRING` (X.690 s8.7; universal 4). Wraps
/// the SEC1 point for [`crate::ck::CKA_EC_POINT`].
pub(super) const DER_TAG_OCTET_STRING: u8 = 0x04;
/// X.690 section 8.1.3.5, long form bit in the first length octet.
const DER_LONG_FORM: u8 = 0x80;

/// `commonName` OID (X.520, 2.5.4.3).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// `serialNumber` OID (X.520, 2.5.4.5).
pub(super) const OID_SERIAL_NUMBER: &[u8] = &[0x55, 0x04, 0x05];

/// Extract the first string value of the DN attribute identified by `wanted_oid`.
pub(super) fn extract_dn_attribute(name: &Name<'_>, wanted_oid: &[u8]) -> Option<String> {
    use spki::der::asn1::AnyRef;
    use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    let der = name.to_der();
    let name = AnyRef::from_der(&der).ok()?;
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

/// Extract the `commonName` (`2.5.4.3`) attribute from an X.509 `Name`.
pub(super) fn extract_common_name(name: &Name<'_>) -> Option<String> {
    extract_dn_attribute(name, OID_COMMON_NAME)
}

/// Minimal definite length, X.690 sections 8.1.3 and 10.1.
pub(super) fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if let Ok(short) = u8::try_from(len)
        && short < DER_LONG_FORM
    {
        out.push(short);
        return;
    }
    let bytes = len.to_be_bytes();
    let octets = &bytes[len.leading_zeros() as usize / u8::BITS as usize..];
    out.push(DER_LONG_FORM | octets.len() as u8);
    out.extend_from_slice(octets);
}

fn encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    push_der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Rebuild a DER `INTEGER` TLV from the certificate's serial value
/// bytes (`Certificate::serial_der` yields the INTEGER contents only,
/// no tag/length). NSS matches [`crate::ck::CKA_SERIAL_NUMBER`] against the full
/// TLV.
pub(super) fn der_integer(value: &[u8]) -> Vec<u8> {
    encode(DER_TAG_INTEGER, value)
}

/// Wrap a SEC1 EC point in a DER `OCTET STRING` TLV for [`crate::ck::CKA_EC_POINT`]
/// per PKCS#11 v2.40 s2.3.4.
pub(super) fn der_octet_string(value: &[u8]) -> Vec<u8> {
    encode(DER_TAG_OCTET_STRING, value)
}
