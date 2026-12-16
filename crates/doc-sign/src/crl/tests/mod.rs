// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{Crl, CrlError, CrlReason, RevokedEntry, X509Error};

pub(super) use crate::identity::CertSerial;

pub(super) use core::str::FromStr as _;

pub(super) use refineid_cms::oid::Oid;

pub(super) use spki::AlgorithmIdentifierOwned;

pub(super) use spki::der::Encode as _;

pub(super) use spki::der::asn1::{Any, BitString, ObjectIdentifier, OctetString, UtcTime};

pub(super) use spki::der::{DateTime, Decode as _, Reader as _, SliceReader, Tag};

pub(super) use x509_cert::certificate::Version;

pub(super) use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};

pub(super) use x509_cert::ext::Extension;

pub(super) use x509_cert::name::Name;

pub(super) use x509_cert::serial_number::SerialNumber;

pub(super) use x509_cert::time::Time;

mod part_1;

const CRL_YEAR: u16 = 2026;
const THIS_UPDATE_MONTH: u8 = 5;
const NEXT_UPDATE_MONTH: u8 = 6;
const UPDATE_DAY: u8 = 20;
const UPDATE_HOUR: u8 = 12;
const DEFAULT_REVOKED_SERIAL_ID: u8 = 6;

/// One revoked-cert row for [`build_crl`], in our domain types.
struct RevokedFixture {
    /// The revoked cert's serial number.
    serial: CertSerial,
    /// When it was revoked.
    revoked_at: DateTime,
    /// Optional `CRLReason`.
    reason: Option<CrlReason>,
}

/// A distinct cert serial for fixtures. The value is arbitrary
/// -- only its uniqueness matters, since the CRL logic keys on
/// serial *equality*, not on any particular serial.
fn fixture_serial(n: u8) -> CertSerial {
    CertSerial::from_bytes(vec![n])
}

/// Wrap a [`DateTime`] as a `UTCTime`-encoded `Time` for the
/// x509-cert CRL encoder.
fn as_utc(dt: DateTime) -> Time {
    Time::UtcTime(UtcTime::from_date_time(dt).expect("fixture date in the UTCTime window"))
}

/// A `UTCTime` at the given civil-time components.
fn at(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Time {
    as_utc(DateTime::new(year, month, day, hour, minute, second).expect("valid fixture date"))
}

/// Build a CRL DER blob from typed fixtures via x509-cert's
/// `CertificateList` encoder -- no hand-assembled ASN.1 bytes.
fn build_crl(entries: &[RevokedFixture], with_next_update: bool) -> Vec<u8> {
    build_crl_with(CrlShape {
        entries,
        with_next_update,
        ..CrlShape::default()
    })
}

/// What [`build_crl_with`] varies beyond the revoked rows.
#[derive(Default)]
struct CrlShape<'a> {
    /// The revoked rows.
    entries: &'a [RevokedFixture],
    /// Whether `nextUpdate` is present.
    with_next_update: bool,
    /// `crlExtensions`, when present.
    crl_extensions: Option<Vec<Extension>>,
    /// Extensions every revoked row carries besides `reasonCode`.
    entry_extensions: Vec<Extension>,
    /// The signature BIT STRING's unused-bits count.
    unused_bits: u8,
}

/// Build a CRL DER blob of `shape` via x509-cert's encoder.
fn build_crl_with(shape: CrlShape<'_>) -> Vec<u8> {
    let CrlShape {
        entries,
        with_next_update,
        crl_extensions,
        entry_extensions,
        unused_bits,
    } = shape;
    let sig_alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
        parameters: None,
    };
    let revoked: Vec<RevokedCert> = entries
        .iter()
        .map(|e| RevokedCert {
            serial_number: SerialNumber::new(e.serial.as_bytes()).expect("fixture serial encodes"),
            revocation_date: as_utc(e.revoked_at),
            crl_entry_extensions: {
                let mut extensions = entry_extensions.clone();
                extensions.extend(e.reason.map(|r| {
                    let enumerated = Any::new(Tag::Enumerated, vec![r.code()])
                        .expect("reason code fits an ENUMERATED");
                    extension_with(
                        super::OID_CRL_REASONS,
                        false,
                        &enumerated.to_der().expect("ENUMERATED encodes to DER"),
                    )
                }));
                (!extensions.is_empty()).then_some(extensions)
            },
        })
        .collect();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: sig_alg.clone(),
        issuer: Name::from_str("CN=Issuer").expect("issuer name parses"),
        this_update: at(CRL_YEAR, THIS_UPDATE_MONTH, UPDATE_DAY, UPDATE_HOUR, 0, 0),
        next_update: with_next_update
            .then(|| at(CRL_YEAR, NEXT_UPDATE_MONTH, UPDATE_DAY, UPDATE_HOUR, 0, 0)),
        revoked_certificates: (!revoked.is_empty()).then_some(revoked),
        crl_extensions,
    };
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::new(unused_bits, b"sig").expect("signature bits encode"),
    }
    .to_der()
    .expect("fixture CRL encodes to DER")
}

/// An extension whose `extnValue` wraps `value_der`.
fn extension_with(extn_id: ObjectIdentifier, critical: bool, value_der: &[u8]) -> Extension {
    Extension {
        extn_id,
        critical,
        extn_value: OctetString::new(value_der.to_vec()).expect("value fits an OCTET STRING"),
    }
}

/// The crate's OID constant as the encoder's identifier type.
fn identifier(oid: Oid<'static>) -> ObjectIdentifier {
    ObjectIdentifier::from_bytes(oid.as_bytes()).expect("crate OID constants are well formed")
}

/// An extension `oid` carrying an INTEGER, as `cRLNumber` and
/// `deltaCRLIndicator` (`BaseCRLNumber`) do.
fn integer_extension(oid: Oid<'static>, critical: bool) -> Extension {
    let number: u32 = 1;
    extension_with(
        identifier(oid),
        critical,
        &number.to_der().expect("INTEGER encodes"),
    )
}

/// An extension `oid` carrying an empty SEQUENCE, which is an
/// `IssuingDistributionPoint` with every field at its default.
fn sequence_extension(oid: ObjectIdentifier, critical: bool) -> Extension {
    let empty = Any::new(Tag::Sequence, Vec::new()).expect("empty SEQUENCE builds");
    extension_with(oid, critical, &empty.to_der().expect("SEQUENCE encodes"))
}

/// An extension this reader does not know: X.509's
/// `expiredCertsOnCRL`, which issuers publish non-critical.
fn unlisted_extension(critical: bool) -> Extension {
    sequence_extension(
        ObjectIdentifier::new_unwrap(UNLISTED_EXTENSION_OID),
        critical,
    )
}

/// `expiredCertsOnCRL` (ITU-T X.509 sec.9.6.2.9).
const UNLISTED_EXTENSION_OID: &str = "2.5.29.60";

/// `certificateIssuer`, the indirect-CRL entry extension (RFC
/// 5280 sec.5.3.3), which MUST be critical.
const CERTIFICATE_ISSUER_OID: &str = "2.5.29.29";

/// A CRL with one revoked row and `crl_extensions`.
fn crl_with_extensions(crl_extensions: Vec<Extension>) -> Vec<u8> {
    build_crl_with(CrlShape {
        entries: &[revoked_row()],
        with_next_update: true,
        crl_extensions: Some(crl_extensions),
        ..CrlShape::default()
    })
}

/// One revoked row without a reason.
fn revoked_row() -> RevokedFixture {
    RevokedFixture {
        serial: fixture_serial(DEFAULT_REVOKED_SERIAL_ID),
        revoked_at: DateTime::new(CRL_YEAR, 1, 1, 0, 0, 0).expect("valid"),
        reason: None,
    }
}

/// `IssuingDistributionPoint.indirectCRL [4] IMPLICIT BOOLEAN`
/// (RFC 5280 sec.5.2.5).
const IDP_INDIRECT_CRL: u32 = 4;

/// DER BOOLEAN TRUE (X.690 sec.11.1).
const DER_TRUE: u8 = 0xFF;

/// `der` as a v1 CRL: its `version` field removed.
fn without_version(der: &[u8]) -> Vec<u8> {
    with_tbs_fields(der, |fields| {
        fields.remove(0);
    })
}

/// The top-level TLVs of a SEQUENCE's value.
fn sequence_fields(der: &[u8]) -> Vec<Vec<u8>> {
    let outer = Any::from_der(der).expect("a SEQUENCE");
    let mut reader = SliceReader::new(outer.value()).expect("SEQUENCE body");
    let mut fields = Vec::new();
    while !reader.is_finished() {
        fields.push(reader.tlv_bytes().expect("a field").to_vec());
    }
    fields
}

/// A SEQUENCE whose value is `fields` in order.
fn sequence_of(fields: &[Vec<u8>]) -> Vec<u8> {
    Any::new(Tag::Sequence, fields.concat())
        .expect("SEQUENCE builds")
        .to_der()
        .expect("SEQUENCE encodes")
}

/// `der` with its `tbsCertList` fields rewritten by `edit`.
fn with_tbs_fields(der: &[u8], edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let mut outer = sequence_fields(der);
    let mut tbs = sequence_fields(&outer[0]);
    edit(&mut tbs);
    outer[0] = sequence_of(&tbs);
    sequence_of(&outer)
}
