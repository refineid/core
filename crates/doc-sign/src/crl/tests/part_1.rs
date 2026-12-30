// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Any, CERTIFICATE_ISSUER_OID, CRL_YEAR, Crl, CrlError, CrlReason, CrlShape,
    DEFAULT_REVOKED_SERIAL_ID, DER_TRUE, DateTime, IDP_INDIRECT_CRL, NEXT_UPDATE_MONTH,
    ObjectIdentifier, OctetString, RevokedEntry, RevokedFixture, THIS_UPDATE_MONTH, Tag,
    UPDATE_DAY, UPDATE_HOUR, Version, X509Error, build_crl, build_crl_with, crl_with_extensions,
    extension_with, fixture_serial, identifier, integer_extension, revoked_row, sequence_extension,
    sequence_fields, sequence_of, unlisted_extension, with_tbs_fields, without_version,
};
use spki::der::Encode as _;

const SERIAL_ID_B: u8 = 2;
const SERIAL_ID_FIND: u8 = 3;
const SERIAL_ID_NO_NEXT_UPDATE: u8 = 4;
const SERIAL_ID_SUPERSEDED: u8 = 5;
const SERIAL_ID_ABSENT: u8 = 9;
const MARCH: u8 = 3;
const MARCH_DAY: u8 = 15;
const MARCH_HOUR: u8 = 10;
const MARCH_MINUTE: u8 = 30;
const EXPECTED_ENTRY_COUNT: usize = 2;
const FEBRUARY: u8 = 2;
const FEBRUARY_HOUR: u8 = 8;
const NON_SEQUENCE_INTEGER_VALUE: u8 = 5;
const SUPERSEDED_DAY: u8 = 21;
const SUPERSEDED_HOUR: u8 = 5;
const SUPERSEDED_MINUTE: u8 = 42;
const SUPERSEDED_SECOND: u8 = 53;
const EXPECTED_SUPERSEDED_DISPLAY: &str = "superseded (0x04)";
const UNASSIGNED_REASON_CODE: u8 = 7;
const TBS_NEXT_UPDATE_FIELD_INDEX: usize = 4;
const TBS_REVOKED_LIST_FIELD_INDEX: usize = 5;

#[test]
fn parses_crl_with_next_update_and_revoked_list() {
    let serial_a = fixture_serial(1);
    let serial_b = fixture_serial(SERIAL_ID_B);
    let der = build_crl(
        &[
            RevokedFixture {
                serial: serial_a.clone(),
                revoked_at: DateTime::new(CRL_YEAR, 1, 1, 0, 0, 0).expect("valid"),
                reason: None,
            },
            RevokedFixture {
                serial: serial_b.clone(),
                revoked_at: DateTime::new(CRL_YEAR, MARCH, MARCH_DAY, MARCH_HOUR, MARCH_MINUTE, 0)
                    .expect("valid"),
                reason: None,
            },
        ],
        true,
    );
    let crl = Crl::parse(&der).expect("parses");
    assert_eq!(
        crl.this_update,
        DateTime::new(CRL_YEAR, THIS_UPDATE_MONTH, UPDATE_DAY, UPDATE_HOUR, 0, 0).expect("valid")
    );
    assert_eq!(
        crl.next_update,
        Some(
            DateTime::new(CRL_YEAR, NEXT_UPDATE_MONTH, UPDATE_DAY, UPDATE_HOUR, 0, 0)
                .expect("valid")
        )
    );
    let entries: Vec<RevokedEntry> = crl.entries().collect();
    assert_eq!(entries.len(), EXPECTED_ENTRY_COUNT);
    assert_eq!(entries[0].serial, serial_a);
    assert_eq!(entries[1].serial, serial_b);
    assert_eq!(entries[1].revocation_date.month(), MARCH);
}

#[test]
fn find_serial_returns_entry_when_present() {
    let serial = fixture_serial(SERIAL_ID_FIND);
    let der = build_crl(
        &[RevokedFixture {
            serial: serial.clone(),
            revoked_at: DateTime::new(CRL_YEAR, FEBRUARY, 1, FEBRUARY_HOUR, 0, 0).expect("valid"),
            reason: None,
        }],
        true,
    );
    let crl = Crl::parse(&der).expect("parses");
    let entry = crl.find_serial(&serial).expect("found");
    assert_eq!(entry.revocation_date.year(), CRL_YEAR);
    assert_eq!(entry.revocation_date.month(), FEBRUARY);
    assert_eq!(entry.revocation_date.day(), 1);
    assert!(entry.reason.is_none());
    let absent = fixture_serial(SERIAL_ID_ABSENT);
    assert!(crl.find_serial(&absent).is_none());
}

#[test]
fn handles_crl_without_next_update() {
    let serial = fixture_serial(SERIAL_ID_NO_NEXT_UPDATE);
    let der = build_crl(
        &[RevokedFixture {
            serial: serial.clone(),
            revoked_at: DateTime::new(CRL_YEAR, 1, 1, 0, 0, 0).expect("valid"),
            reason: None,
        }],
        false,
    );
    let crl = Crl::parse(&der).expect("parses");
    assert!(crl.next_update.is_none());
    assert!(crl.find_serial(&serial).is_some());
}

#[test]
fn handles_empty_revocation_list() {
    let der = build_crl(&[], true);
    let crl = Crl::parse(&der).expect("parses");
    assert_eq!(crl.entries().count(), 0);
    // The list is empty, so a lookup for any serial must miss.
    let any_serial = fixture_serial(SERIAL_ID_ABSENT);
    assert!(crl.find_serial(&any_serial).is_none());
}

#[test]
fn rejects_non_sequence_outer() {
    // A bare INTEGER TLV: a valid DER element that is not the
    // CertificateList SEQUENCE the parser requires.
    let bad = Any::new(Tag::Integer, vec![NON_SEQUENCE_INTEGER_VALUE])
        .expect("INTEGER fixture builds")
        .to_der()
        .expect("INTEGER fixture encodes to DER");
    let err = Crl::parse(&bad).expect_err("non-SEQUENCE outer is rejected");
    assert!(matches!(
        err,
        CrlError::Malformed(X509Error::UnexpectedStructure(_))
    ));
}

/// reasonCode = superseded (RFC 5280 sec.5.3.1) -- DVV uses this
/// on FINEID card swaps.
#[test]
fn find_serial_surfaces_superseded_reason() {
    let serial = fixture_serial(SERIAL_ID_SUPERSEDED);
    let der = build_crl(
        &[RevokedFixture {
            serial: serial.clone(),
            revoked_at: DateTime::new(
                CRL_YEAR,
                THIS_UPDATE_MONTH,
                SUPERSEDED_DAY,
                SUPERSEDED_HOUR,
                SUPERSEDED_MINUTE,
                SUPERSEDED_SECOND,
            )
            .expect("valid"),
            reason: Some(CrlReason::Superseded),
        }],
        true,
    );
    let crl = Crl::parse(&der).expect("parses");
    let entry = crl.find_serial(&serial).expect("found");
    assert_eq!(entry.reason, Some(CrlReason::Superseded));
}

#[test]
fn crl_reason_renders_name_and_code() {
    assert_eq!(
        CrlReason::Superseded.to_string(),
        EXPECTED_SUPERSEDED_DISPLAY
    );
    assert_eq!(CrlReason::from_code(UNASSIGNED_REASON_CODE), None);
}

#[test]
fn delta_crl_is_refused() {
    for critical in [true, false] {
        let der = crl_with_extensions(vec![integer_extension(
            crate::oids::DELTA_CRL_INDICATOR,
            critical,
        )]);
        assert_eq!(Crl::parse(&der).err(), Some(CrlError::Delta));
    }
}

#[test]
fn scoped_crl_is_refused() {
    for critical in [true, false] {
        let der = crl_with_extensions(vec![sequence_extension(
            identifier(crate::oids::ISSUING_DISTRIBUTION_POINT),
            critical,
        )]);
        assert_eq!(Crl::parse(&der).err(), Some(CrlError::Scoped));
    }
}

#[test]
fn an_indirect_crl_is_refused() {
    let indirect = Any::new(
        Tag::ContextSpecific {
            constructed: false,
            number: spki::der::TagNumber(IDP_INDIRECT_CRL),
        },
        vec![DER_TRUE],
    )
    .expect("indirectCRL builds")
    .to_der()
    .expect("indirectCRL encodes");
    let point = Any::new(Tag::Sequence, indirect).expect("IssuingDistributionPoint builds");
    for critical in [true, false] {
        let der = crl_with_extensions(vec![extension_with(
            identifier(crate::oids::ISSUING_DISTRIBUTION_POINT),
            critical,
            &point.to_der().expect("IssuingDistributionPoint encodes"),
        )]);
        assert_eq!(Crl::parse(&der).err(), Some(CrlError::Scoped));
    }
}

#[test]
fn unknown_critical_extension_is_refused() {
    let der = crl_with_extensions(vec![unlisted_extension(true)]);
    assert_eq!(
        Crl::parse(&der).err(),
        Some(CrlError::UnsupportedCriticalExtension)
    );
    let der = crl_with_extensions(vec![unlisted_extension(false)]);
    Crl::parse(&der).expect("the same extension non-critical is passed over");
}

#[test]
fn crl_number_and_aki_parse() {
    let key_identifier =
        OctetString::new(b"key".to_vec()).expect("key identifier fits an OCTET STRING");
    let aki = Any::new(
        Tag::Sequence,
        Any::new(
            Tag::ContextSpecific {
                constructed: false,
                number: spki::der::TagNumber(0),
            },
            key_identifier.as_bytes().to_vec(),
        )
        .expect("keyIdentifier builds")
        .to_der()
        .expect("keyIdentifier encodes"),
    )
    .expect("AuthorityKeyIdentifier builds");
    let der = crl_with_extensions(vec![
        extension_with(
            identifier(crate::oids::AUTHORITY_KEY_IDENTIFIER),
            false,
            &aki.to_der().expect("AuthorityKeyIdentifier encodes"),
        ),
        integer_extension(crate::oids::CRL_NUMBER, false),
        unlisted_extension(false),
    ]);
    let crl = Crl::parse(&der).expect("a complete CRL with non-critical extensions parses");
    assert!(
        crl.find_serial(&fixture_serial(DEFAULT_REVOKED_SERIAL_ID))
            .is_some()
    );
}

#[test]
fn critical_profile_extensions_are_refused() {
    for oid in [
        crate::oids::CRL_NUMBER,
        crate::oids::AUTHORITY_KEY_IDENTIFIER,
        crate::oids::FRESHEST_CRL,
    ] {
        let der = crl_with_extensions(vec![sequence_extension(identifier(oid), true)]);
        assert_eq!(
            Crl::parse(&der).err(),
            Some(CrlError::UnsupportedCriticalExtension)
        );
    }
    let der = crl_with_extensions(vec![sequence_extension(
        identifier(crate::oids::FRESHEST_CRL),
        false,
    )]);
    Crl::parse(&der).expect("a non-critical freshestCRL leaves the list complete");
}

#[test]
fn v1_crl_without_extensions_parses() {
    let der = without_version(&build_crl(&[revoked_row()], true));
    let crl = Crl::parse(&der).expect("a v1 CRL without extensions parses");
    assert!(
        crl.find_serial(&fixture_serial(DEFAULT_REVOKED_SERIAL_ID))
            .is_some()
    );
}

#[test]
fn v1_crl_with_extensions_is_refused() {
    let with_crl_extensions = without_version(&crl_with_extensions(vec![integer_extension(
        crate::oids::CRL_NUMBER,
        false,
    )]));
    let rows = [RevokedFixture {
        reason: Some(CrlReason::KeyCompromise),
        ..revoked_row()
    }];
    let with_entry_extensions = without_version(&build_crl(&rows, true));
    for der in [with_crl_extensions, with_entry_extensions] {
        assert!(matches!(
            Crl::parse(&der),
            Err(CrlError::Malformed(X509Error::UnexpectedStructure(_)))
        ));
    }
}

#[test]
fn version_other_than_v2_is_refused() {
    let v1_explicit = Version::V1.to_der().expect("Version encodes");
    let der = with_tbs_fields(&build_crl(&[revoked_row()], true), |fields| {
        fields[0] = v1_explicit;
    });
    assert!(matches!(
        Crl::parse(&der),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(_)))
    ));
}

#[test]
fn critical_entry_extension_is_refused() {
    let rows = [RevokedFixture {
        reason: Some(CrlReason::KeyCompromise),
        ..revoked_row()
    }];
    let shape = |critical| CrlShape {
        entries: &rows,
        with_next_update: true,
        entry_extensions: vec![sequence_extension(
            ObjectIdentifier::new_unwrap(CERTIFICATE_ISSUER_OID),
            critical,
        )],
        ..CrlShape::default()
    };
    assert_eq!(
        Crl::parse(&build_crl_with(shape(true))).err(),
        Some(CrlError::UnsupportedCriticalEntryExtension)
    );
    let crl_der = build_crl_with(shape(false));
    let crl = Crl::parse(&crl_der).expect("a non-critical entry extension is passed over");
    let entry = crl
        .find_serial(&fixture_serial(DEFAULT_REVOKED_SERIAL_ID))
        .expect("found");
    assert_eq!(entry.reason, Some(CrlReason::KeyCompromise));
}

#[test]
fn nonzero_unused_bits_is_refused() {
    let der = build_crl_with(CrlShape {
        with_next_update: true,
        unused_bits: 1,
        ..CrlShape::default()
    });
    assert!(matches!(
        Crl::parse(&der),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(_)))
    ));
}

#[test]
fn repeated_revoked_list_is_refused() {
    let der = build_crl(&[revoked_row()], true);
    // version, signature, issuer, thisUpdate, nextUpdate, revoked.
    let empty_list = sequence_of(&[]);
    let doubled = with_tbs_fields(&der, |fields| fields.push(empty_list));
    let listed = with_tbs_fields(&der, |fields| {
        fields.truncate(TBS_REVOKED_LIST_FIELD_INDEX + 1);
    });
    Crl::parse(&listed).expect("the unedited fields parse");
    assert!(matches!(
        Crl::parse(&doubled),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(_)))
    ));
}

#[test]
fn next_update_after_revoked_list_is_refused() {
    let der = build_crl(&[revoked_row()], true);
    // version, signature, issuer, thisUpdate, nextUpdate, revoked.
    let reordered = with_tbs_fields(&der, |fields| {
        fields.swap(TBS_NEXT_UPDATE_FIELD_INDEX, TBS_NEXT_UPDATE_FIELD_INDEX + 1);
    });
    assert!(matches!(
        Crl::parse(&reordered),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(_)))
    ));
}

#[test]
fn undecodable_revoked_entry_is_refused() {
    let der = build_crl(&[revoked_row()], true);
    let tbs = sequence_fields(&sequence_fields(&der)[0]);
    let rows = sequence_fields(&tbs[TBS_REVOKED_LIST_FIELD_INDEX]);
    // A row of only a serial: no revocationDate.
    let row = sequence_of(&[sequence_fields(&rows[0]).remove(0)]);
    let truncated = with_tbs_fields(&der, |fields| {
        fields[TBS_REVOKED_LIST_FIELD_INDEX] = sequence_of(&[row]);
    });
    assert!(matches!(
        Crl::parse(&truncated),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(_)))
    ));
}

#[test]
fn the_reserved_crl_reason_code_is_not_a_rust_discriminant_gap() {
    // Public enum order and RFC 5280 section 5.3.1 wire assignments.
    const CASES: &[(CrlReason, u8, u8)] = &[
        (CrlReason::RemoveFromCrl, 7, 8),
        (CrlReason::PrivilegeWithdrawn, 8, 9),
        (CrlReason::AaCompromise, 9, 10),
    ];
    for &(reason, ordinal, wire) in CASES {
        assert_eq!(reason as u8, ordinal);
        assert_eq!(reason.code(), wire);
        assert_eq!(CrlReason::from_code(wire), Some(reason));
    }
}
