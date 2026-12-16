// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn parses_crl_with_next_update_and_revoked_list() {
    let serial_a = fixture_serial(1);
    let serial_b = fixture_serial(2);
    let der = build_crl(
        &[
            RevokedFixture {
                serial: serial_a.clone(),
                revoked_at: DateTime::new(2026, 1, 1, 0, 0, 0).expect("valid"),
                reason: None,
            },
            RevokedFixture {
                serial: serial_b.clone(),
                revoked_at: DateTime::new(2026, 3, 15, 10, 30, 0).expect("valid"),
                reason: None,
            },
        ],
        true,
    );
    let crl = Crl::parse(&der).expect("parses");
    assert_eq!(
        crl.this_update,
        DateTime::new(2026, 5, 20, 12, 0, 0).expect("valid")
    );
    assert_eq!(
        crl.next_update,
        Some(DateTime::new(2026, 6, 20, 12, 0, 0).expect("valid"))
    );
    let entries: Vec<RevokedEntry> = crl.entries().collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].serial, serial_a);
    assert_eq!(entries[1].serial, serial_b);
    assert_eq!(entries[1].revocation_date.month(), 3);
}

#[test]
fn find_serial_returns_entry_when_present() {
    let serial = fixture_serial(3);
    let der = build_crl(
        &[RevokedFixture {
            serial: serial.clone(),
            revoked_at: DateTime::new(2026, 2, 1, 8, 0, 0).expect("valid"),
            reason: None,
        }],
        true,
    );
    let crl = Crl::parse(&der).expect("parses");
    let entry = crl.find_serial(&serial).expect("found");
    assert_eq!(entry.revocation_date.year(), 2026);
    assert_eq!(entry.revocation_date.month(), 2);
    assert_eq!(entry.revocation_date.day(), 1);
    assert!(entry.reason.is_none());
    let absent = fixture_serial(9);
    assert!(crl.find_serial(&absent).is_none());
}

#[test]
fn handles_crl_without_next_update() {
    let serial = fixture_serial(4);
    let der = build_crl(
        &[RevokedFixture {
            serial: serial.clone(),
            revoked_at: DateTime::new(2026, 1, 1, 0, 0, 0).expect("valid"),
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
    let any_serial = fixture_serial(9);
    assert!(crl.find_serial(&any_serial).is_none());
}

#[test]
fn rejects_non_sequence_outer() {
    // A bare INTEGER TLV: a valid DER element that is not the
    // CertificateList SEQUENCE the parser requires.
    let bad = Any::new(Tag::Integer, vec![5])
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
    let serial = fixture_serial(5);
    let der = build_crl(
        &[RevokedFixture {
            serial: serial.clone(),
            revoked_at: DateTime::new(2026, 5, 21, 5, 42, 53).expect("valid"),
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
    assert_eq!(CrlReason::Superseded.to_string(), "superseded (0x04)");
    assert_eq!(CrlReason::from_code(7), None);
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
    assert!(crl.find_serial(&fixture_serial(6)).is_some());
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
    assert!(crl.find_serial(&fixture_serial(6)).is_some());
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
    let entry = crl.find_serial(&fixture_serial(6)).expect("found");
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
    let revoked_at = 5;
    let empty_list = sequence_of(&[]);
    let doubled = with_tbs_fields(&der, |fields| fields.push(empty_list));
    let listed = with_tbs_fields(&der, |fields| fields.truncate(revoked_at + 1));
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
    let next_update_at = 4;
    let reordered = with_tbs_fields(&der, |fields| {
        fields.swap(next_update_at, next_update_at + 1)
    });
    assert!(matches!(
        Crl::parse(&reordered),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(_)))
    ));
}

#[test]
fn undecodable_revoked_entry_is_refused() {
    let der = build_crl(&[revoked_row()], true);
    let revoked_at = 5;
    let tbs = sequence_fields(&sequence_fields(&der)[0]);
    let rows = sequence_fields(&tbs[revoked_at]);
    // A row of only a serial: no revocationDate.
    let row = sequence_of(&[sequence_fields(&rows[0]).remove(0)]);
    let truncated = with_tbs_fields(&der, |fields| {
        fields[revoked_at] = sequence_of(&[row]);
    });
    assert!(matches!(
        Crl::parse(&truncated),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(_)))
    ));
}
