// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AUTH_CERT_FID, AUTH_KEY_REF, AUTH_KEY_USAGE_BITSTRING, AUTH_OBJECT_ID,
    AuthenticationCredentialLookup, CERT_DF_FID, CertificateDirectory, CertificateDirectoryRead,
    CredentialDirectory, CredentialPairingError, DER_SEQUENCE_TAG_OCTET, FILLER_BYTE, FileContent,
    FileEnd, FileId, KeyUsageFlags, NON_ZERO_TRAILER, ODF_CDF_FID, ObjectDirectory,
    ObjectDirectoryRead, PADDING_FF_OCTET, PIN1_AUTH_ID, PIN2_AUTH_ID, PrivateKeyDirectory,
    PrivateKeyDirectoryRead, QualifiedSignatureCredentialLookup, SIGN_CERT_FID, SIGN_KEY_REF,
    SIGN_KEY_USAGE_BITSTRING, SIGN_OBJECT_ID, TAG_CERTIFICATES, TAG_DIRECT_OBJECT_VALUE,
    TAG_OCTET_STRING, TAG_PRINTABLE_STRING, TAG_PRIVATE_EC_KEY, TAG_SEQUENCE, TAG_TYPE_ATTRIBUTES,
    TAG_X509_ATTRIBUTE_CERTIFICATE, encode_cdf_entry, encode_path, encode_prkdf_entry, tag1, tlv,
};

#[test]
fn credential_pairing_allows_orphans_and_refuses_duplicates() {
    const ORPHAN_CERT_ID: u8 = 0x31;
    const ORPHAN_KEY_ID: u8 = 0x32;
    const ORPHAN_KEY_REF: u8 = 0x09;
    const BAD_UNUSED_BITSTRING: &[u8] = &[0x06, 0x41];

    // Non-zero trailing unused BIT STRING bits are rejected per X.690 8.6.2.2.
    assert!(KeyUsageFlags::parse_bit_string(BAD_UNUSED_BITSTRING).is_none());

    let single_cdf = encode_cdf_entry(
        TAG_X509_ATTRIBUTE_CERTIFICATE,
        "attr cert",
        AUTH_OBJECT_ID,
        &[FileId::MF, AUTH_CERT_FID],
        None,
    );
    let cdf =
        match CertificateDirectory::of(FileContent::from_read(single_cdf, FileEnd::Confirmed)) {
            CertificateDirectoryRead::Parsed(cdf) => Some(cdf),
            CertificateDirectoryRead::Incomplete | CertificateDirectoryRead::Malformed => None,
        }
        .expect("CDF parses");
    assert!(!cdf.entries()[0].is_x509());

    let prkdf =
        match PrivateKeyDirectory::of(FileContent::from_read(Vec::new(), FileEnd::Confirmed)) {
            PrivateKeyDirectoryRead::Parsed(prkdf) => Some(prkdf),
            PrivateKeyDirectoryRead::Incomplete | PrivateKeyDirectoryRead::Malformed => None,
        }
        .expect("empty PrKDF parses");
    let empty_paired =
        CredentialDirectory::of(&cdf, &prkdf).expect("unpaired certificate is ignored");
    assert!(empty_paired.entries().is_empty());
    assert_eq!(
        empty_paired.unique_authentication_credential(),
        AuthenticationCredentialLookup::Absent
    );
    assert_eq!(
        empty_paired.unique_qualified_signature_credential(),
        QualifiedSignatureCredentialLookup::Absent
    );

    // Orphan CA cert in CDF and extra orphan key in PrKDF alongside a valid auth credential,
    // plus trailing FF EEPROM padding.
    let mut mixed_cdf_bytes = encode_cdf_entry(
        DER_SEQUENCE_TAG_OCTET,
        "auth cert",
        AUTH_OBJECT_ID,
        &[FileId::MF, CERT_DF_FID, AUTH_CERT_FID],
        None,
    );
    mixed_cdf_bytes.extend_from_slice(&encode_cdf_entry(
        DER_SEQUENCE_TAG_OCTET,
        "orphan ca cert",
        ORPHAN_CERT_ID,
        &[FileId::MF, SIGN_CERT_FID],
        None,
    ));
    mixed_cdf_bytes.extend_from_slice(&[PADDING_FF_OCTET, PADDING_FF_OCTET]);
    let mixed_cdf =
        match CertificateDirectory::of(FileContent::from_read(mixed_cdf_bytes, FileEnd::Confirmed))
        {
            CertificateDirectoryRead::Parsed(cdf) => Some(cdf),
            CertificateDirectoryRead::Incomplete | CertificateDirectoryRead::Malformed => None,
        }
        .expect("CDF with trailing FF padding parses");

    let mut mixed_prkdf_bytes = encode_prkdf_entry(
        TAG_PRIVATE_EC_KEY,
        "auth key",
        Some(PIN1_AUTH_ID),
        AUTH_OBJECT_ID,
        AUTH_KEY_USAGE_BITSTRING,
        Some(AUTH_KEY_REF),
    );
    mixed_prkdf_bytes.extend_from_slice(&encode_prkdf_entry(
        TAG_PRIVATE_EC_KEY,
        "orphan extra key",
        Some(PIN2_AUTH_ID),
        ORPHAN_KEY_ID,
        SIGN_KEY_USAGE_BITSTRING,
        Some(ORPHAN_KEY_REF),
    ));
    mixed_prkdf_bytes.extend_from_slice(&[PADDING_FF_OCTET, PADDING_FF_OCTET]);
    let mixed_prkdf = match PrivateKeyDirectory::of(FileContent::from_read(
        mixed_prkdf_bytes,
        FileEnd::Confirmed,
    )) {
        PrivateKeyDirectoryRead::Parsed(prkdf) => Some(prkdf),
        PrivateKeyDirectoryRead::Incomplete | PrivateKeyDirectoryRead::Malformed => None,
    }
    .expect("PrKDF with trailing FF padding parses");

    let paired =
        CredentialDirectory::of(&mixed_cdf, &mixed_prkdf).expect("orphans do not break pairing");
    assert_eq!(paired.entries().len(), 1);
    assert!(matches!(
        paired.unique_authentication_credential(),
        AuthenticationCredentialLookup::Unique(cred)
            if cred.key_reference().map(super::super::KeyReference::as_u8) == Some(AUTH_KEY_REF)
    ));

    // Duplicate certificate identifier is still rejected.
    let mut dup_cdf_bytes = encode_cdf_entry(
        DER_SEQUENCE_TAG_OCTET,
        "auth 1",
        AUTH_OBJECT_ID,
        &[FileId::MF, AUTH_CERT_FID],
        None,
    );
    dup_cdf_bytes.extend_from_slice(&encode_cdf_entry(
        DER_SEQUENCE_TAG_OCTET,
        "auth 2",
        AUTH_OBJECT_ID,
        &[FileId::MF, SIGN_CERT_FID],
        None,
    ));
    let dup_cdf =
        match CertificateDirectory::of(FileContent::from_read(dup_cdf_bytes, FileEnd::Confirmed)) {
            CertificateDirectoryRead::Parsed(cdf) => Some(cdf),
            CertificateDirectoryRead::Incomplete | CertificateDirectoryRead::Malformed => None,
        }
        .expect("duplicate-ID CDF parses syntactically");
    assert_eq!(
        CredentialDirectory::of(&dup_cdf, &mixed_prkdf),
        Err(CredentialPairingError::DuplicateCertificate)
    );

    // Two paired nonRepudiation credentials resolve to Ambiguous rather than picking the first.
    const SECOND_SIGN_ID: u8 = 0x41;
    const SECOND_SIGN_KEY_REF: u8 = 0x06;
    let mut ambig_cdf_bytes = encode_cdf_entry(
        DER_SEQUENCE_TAG_OCTET,
        "sign 1",
        SIGN_OBJECT_ID,
        &[FileId::MF, SIGN_CERT_FID],
        None,
    );
    ambig_cdf_bytes.extend_from_slice(&encode_cdf_entry(
        DER_SEQUENCE_TAG_OCTET,
        "sign 2",
        SECOND_SIGN_ID,
        &[FileId::MF, AUTH_CERT_FID],
        None,
    ));
    let ambig_cdf =
        match CertificateDirectory::of(FileContent::from_read(ambig_cdf_bytes, FileEnd::Confirmed))
        {
            CertificateDirectoryRead::Parsed(cdf) => Some(cdf),
            CertificateDirectoryRead::Incomplete | CertificateDirectoryRead::Malformed => None,
        }
        .expect("ambiguous CDF parses");
    let mut ambig_prkdf_bytes = encode_prkdf_entry(
        TAG_PRIVATE_EC_KEY,
        "sign key 1",
        Some(PIN2_AUTH_ID),
        SIGN_OBJECT_ID,
        SIGN_KEY_USAGE_BITSTRING,
        Some(SIGN_KEY_REF),
    );
    ambig_prkdf_bytes.extend_from_slice(&encode_prkdf_entry(
        TAG_PRIVATE_EC_KEY,
        "sign key 2",
        Some(PIN2_AUTH_ID),
        SECOND_SIGN_ID,
        SIGN_KEY_USAGE_BITSTRING,
        Some(SECOND_SIGN_KEY_REF),
    ));
    let ambig_prkdf = match PrivateKeyDirectory::of(FileContent::from_read(
        ambig_prkdf_bytes,
        FileEnd::Confirmed,
    )) {
        PrivateKeyDirectoryRead::Parsed(prkdf) => Some(prkdf),
        PrivateKeyDirectoryRead::Incomplete | PrivateKeyDirectoryRead::Malformed => None,
    }
    .expect("ambiguous PrKDF parses");
    let ambig_paired =
        CredentialDirectory::of(&ambig_cdf, &ambig_prkdf).expect("distinct sign credentials pair");
    assert_eq!(
        ambig_paired.unique_qualified_signature_credential(),
        QualifiedSignatureCredentialLookup::Ambiguous
    );

    // Non-padding data after FF padding is rejected.
    let mut bad_ff_odf = tlv(
        TAG_CERTIFICATES,
        &encode_path(&[FileId::MF, ODF_CDF_FID], None),
    )
    .expect("encodes");
    bad_ff_odf.extend_from_slice(&[PADDING_FF_OCTET, NON_ZERO_TRAILER]);
    assert_eq!(
        ObjectDirectory::of(FileContent::from_read(bad_ff_odf, FileEnd::Confirmed)),
        ObjectDirectoryRead::Malformed
    );

    // Non-path ObjectValue forms parse cleanly as path() == None.
    let non_path_values = [
        tlv(tag1(TAG_PRINTABLE_STRING), b"https://example.invalid").expect("encodes"),
        tlv(TAG_DIRECT_OBJECT_VALUE, &[FILLER_BYTE]).expect("encodes"),
    ];
    for raw_val in non_path_values {
        let common = tlv(tag1(TAG_SEQUENCE), &[]).expect("encodes");
        let class = tlv(
            tag1(TAG_SEQUENCE),
            &tlv(tag1(TAG_OCTET_STRING), &[AUTH_OBJECT_ID]).expect("encodes"),
        )
        .expect("encodes");
        let attrs = tlv(tag1(TAG_SEQUENCE), &raw_val).expect("encodes");
        let type_attrs = tlv(tag1(TAG_TYPE_ATTRIBUTES), &attrs).expect("encodes");
        let mut body = common;
        body.extend_from_slice(&class);
        body.extend_from_slice(&type_attrs);
        let record = tlv(DER_SEQUENCE_TAG_OCTET, &body).expect("encodes");
        let parsed =
            match CertificateDirectory::of(FileContent::from_read(record, FileEnd::Confirmed)) {
                CertificateDirectoryRead::Parsed(parsed) => Some(parsed),
                CertificateDirectoryRead::Incomplete | CertificateDirectoryRead::Malformed => None,
            }
            .expect("non-path CDF record parses");
        assert!(parsed.entries()[0].path().is_none());
    }
}
