// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AUTH_CERT_FID, AUTH_KEY_REF, AUTH_KEY_USAGE_BITSTRING, AUTH_OBJECT_ID, ApplicationDirectory,
    ApplicationDirectoryRead, AuthenticationCredentialLookup, BerEncoder, CERT_DF_FID,
    CertificateDirectory, CertificateDirectoryRead, CertificateRead, CredentialDirectory,
    DER_SEQUENCE_TAG_OCTET, DerCertificate, DirectoryLookup, END_OF_CONTENTS_OCTET, FILLER_BYTE,
    FileContent, FileEnd, FileId, INDEFINITE_LENGTH, KeyUsageFlags, LONG_AID,
    LONG_FORM_ONE_OCTET_MARKER, LONG_FORM_THREE_OCTET_MARKER, LONG_FORM_TWO_OCTET_MARKER,
    LONG_VALUE_LEN, NON_ZERO_TRAILER, NOT_UTF8, ODD_PATH_OCTETS, ODF_AOD_FID, ODF_CDF_FID,
    ODF_PRKDF_FID, OTHER_AID, OTHER_LABEL, ObjectClass, ObjectDirectory, ObjectDirectoryRead,
    PADDING_FF_OCTET, PIN1_AUTH_ID, PIN2_AUTH_ID, PrivateKeyDirectory, PrivateKeyDirectoryRead,
    QualifiedSignatureCredentialLookup, SAMPLE_FILE_LEN, SHORT_AID, SHORT_DER_CONTENT_LEN,
    SIGN_CERT_FID, SIGN_DF_FID, SIGN_KEY_REF, SIGN_KEY_USAGE_BITSTRING, SIGN_OBJECT_ID,
    SLICE_INDEX, SLICE_LENGTH, TAG_APPLICATION_IDENTIFIER, TAG_APPLICATION_LABEL,
    TAG_APPLICATION_PATH, TAG_APPLICATION_TEMPLATE, TAG_AUTH_OBJECTS, TAG_CERTIFICATES,
    TAG_DISCRETIONARY_DATA, TAG_OBJECTS, TAG_PRIVATE_EC_KEY, TAG_PRIVATE_KEYS, TAG_URL, TEST_AID,
    TEST_LABEL, TWO_ENTRIES, TWO_OCTET_CERT_CONTENT_LEN, aid, ef_dir_entry, encode_cdf_entry,
    encode_path, encode_prkdf_entry, label, tag1, tlv, tlv2,
};

#[test]
fn ef_dir_parses_aid_label_path_multibyte_tags_and_padding() {
    let mut template = BerEncoder::default();
    template
        .push_tlv(tag1(TAG_APPLICATION_IDENTIFIER), TEST_AID)
        .expect("encodes");
    template
        .push_tlv(tag1(TAG_APPLICATION_LABEL), TEST_LABEL.as_bytes())
        .expect("encodes");
    template
        .push_tlv(tag1(TAG_APPLICATION_PATH), FileId::MF.as_bytes())
        .expect("encodes");
    let url_tlv = tlv2(TAG_URL, b"https://example.invalid").expect("encodes");
    let mut raw_template = template.finish();
    raw_template.extend_from_slice(&url_tlv);
    raw_template.extend_from_slice(
        &tlv(TAG_DISCRETIONARY_DATA, &[FILLER_BYTE; LONG_VALUE_LEN]).expect("encodes"),
    );

    let mut file = vec![PADDING_FF_OCTET, END_OF_CONTENTS_OCTET];
    file.extend_from_slice(&tlv(tag1(TAG_APPLICATION_TEMPLATE), &raw_template).expect("encodes"));
    file.extend_from_slice(&ef_dir_entry(OTHER_LABEL, OTHER_AID, None));
    file.push(PADDING_FF_OCTET);

    let dir = match ApplicationDirectory::of(FileContent::from_read(file, FileEnd::Confirmed)) {
        ApplicationDirectoryRead::Parsed(dir) => Some(dir),
        ApplicationDirectoryRead::Incomplete | ApplicationDirectoryRead::Malformed => None,
    }
    .expect("valid EF.DIR must parse");
    assert_eq!(dir.entries().len(), TWO_ENTRIES);
    assert_eq!(
        dir.identifier_labelled(&label(TEST_LABEL)),
        DirectoryLookup::Identified(aid(TEST_AID))
    );
    assert_eq!(
        dir.entries()[0].path().map(super::super::Pkcs15Path::steps),
        Some([FileId::MF].as_slice())
    );
}

#[test]
fn ef_dir_rejects_incomplete_ambiguous_bad_aid_bad_utf8_and_odd_path() {
    let valid = ef_dir_entry(TEST_LABEL, TEST_AID, None);
    assert_eq!(
        ApplicationDirectory::of(FileContent::from_read(valid.clone(), FileEnd::Incomplete)),
        ApplicationDirectoryRead::Incomplete
    );
    let mut dup = valid;
    dup.extend_from_slice(&ef_dir_entry(TEST_LABEL, OTHER_AID, None));
    let dir = match ApplicationDirectory::of(FileContent::from_read(dup, FileEnd::Confirmed)) {
        ApplicationDirectoryRead::Parsed(dir) => Some(dir),
        ApplicationDirectoryRead::Incomplete | ApplicationDirectoryRead::Malformed => None,
    }
    .expect("syntactically valid duplicate-label EF.DIR parses");
    assert_eq!(
        dir.identifier_labelled(&label(TEST_LABEL)),
        DirectoryLookup::Ambiguous
    );

    for bad in [
        ef_dir_entry(TEST_LABEL, SHORT_AID, None),
        ef_dir_entry(TEST_LABEL, LONG_AID, None),
        {
            let mut inner = BerEncoder::default();
            inner
                .push_tlv(tag1(TAG_APPLICATION_IDENTIFIER), TEST_AID)
                .expect("encodes");
            inner
                .push_tlv(tag1(TAG_APPLICATION_LABEL), NOT_UTF8)
                .expect("encodes");
            tlv(tag1(TAG_APPLICATION_TEMPLATE), &inner.finish()).expect("encodes")
        },
        {
            let mut inner = BerEncoder::default();
            inner
                .push_tlv(tag1(TAG_APPLICATION_IDENTIFIER), TEST_AID)
                .expect("encodes");
            inner
                .push_tlv(tag1(TAG_APPLICATION_PATH), ODD_PATH_OCTETS)
                .expect("encodes");
            tlv(tag1(TAG_APPLICATION_TEMPLATE), &inner.finish()).expect("encodes")
        },
    ] {
        assert_eq!(
            ApplicationDirectory::of(FileContent::from_read(bad, FileEnd::Confirmed)),
            ApplicationDirectoryRead::Malformed
        );
    }
}

#[test]
fn der_certificate_requires_confirmed_eof_and_exact_minimal_der_sequence() {
    let short_cert = tlv(
        DER_SEQUENCE_TAG_OCTET,
        &vec![FILLER_BYTE; usize::from(SHORT_DER_CONTENT_LEN)],
    )
    .expect("encodes");
    assert!(matches!(
        DerCertificate::of(FileContent::from_read(
            short_cert.clone(),
            FileEnd::Confirmed
        )),
        CertificateRead::Complete(_)
    ));
    assert_eq!(
        DerCertificate::of(FileContent::from_read(
            short_cert.clone(),
            FileEnd::Incomplete
        )),
        CertificateRead::Incomplete
    );

    let mut with_trailing = short_cert;
    with_trailing.push(END_OF_CONTENTS_OCTET);
    assert_eq!(
        DerCertificate::of(FileContent::from_read(with_trailing, FileEnd::Confirmed)),
        CertificateRead::NotOneObject
    );

    let long_cert = tlv(
        DER_SEQUENCE_TAG_OCTET,
        &vec![FILLER_BYTE; TWO_OCTET_CERT_CONTENT_LEN],
    )
    .expect("encodes");
    assert!(matches!(
        DerCertificate::of(FileContent::from_read(long_cert, FileEnd::Confirmed)),
        CertificateRead::Complete(_)
    ));

    for invalid in [
        vec![
            DER_SEQUENCE_TAG_OCTET,
            INDEFINITE_LENGTH,
            END_OF_CONTENTS_OCTET,
            END_OF_CONTENTS_OCTET,
        ],
        vec![
            DER_SEQUENCE_TAG_OCTET,
            LONG_FORM_ONE_OCTET_MARKER,
            SHORT_DER_CONTENT_LEN,
            FILLER_BYTE,
            FILLER_BYTE,
            FILLER_BYTE,
            FILLER_BYTE,
        ],
        vec![
            DER_SEQUENCE_TAG_OCTET,
            LONG_FORM_TWO_OCTET_MARKER,
            END_OF_CONTENTS_OCTET,
            LONG_FORM_ONE_OCTET_MARKER,
        ],
        vec![
            DER_SEQUENCE_TAG_OCTET,
            LONG_FORM_THREE_OCTET_MARKER,
            NON_ZERO_TRAILER,
            END_OF_CONTENTS_OCTET,
            END_OF_CONTENTS_OCTET,
        ],
    ] {
        assert_eq!(
            DerCertificate::of(FileContent::from_read(invalid, FileEnd::Confirmed)),
            CertificateRead::NotOneObject
        );
    }
}

#[test]
fn ef_odf_parses_paths_and_rejects_inline_when_plain_paths_demanded() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(
        &tlv(
            TAG_CERTIFICATES,
            &encode_path(&[FileId::MF, ODF_CDF_FID], None),
        )
        .expect("encodes"),
    );
    bytes.extend_from_slice(
        &tlv(
            TAG_PRIVATE_KEYS,
            &encode_path(&[FileId::MF, ODF_PRKDF_FID], None),
        )
        .expect("encodes"),
    );
    bytes.extend_from_slice(
        &tlv(
            TAG_AUTH_OBJECTS,
            &encode_path(&[FileId::MF, ODF_AOD_FID], None),
        )
        .expect("encodes"),
    );
    bytes.extend_from_slice(
        &tlv(TAG_AUTH_OBJECTS, &tlv(TAG_OBJECTS, &[]).expect("encodes")).expect("encodes"),
    );

    let odf = match ObjectDirectory::of(FileContent::from_read(bytes, FileEnd::Confirmed)) {
        ObjectDirectoryRead::Parsed(odf) => Some(odf),
        ObjectDirectoryRead::Incomplete | ObjectDirectoryRead::Malformed => None,
    }
    .expect("valid EF.ODF must parse");
    assert_eq!(
        odf.plain_file_paths(ObjectClass::Certificates)
            .expect("plain CDF path")[0]
            .file(),
        ODF_CDF_FID
    );
    assert_eq!(
        odf.plain_file_paths(ObjectClass::PrivateKeys)
            .expect("plain PrKDF path")[0]
            .file(),
        ODF_PRKDF_FID
    );
    assert!(
        odf.plain_file_paths(ObjectClass::AuthObjects).is_none(),
        "inline AuthObjects entry alongside File must refuse plain-only resolution"
    );
}

#[test]
fn key_usage_and_credential_pairing_distinguish_auth_from_signature() {
    let auth_usage =
        KeyUsageFlags::parse_bit_string(AUTH_KEY_USAGE_BITSTRING).expect("valid BIT STRING");
    assert!(auth_usage.sign());
    assert!(auth_usage.derive());
    assert!(!auth_usage.non_repudiation());
    assert!(auth_usage.is_authentication());
    assert!(!auth_usage.is_qualified_signature());

    let sign_usage =
        KeyUsageFlags::parse_bit_string(SIGN_KEY_USAGE_BITSTRING).expect("valid BIT STRING");
    assert!(!sign_usage.sign());
    assert!(sign_usage.non_repudiation());
    assert!(!sign_usage.is_authentication());
    assert!(sign_usage.is_qualified_signature());

    let mut cdf_bytes = encode_cdf_entry(
        DER_SEQUENCE_TAG_OCTET,
        "authentication certificate",
        AUTH_OBJECT_ID,
        &[FileId::MF, CERT_DF_FID, AUTH_CERT_FID],
        Some((SLICE_INDEX, SLICE_LENGTH)),
    );
    cdf_bytes.extend_from_slice(&encode_cdf_entry(
        DER_SEQUENCE_TAG_OCTET,
        "signature certificate",
        SIGN_OBJECT_ID,
        &[FileId::MF, SIGN_DF_FID, SIGN_CERT_FID],
        None,
    ));

    let mut prkdf_bytes = encode_prkdf_entry(
        TAG_PRIVATE_EC_KEY,
        "authentication key",
        Some(PIN1_AUTH_ID),
        AUTH_OBJECT_ID,
        AUTH_KEY_USAGE_BITSTRING,
        Some(AUTH_KEY_REF),
    );
    prkdf_bytes.extend_from_slice(&encode_prkdf_entry(
        TAG_PRIVATE_EC_KEY,
        "signature key",
        Some(PIN2_AUTH_ID),
        SIGN_OBJECT_ID,
        SIGN_KEY_USAGE_BITSTRING,
        Some(SIGN_KEY_REF),
    ));

    let cdf = match CertificateDirectory::of(FileContent::from_read(cdf_bytes, FileEnd::Confirmed))
    {
        CertificateDirectoryRead::Parsed(cdf) => Some(cdf),
        CertificateDirectoryRead::Incomplete | CertificateDirectoryRead::Malformed => None,
    }
    .expect("CDF parses");
    let prkdf =
        match PrivateKeyDirectory::of(FileContent::from_read(prkdf_bytes, FileEnd::Confirmed)) {
            PrivateKeyDirectoryRead::Parsed(prkdf) => Some(prkdf),
            PrivateKeyDirectoryRead::Incomplete | PrivateKeyDirectoryRead::Malformed => None,
        }
        .expect("PrKDF parses");
    let paired = CredentialDirectory::of(&cdf, &prkdf).expect("credentials pair cleanly");
    let auth = match paired.unique_authentication_credential() {
        AuthenticationCredentialLookup::Unique(auth) => Some(auth),
        AuthenticationCredentialLookup::Absent | AuthenticationCredentialLookup::Ambiguous => None,
    }
    .expect("must select unique authentication credential");
    assert_eq!(auth.identifier().as_bytes(), &[AUTH_OBJECT_ID]);
    assert!(auth.certificate().is_x509());
    assert_eq!(auth.file(), Some(AUTH_CERT_FID));
    assert_eq!(
        auth.key()
            .auth_id()
            .map(super::super::ObjectIdentifier::as_bytes),
        Some([PIN1_AUTH_ID].as_slice())
    );
    assert_eq!(
        auth.key_reference().map(super::super::KeyReference::as_u8),
        Some(AUTH_KEY_REF)
    );

    let sign = match paired.unique_qualified_signature_credential() {
        QualifiedSignatureCredentialLookup::Unique(sign) => Some(sign),
        QualifiedSignatureCredentialLookup::Absent
        | QualifiedSignatureCredentialLookup::Ambiguous => None,
    }
    .expect("must select unique qualified signature credential");
    assert_eq!(sign.identifier().as_bytes(), &[SIGN_OBJECT_ID]);
    assert!(sign.certificate().is_x509());
    assert_eq!(sign.file(), Some(SIGN_CERT_FID));
    assert_eq!(
        sign.key()
            .auth_id()
            .map(super::super::ObjectIdentifier::as_bytes),
        Some([PIN2_AUTH_ID].as_slice())
    );
    assert_eq!(
        sign.key_reference().map(super::super::KeyReference::as_u8),
        Some(SIGN_KEY_REF)
    );

    let sample = FileContent::from_read(vec![FILLER_BYTE; SAMPLE_FILE_LEN], FileEnd::Confirmed);
    let sliced = sample
        .apply_path_slice(auth.path().and_then(super::super::Pkcs15Path::slice))
        .expect("path slice applies");
    assert_eq!(sliced.len(), usize::from(SLICE_LENGTH));
}
