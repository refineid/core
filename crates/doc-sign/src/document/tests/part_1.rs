// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Every format reaches a signature and back without the caller
/// knowing which one it picked.
#[test]
fn every_format_plans_and_finishes() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    for format in [
        Format::Cades,
        Format::CadesDetached,
        Format::Pades,
        Format::AsicECades,
        Format::AsicEXades,
    ] {
        let files = if format == Format::Pades {
            vec![DataObject {
                name: "doc.pdf".to_owned(),
                mime_type: "application/pdf".to_owned(),
                content: minimal_pdf(),
            }]
        } else {
            objects(1)
        };
        let document_plan = plan(format, files, &parameters, &SignatureMetadata::default())
            .unwrap_or_else(|error| panic!("{format:?} plan: {error}"));
        assert!(
            !document_plan.to_be_signed().is_empty(),
            "{format:?} must have octets to sign"
        );
        // An RSA-shaped signature: the length is what a 3072-bit
        // key produces, and nothing here verifies it.
        let output = document_plan
            .finish(
                &parameters,
                &[0x41; 384],
                &[],
                &ValidationMaterial::default(),
            )
            .unwrap_or_else(|error| panic!("{format:?} finish: {error}"));
        assert!(!output.is_empty(), "{format:?} produced nothing");
    }
}

/// The plan names the data objects it admitted, in the order the
/// signed document holds them.
#[test]
fn a_plan_names_its_admitted_objects_in_order() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    for format in [Format::AsicECades, Format::AsicEXades] {
        let document_plan = plan(
            format,
            objects(3),
            &parameters,
            &SignatureMetadata::default(),
        )
        .unwrap_or_else(|error| panic!("{format:?} plan: {error}"));
        assert_eq!(
            document_plan.data_object_names(),
            ["file0.txt", "file1.txt", "file2.txt"],
            "{format:?} entries in container order"
        );
    }
    for format in [Format::Cades, Format::CadesDetached] {
        let document_plan = plan(
            format,
            objects(1),
            &parameters,
            &SignatureMetadata::default(),
        )
        .unwrap_or_else(|error| panic!("{format:?} plan: {error}"));
        assert_eq!(
            document_plan.data_object_names(),
            ["file0.txt"],
            "{format:?} names its one document"
        );
    }
    let pdf = vec![DataObject {
        name: "doc.pdf".to_owned(),
        mime_type: "application/pdf".to_owned(),
        content: minimal_pdf(),
    }];
    let document_plan = plan(
        Format::Pades,
        pdf,
        &parameters,
        &SignatureMetadata::default(),
    )
    .unwrap_or_else(|error| panic!("Pades plan: {error}"));
    assert_eq!(
        document_plan.data_object_names(),
        ["doc.pdf"],
        "the PDF's name"
    );
}

/// A PDF that came out of `finish` is still a PDF, and an archive
/// is still an archive. Cheap, but it catches a plan wired to the
/// The signing time goes in the `PDF` and nowhere else.
///
/// EN 319 142-1 puts the claimed time in the signature
/// dictionary's `/M`, and a `CAdES` `signing-time` attribute
/// beside it is two records of one fact with two chances to
/// disagree -- a validator that finds the attribute grades the
/// result `PAdES-BES` rather than the baseline profile, which is
/// the whole point of putting it in one place.
///
/// This is pinned because it has been wrong before: a
/// `signing-time` attribute in the `CAdES` was one of three
/// reasons `DVV` refused an earlier build's `PAdES`, and the
/// caller still passes a signing time -- `plan` moves it, and a
/// refactor that stopped moving it would look harmless.
#[test]
fn a_pades_signature_carries_no_signing_time_attribute() {
    /// `id-signingTime`, as a DER `OBJECT IDENTIFIER` TLV.
    const SIGNING_TIME_TLV: &[u8] = &[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05,
    ];

    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    // The caller asks for a signing time, so the attribute would
    // be there if nothing moved it.
    assert!(parameters.signing_time.is_some());

    let plan = plan(
        Format::Pades,
        vec![DataObject {
            name: "doc.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: minimal_pdf(),
        }],
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan");

    assert!(
        !plan
            .to_be_signed()
            .windows(SIGNING_TIME_TLV.len())
            .any(|window| window == SIGNING_TIME_TLV),
        "a PAdES signature named the CAdES signing-time attribute"
    );

    // ...and the time did not simply vanish: the PDF carries it.
    let signed = plan
        .finish(
            &parameters,
            &[0x41; 384],
            &[],
            &ValidationMaterial::default(),
        )
        .expect("finish");
    assert!(
        signed.windows(3).any(|window| window == b"/M "),
        "the signature dictionary carries no /M"
    );
}

/// wrong assembler.
#[test]
fn each_format_produces_its_own_shape() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);

    let pdf = plan(
        Format::Pades,
        vec![DataObject {
            name: "doc.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: minimal_pdf(),
        }],
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan")
    .finish(
        &parameters,
        &[0x41; 384],
        &[],
        &ValidationMaterial::default(),
    )
    .expect("finish");
    assert!(pdf.starts_with(b"%PDF-"), "PAdES must still be a PDF");

    for format in [Format::AsicECades, Format::AsicEXades] {
        let archive = plan(
            format,
            objects(2),
            &parameters,
            &SignatureMetadata::default(),
        )
        .expect("plan")
        .finish(
            &parameters,
            &[0x41; 384],
            &[],
            &ValidationMaterial::default(),
        )
        .expect("finish");
        assert_eq!(&archive[..2], b"PK", "{format:?} must be a ZIP");
    }

    let cms = plan(
        Format::CadesDetached,
        objects(1),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan")
    .finish(
        &parameters,
        &[0x41; 384],
        &[],
        &ValidationMaterial::default(),
    )
    .expect("finish");
    assert_eq!(cms.first(), Some(&0x30), "CMS must be a DER SEQUENCE");
}

/// Where the signing time goes decides the profile. `EN 319 142-1`
/// puts a `PAdES` claimed time in the signature dictionary's `/M` and
/// forbids the `CAdES` attribute; a validator that finds the
/// attribute grades the result `PAdES-BES` instead of the baseline
/// profile, and the signature is worth less for it.
#[test]
fn pades_puts_the_signing_time_in_the_pdf_not_the_attributes() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    let document_plan = plan(
        Format::Pades,
        vec![DataObject {
            name: "doc.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: minimal_pdf(),
        }],
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan");

    // 1.2.840.113549.1.9.5 is signing-time; its DER prefix is the
    // OID's encoded octets. It must not be among the attributes.
    let signing_time_oid = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05,
    ];
    let attributes = document_plan.to_be_signed();
    assert!(
        !attributes
            .windows(signing_time_oid.len())
            .any(|window| window == signing_time_oid),
        "PAdES must not carry the CAdES signing-time attribute"
    );

    let pdf = document_plan
        .finish(
            &parameters,
            &[0x41; 384],
            &[],
            &ValidationMaterial::default(),
        )
        .expect("finish");
    let text = String::from_utf8_lossy(&pdf);
    assert!(
        text.contains("/M (D:20260803123456+00'00')"),
        "the claimed time belongs in /M"
    );
}

/// The other formats keep the attribute, because it is where the
/// signing time lives for them.
#[test]
fn the_cms_formats_keep_the_signing_time_attribute() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    let signing_time_oid = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05,
    ];
    for format in [Format::Cades, Format::CadesDetached, Format::AsicECades] {
        let document_plan = plan(
            format,
            objects(1),
            &parameters,
            &SignatureMetadata::default(),
        )
        .expect("plan");
        assert!(
            document_plan
                .to_be_signed()
                .windows(signing_time_oid.len())
                .any(|window| window == signing_time_oid),
            "{format:?} must carry signing-time"
        );
    }
}

/// A timestamp is computed over the signature, so it cannot be
/// among the attributes the signature covers -- it has to ride in
/// `unsignedAttrs`. Getting that backwards is not a subtle bug: the
/// structure would have to contain a hash of itself.
#[test]
fn a_timestamp_rides_outside_the_signed_attributes() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    let token = b"a stand-in for a TimeStampToken".to_vec();

    let document_plan = plan(
        Format::CadesDetached,
        objects(1),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan");
    // The octets the card signs must not mention the token.
    let signed = document_plan.to_be_signed().to_vec();
    assert!(
        !signed.windows(token.len()).any(|window| window == token),
        "the token cannot be inside what the signature covers"
    );
    let cms = document_plan
        .finish(
            &parameters,
            &[0x41; 384],
            std::slice::from_ref(&token),
            &ValidationMaterial::default(),
        )
        .expect("finish");
    assert!(
        cms.windows(token.len()).any(|window| window == token),
        "the token must reach the structure"
    );
    // 0xA1 is `unsignedAttrs [1] IMPLICIT`; it appears only when a
    // token is attached.
    let without = plan(
        Format::CadesDetached,
        objects(1),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan")
    .finish(
        &parameters,
        &[0x41; 384],
        &[],
        &ValidationMaterial::default(),
    )
    .expect("finish");
    assert!(
        cms.len() > without.len(),
        "the timestamped structure carries more"
    );
}

/// Several authorities may attest the same signature. They are
/// alternatives, not a chain: the signature keeps a proven time for
/// as long as any one of them is still trusted, which matters over
/// the years a certificate stays valid.
#[test]
fn several_timestamps_each_get_their_own_attribute() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    let tokens = vec![
        b"token from the first authority".to_vec(),
        b"token from the second authority".to_vec(),
        b"token from the third authority".to_vec(),
    ];
    let cms = plan(
        Format::CadesDetached,
        objects(1),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan")
    .finish(
        &parameters,
        &[0x41; 384],
        &tokens,
        &ValidationMaterial::default(),
    )
    .expect("finish");

    for token in &tokens {
        assert!(
            cms.windows(token.len()).any(|window| window == token),
            "every token must reach the structure"
        );
    }
    // The attribute OID appears once per token: separate instances,
    // which is the shape EN 319 122-1 describes and validators look
    // for, not one attribute holding three values.
    let oid = [
        0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0E,
    ];
    let instances = cms.windows(oid.len()).filter(|w| *w == oid).count();
    assert_eq!(instances, 3, "one attribute instance per authority");
}

/// A repeated token is not two attestations. DER SET OF has no
/// room for duplicates and a validator counting them would be
/// counting the same evidence twice.
#[test]
fn a_repeated_token_is_collapsed() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    let token = b"the very same token".to_vec();
    let cms = plan(
        Format::CadesDetached,
        objects(1),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan")
    .finish(
        &parameters,
        &[0x41; 384],
        &[token.clone(), token],
        &ValidationMaterial::default(),
    )
    .expect("finish");
    let oid = [
        0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0E,
    ];
    assert_eq!(cms.windows(oid.len()).filter(|w| *w == oid).count(), 1);
}
