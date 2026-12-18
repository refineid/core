// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    ANSWERED, ENDS, INTERMEDIATE, ROOT, SUB_INTERMEDIATE_SERIAL, VALIDATED, at, chain, chain_with,
    issuing, signer_with, spec,
};
use super::{
    AnchorRole, CertificationPath, MaterialPool, OwnedCert, Revocation, SEQUENCE,
    ValidationMaterial, ca_extensions, certificate, day, extension, judge, key_usage, tlv,
};

#[test]
fn a_document_signer_must_be_fit_to_sign() {
    let chain = chain(ENDS);
    let judged = |signer: &OwnedCert| {
        judge(
            signer,
            &chain.pool(),
            &issuing(&chain.root),
            AnchorRole::CertificateIssuing,
            at(VALIDATED),
        )
        .path
        .is_anchored()
    };
    let non_repudiation = key_usage(
        crate::testkit::KEY_USAGE_NON_REPUDIATION_UNUSED,
        crate::testkit::KEY_USAGE_NON_REPUDIATION,
    );
    let digital_signature = key_usage(
        crate::testkit::KEY_USAGE_DIGITAL_SIGNATURE_UNUSED,
        crate::testkit::KEY_USAGE_DIGITAL_SIGNATURE,
    );
    assert!(judged(&signer_with(&chain, vec![non_repudiation.clone()])));
    assert!(judged(&signer_with(&chain, vec![digital_signature])));
    let cert_sign_only = key_usage(
        crate::testkit::KEY_USAGE_CERT_SIGN_UNUSED,
        crate::testkit::KEY_USAGE_CERT_SIGN,
    );
    assert!(
        !judged(&signer_with(&chain, vec![cert_sign_only])),
        "no signing usage"
    );
    assert!(
        !judged(&signer_with(
            &chain,
            vec![crate::testkit::ca_basic_constraints()]
        )),
        "a CA signs no document"
    );
    let unknown_critical = extension(crate::oids::CERTIFICATE_POLICIES, true, &tlv(SEQUENCE, &[]));
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), unknown_critical]
        )),
        "a critical extension this verifier does not process"
    );

    // Critical incompatible Extended Key Usages: must be rejected as unanchored (Partial path)
    let server_auth_critical =
        refineid_cms::testkit::extended_key_usage(refineid_cms::oid::known::KP_SERVER_AUTH);
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), server_auth_critical.clone()]
        )),
        "critical serverAuth EKU must not sign documents"
    );
    let server_signer = signer_with(&chain, vec![non_repudiation.clone(), server_auth_critical]);
    let server_verdict = judge(
        &server_signer,
        &chain.pool(),
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(
        matches!(server_verdict.path, CertificationPath::Partial(_)),
        "serverAuth leaf path must be Partial"
    );

    let ocsp_signing_critical =
        refineid_cms::testkit::extended_key_usage(refineid_cms::oid::known::KP_OCSP_SIGNING);
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), ocsp_signing_critical.clone()]
        )),
        "critical OCSPSigning EKU must not sign documents"
    );
    let ocsp_signer = signer_with(&chain, vec![non_repudiation.clone(), ocsp_signing_critical]);
    let ocsp_verdict = judge(
        &ocsp_signer,
        &chain.pool(),
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(
        matches!(ocsp_verdict.path, CertificationPath::Partial(_)),
        "OCSPSigning leaf path must be Partial"
    );

    let time_stamping_critical =
        refineid_cms::testkit::extended_key_usage(refineid_cms::oid::known::KP_TIME_STAMPING);
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), time_stamping_critical.clone()]
        )),
        "critical timeStamping EKU must not sign documents"
    );
    let tsa_signer = signer_with(
        &chain,
        vec![non_repudiation.clone(), time_stamping_critical],
    );
    let tsa_verdict = judge(
        &tsa_signer,
        &chain.pool(),
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(
        matches!(tsa_verdict.path, CertificationPath::Partial(_)),
        "timeStamping leaf path must be Partial"
    );

    let client_auth_critical =
        refineid_cms::testkit::extended_key_usage(refineid_cms::oid::known::KP_CLIENT_AUTH);
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), client_auth_critical]
        )),
        "critical clientAuth EKU must not sign documents"
    );

    let code_signing_critical =
        refineid_cms::testkit::extended_key_usage(refineid_cms::oid::known::KP_CODE_SIGNING);
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), code_signing_critical]
        )),
        "critical codeSigning EKU must not sign documents"
    );

    // Non-critical incompatible Extended Key Usages (exclusively non-signing): must be rejected
    let server_auth_non_critical = refineid_cms::testkit::non_critical_extended_key_usage(
        refineid_cms::oid::known::KP_SERVER_AUTH,
    );
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), server_auth_non_critical]
        )),
        "non-critical serverAuth EKU alone must not sign documents"
    );

    let time_stamping_non_critical = refineid_cms::testkit::non_critical_extended_key_usage(
        refineid_cms::oid::known::KP_TIME_STAMPING,
    );
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), time_stamping_non_critical]
        )),
        "non-critical timeStamping EKU alone must not sign documents"
    );

    let ocsp_signing_non_critical = refineid_cms::testkit::non_critical_extended_key_usage(
        refineid_cms::oid::known::KP_OCSP_SIGNING,
    );
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), ocsp_signing_non_critical]
        )),
        "non-critical OCSPSigning EKU alone must not sign documents"
    );

    // Permitted document signing EKUs:
    let doc_signing_critical =
        refineid_cms::testkit::extended_key_usage(refineid_cms::oid::known::KP_DOCUMENT_SIGNING);
    assert!(
        judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), doc_signing_critical]
        )),
        "critical documentSigning EKU permits document signing"
    );

    let any_eku_critical =
        refineid_cms::testkit::extended_key_usage(refineid_cms::oid::known::ANY_EXTENDED_KEY_USAGE);
    assert!(
        judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), any_eku_critical]
        )),
        "critical anyExtendedKeyUsage permits document signing"
    );

    let email_protection_critical =
        refineid_cms::testkit::extended_key_usage(refineid_cms::oid::known::KP_EMAIL_PROTECTION);
    assert!(
        judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), email_protection_critical]
        )),
        "critical emailProtection EKU permits CMS/document signing"
    );

    let adobe_docs_critical = refineid_cms::testkit::extended_key_usage(
        refineid_cms::oid::known::KP_ADOBE_AUTHENTIC_DOCUMENTS,
    );
    assert!(
        judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), adobe_docs_critical]
        )),
        "critical Adobe authentic documents EKU permits document signing"
    );

    let doc_signing_non_critical = refineid_cms::testkit::non_critical_extended_key_usage(
        refineid_cms::oid::known::KP_DOCUMENT_SIGNING,
    );
    assert!(
        judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), doc_signing_non_critical]
        )),
        "non-critical documentSigning EKU permits document signing"
    );

    // RFC 9336 Document Signing:
    let rfc9336_doc_signing = refineid_cms::testkit::non_critical_extended_key_usage(
        refineid_cms::oid::known::KP_RFC9336_DOCUMENT_SIGNING,
    );
    assert!(
        judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), rfc9336_doc_signing]
        )),
        "RFC 9336 documentSigning permits document signing"
    );

    // Custom unknown OID:
    const CUSTOM_PURPOSE_OID: refineid_cms::oid::Oid<'static> = refineid_cms::oid::Oid::const_new(
        ::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1").as_bytes(),
    );
    let custom_critical = refineid_cms::testkit::extended_key_usage(CUSTOM_PURPOSE_OID);
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), custom_critical]
        )),
        "critical unrecognized EKU must fail closed"
    );

    let custom_non_critical =
        refineid_cms::testkit::non_critical_extended_key_usage(CUSTOM_PURPOSE_OID);
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), custom_non_critical]
        )),
        "non-critical unrecognized EKU alone must not sign documents"
    );

    let server_and_custom = refineid_cms::testkit::extended_key_usage_with_criticality(
        &[refineid_cms::oid::known::KP_SERVER_AUTH, CUSTOM_PURPOSE_OID],
        false,
    );
    assert!(
        !judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), server_and_custom]
        )),
        "serverAuth + custom OID without document signing must not sign documents"
    );

    let doc_and_custom = refineid_cms::testkit::extended_key_usage_with_criticality(
        &[
            refineid_cms::oid::known::KP_DOCUMENT_SIGNING,
            CUSTOM_PURPOSE_OID,
        ],
        false,
    );
    assert!(
        judged(&signer_with(
            &chain,
            vec![non_repudiation.clone(), doc_and_custom]
        )),
        "documentSigning + custom OID permits document signing"
    );

    // Leaf lacking KeyUsage entirely must be rejected
    assert!(
        !judged(&signer_with(&chain, vec![])),
        "leaf certificate lacking KeyUsage must not sign documents"
    );

    // Subordinate CA with serverAuth-only EKU: must be rejected when issuing document signers
    let mut server_auth_ca_exts = ca_extensions();
    server_auth_ca_exts.push(refineid_cms::testkit::non_critical_extended_key_usage(
        refineid_cms::oid::known::KP_SERVER_AUTH,
    ));
    let server_ca_chain = chain_with(ENDS, ENDS, server_auth_ca_exts);
    let valid_signer = signer_with(&server_ca_chain, vec![non_repudiation.clone()]);
    let server_ca_verdict = judge(
        &valid_signer,
        &server_ca_chain.pool(),
        &issuing(&server_ca_chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(
        !server_ca_verdict.path.is_anchored(),
        "intermediate CA with serverAuth EKU must not issue document signers"
    );

    // Subordinate CA with documentSigning EKU: can issue document signers
    let mut doc_sign_ca_exts = ca_extensions();
    doc_sign_ca_exts.push(refineid_cms::testkit::non_critical_extended_key_usage(
        refineid_cms::oid::known::KP_DOCUMENT_SIGNING,
    ));
    let doc_ca_chain = chain_with(ENDS, ENDS, doc_sign_ca_exts);
    let doc_signer = signer_with(&doc_ca_chain, vec![non_repudiation]);
    let doc_ca_verdict = judge(
        &doc_signer,
        &doc_ca_chain.pool(),
        &issuing(&doc_ca_chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(
        doc_ca_verdict.path.is_anchored(),
        "intermediate CA with documentSigning EKU can issue document signers"
    );
}

#[test]
fn the_best_of_several_anchored_paths_decides() {
    let chain = chain(ENDS);
    // The intermediate re-issued under another serial: the same name
    // and key, so the signer chains through either.
    let reissued = certificate(
        &spec(
            SUB_INTERMEDIATE_SERIAL,
            INTERMEDIATE,
            ROOT,
            ENDS,
            ca_extensions(),
        ),
        &chain.intermediate_key,
        &chain.root_key,
    );
    let mut pool = MaterialPool::new();
    pool.add_certificate_ders(&[reissued, chain.intermediate.clone(), chain.root.clone()]);
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: vec![chain.good(), chain.intermediate_ocsp(false)],
        crls: Vec::new(),
    });
    let verdict = judge(
        &chain.signer,
        &pool,
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(verdict.path.is_anchored());
    assert_eq!(verdict.revocation, Revocation::Good { at: day(ANSWERED) });
    assert_eq!(
        verdict
            .path
            .certificates()
            .first()
            .cloned()
            .map(OwnedCert::into_der),
        Some(chain.intermediate.clone())
    );
}
