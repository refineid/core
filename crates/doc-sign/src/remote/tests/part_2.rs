// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Answer, BATCH_SIZE, ContainedFiles, DocumentName, KEY_USAGE_DIGITAL_SIGNATURE,
    KEY_USAGE_DIGITAL_SIGNATURE_UNUSED, MAX_DOCUMENT_NAME_BYTES, PhoneCertificateError,
    PhoneRefusal, ScriptedPhone, SignErrorKind, TempDir, TestCurve, TestKey, TestResult, check,
    check_true, document, outputs, pdf_batch, require_nothing_written, sign_on_phone,
};

#[test]
fn a_declined_batch_writes_nothing() -> TestResult {
    let dir = TempDir::new("phone-declined")?;
    let documents = pdf_batch(&dir)?;
    let expected = outputs(&documents);
    let mut phone = ScriptedPhone::p384(Answer::Refuse(PhoneRefusal::Declined));
    check_true(
        matches!(
            sign_on_phone(&mut phone, documents),
            Err(SignErrorKind::Phone(PhoneRefusal::Declined))
        ),
        "the refusal is reported as the phone's",
    )?;
    require_nothing_written(&expected)
}

#[test]
fn a_certificate_without_non_repudiation_is_refused_before_signing() -> TestResult {
    let dir = TempDir::new("phone-auth-cert")?;
    let documents = pdf_batch(&dir)?;
    let expected = outputs(&documents);
    let mut phone = ScriptedPhone::with_usage(
        TestKey::derive(TestCurve::P384, b"phone-authentication"),
        KEY_USAGE_DIGITAL_SIGNATURE_UNUSED,
        KEY_USAGE_DIGITAL_SIGNATURE,
        Answer::Sign,
    );
    check_true(
        matches!(
            sign_on_phone(&mut phone, documents),
            Err(SignErrorKind::PhoneCertificate(
                PhoneCertificateError::NotQualifiedSignature
            ))
        ),
        "the authentication certificate is refused",
    )?;
    check_true(phone.batches.is_empty(), "no digest went to the phone")?;
    require_nothing_written(&expected)
}

#[test]
fn a_signature_over_another_digest_writes_nothing() -> TestResult {
    let dir = TempDir::new("phone-other-digest")?;
    let documents = pdf_batch(&dir)?;
    let expected = outputs(&documents);
    let mut phone = ScriptedPhone::p384(Answer::OtherDigest);
    check_true(
        matches!(
            sign_on_phone(&mut phone, documents),
            Err(SignErrorKind::PhoneSignatureInvalid { .. })
        ),
        "a signature over other octets is refused",
    )?;
    require_nothing_written(&expected)
}

#[test]
fn a_signature_by_another_key_writes_nothing() -> TestResult {
    let dir = TempDir::new("phone-other-key")?;
    let documents = pdf_batch(&dir)?;
    let expected = outputs(&documents);
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    phone.key = TestKey::derive(TestCurve::P384, b"a key the certificate does not name");
    check_true(
        matches!(
            sign_on_phone(&mut phone, documents),
            Err(SignErrorKind::PhoneSignatureInvalid { .. })
        ),
        "a signature by a key the certificate does not certify is refused",
    )?;
    require_nothing_written(&expected)
}

#[test]
fn a_reordered_batch_writes_nothing() -> TestResult {
    let dir = TempDir::new("phone-reordered")?;
    let documents = pdf_batch(&dir)?;
    let expected = outputs(&documents);
    let mut phone = ScriptedPhone::p384(Answer::Reverse);
    check_true(
        matches!(
            sign_on_phone(&mut phone, documents),
            Err(SignErrorKind::PhoneSignatureInvalid { .. })
        ),
        "a signature at another document's position is refused",
    )?;
    require_nothing_written(&expected)
}

#[test]
fn a_short_answer_writes_nothing() -> TestResult {
    let dir = TempDir::new("phone-short")?;
    let documents = pdf_batch(&dir)?;
    let expected = outputs(&documents);
    let mut phone = ScriptedPhone::p384(Answer::DropLast);
    let result = sign_on_phone(&mut phone, documents);
    let Err(SignErrorKind::PhoneSignatureCount {
        expected: asked,
        got,
    }) = result
    else {
        return Err("a count mismatch is refused".into());
    };
    check(&asked, &BATCH_SIZE, "documents asked")?;
    check(&got, &BATCH_SIZE.saturating_sub(1), "signatures returned")?;
    require_nothing_written(&expected)
}

#[test]
fn an_empty_batch_is_refused() -> TestResult {
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    check_true(
        matches!(
            sign_on_phone(&mut phone, Vec::new()),
            Err(SignErrorKind::NoDocuments)
        ),
        "nothing to sign",
    )?;
    check_true(phone.batches.is_empty(), "no digest went to the phone")
}

#[test]
fn document_names_follow_the_rapp_bound() -> TestResult {
    let at_bound = "n".repeat(MAX_DOCUMENT_NAME_BYTES);
    check(
        &DocumentName::of_file(&at_bound)?.as_str(),
        &at_bound.as_str(),
        "a name at the bound",
    )?;
    let over = "n".repeat(MAX_DOCUMENT_NAME_BYTES.saturating_add(1));
    check_true(
        matches!(
            DocumentName::of_file(&over),
            Err(SignErrorKind::DocumentNameLength)
        ),
        "a name over the bound",
    )?;
    check_true(
        matches!(
            DocumentName::of_file(""),
            Err(SignErrorKind::DocumentNameLength)
        ),
        "an empty name",
    )
}

#[test]
fn contained_files_follow_the_rapp_bound_entry_by_entry() -> TestResult {
    let at_bound = "n".repeat(MAX_DOCUMENT_NAME_BYTES);
    let files = ContainedFiles::of_plan_objects(vec!["letter.txt".to_owned(), at_bound.clone()])?;
    check(
        &files.names(),
        &["letter.txt".to_owned(), at_bound].as_slice(),
        "entries at and under the bound, in order",
    )?;
    let over = "n".repeat(MAX_DOCUMENT_NAME_BYTES.saturating_add(1));
    check_true(
        matches!(
            ContainedFiles::of_plan_objects(vec!["letter.txt".to_owned(), over]),
            Err(SignErrorKind::DocumentNameLength)
        ),
        "an entry over the bound refuses the package, never shortened",
    )?;
    check_true(
        matches!(
            ContainedFiles::of_plan_objects(Vec::new()),
            Err(SignErrorKind::Document(document::DocumentError::NoInput))
        ),
        "an empty package is refused",
    )
}
