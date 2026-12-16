// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AdmissionError, Answer, CardKeyProfile, CardOperation, CertificateKind, DisplayText,
    MockLinkError, OperationOutcome, PAIR_ID, PairId, PairingState, PhoneRefusal, PhoneSignFailure,
    ProfileName, ResultError, ScriptedPhone, SignErrorKind, SignatureAlgorithm, SigningDevice,
    SigningSource, TWO_OPERATIONS, TempDir, choose_source, choose_source_from_record, output_paths,
    package_option, pairing_record, pdf_option, refusal_of_admission, refusal_of_outcome,
    refusal_of_result, refusal_text, sign_with_link, signs_documents,
};

#[cfg(debug_assertions)]
#[test]
fn single_document_reads_certificate_then_sends_sign_document() {
    let dir = TempDir::new("one");
    let documents = vec![pdf_option(&dir, "report.pdf")];
    let written = output_paths(&documents);
    let mut phone = ScriptedPhone::new(Answer::Sign);

    let outcomes = sign_with_link(&mut phone, documents).expect("single document signed");
    assert_eq!(outcomes.len(), 1);
    let report = outcomes[0].as_ref().expect("document outcome ok");
    assert_eq!(report.device, SigningDevice::PairedPhone);
    assert!(written.iter().all(|path| path.exists()));
    assert_eq!(phone.seen.len(), TWO_OPERATIONS);
    assert!(matches!(
        phone.seen.first(),
        Some(CardOperation::ReadCertificate {
            kind: CertificateKind::Signature
        })
    ));
    let expected_name = DisplayText::reconstruct("report.pdf".to_owned()).expect("name");
    assert!(matches!(
        phone.seen.get(1),
        Some(CardOperation::SignDocument {
            document_name,
            contained_files: None,
            key_profile: CardKeyProfile::EcdsaP384,
            algorithm: SignatureAlgorithm::EcdsaSha384,
            ..
        }) if document_name == &expected_name
    ));
}

#[cfg(debug_assertions)]
#[test]
fn multiple_documents_send_one_batch_sign_documents() {
    let dir = TempDir::new("batch");
    let names = ["first.pdf", "second.pdf", "third.pdf"];
    let documents = names
        .iter()
        .map(|name| pdf_option(&dir, name))
        .collect::<Vec<_>>();
    let written = output_paths(&documents);
    let mut phone = ScriptedPhone::new(Answer::Sign);

    let outcomes = sign_with_link(&mut phone, documents).expect("batch signed");
    assert!(outcomes.iter().all(Result::is_ok));
    assert!(written.iter().all(|path| path.exists()));
    assert_eq!(phone.seen.len(), TWO_OPERATIONS);
    let expected_names = names
        .iter()
        .map(|name| DisplayText::reconstruct((*name).to_owned()).expect("name"))
        .collect::<Vec<_>>();
    let Some(CardOperation::BatchSignDocuments {
        document_names,
        digests,
        ..
    }) = phone.seen.get(1)
    else {
        std::panic::panic_any("expected batch_sign_documents".to_owned());
    };
    assert_eq!(document_names, &expected_names);
    assert_eq!(digests.len(), names.len());
}

#[cfg(debug_assertions)]
#[test]
fn package_sends_sign_document_with_contained_files_in_order() {
    let dir = TempDir::new("package");
    let names = ["minutes.txt", "budget.csv", "appendix.pdf"];
    let documents = vec![package_option(&dir, &names)];
    let written = output_paths(&documents);
    let mut phone = ScriptedPhone::new(Answer::Sign);

    let outcomes = sign_with_link(&mut phone, documents).expect("package signed");
    assert!(outcomes.iter().all(Result::is_ok));
    assert!(written.iter().all(|path| path.exists()));
    assert_eq!(phone.seen.len(), TWO_OPERATIONS);
    let Some(CardOperation::SignDocument {
        contained_files: Some(files),
        ..
    }) = phone.seen.get(1)
    else {
        std::panic::panic_any("expected sign_document with contained_files".to_owned());
    };
    let expected = names
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    assert_eq!(files.names(), expected.as_slice());
}

#[cfg(debug_assertions)]
#[test]
fn package_in_multi_document_batch_never_reaches_phone() {
    let dir = TempDir::new("package-batch");
    let documents = vec![
        pdf_option(&dir, "report.pdf"),
        package_option(&dir, &["minutes.txt", "budget.csv"]),
    ];
    let written = output_paths(&documents);
    let mut phone = ScriptedPhone::new(Answer::Sign);

    let failure = sign_with_link(&mut phone, documents).expect_err("package in batch refused");
    assert!(matches!(failure.kind, SignErrorKind::PackageInBatch));
    assert!(phone.seen.is_empty());
    assert!(!written.iter().any(|path| path.exists()));
}

#[cfg(debug_assertions)]
#[test]
fn declined_signing_writes_nothing_and_keeps_cause() {
    let dir = TempDir::new("declined");
    let documents = vec![pdf_option(&dir, "report.pdf")];
    let written = output_paths(&documents);
    let mut phone = ScriptedPhone::new(Answer::Fail(MockLinkError::Outcome(
        OperationOutcome::Rejected(ResultError::UserCancelled),
    )));

    let failure = sign_with_link(&mut phone, documents).expect_err("declined must fail");
    assert!(matches!(
        failure.kind,
        SignErrorKind::Phone(PhoneRefusal::Declined)
    ));
    assert!(!failure.is_retry_floor());
    assert!(failure.cause.is_some());
    assert_eq!(
        failure.format_message(|_| None),
        refusal_text(PhoneRefusal::Declined)
    );
    assert!(!written.iter().any(|path| path.exists()));
}

#[cfg(debug_assertions)]
#[test]
fn admission_and_card_absent_failures_map_and_preserve_cause() {
    let dir = TempDir::new("card-absent");
    let documents = vec![pdf_option(&dir, "report.pdf")];
    let mut absent = ScriptedPhone::new(Answer::Fail(MockLinkError::CardAbsent));
    let failure = sign_with_link(&mut absent, documents).expect_err("absent card must fail");
    assert!(matches!(
        failure.kind,
        SignErrorKind::Phone(PhoneRefusal::CardUnavailable)
    ));
    assert!(matches!(
        failure.cause.as_deref(),
        Some(MockLinkError::CardAbsent)
    ));

    let documents = vec![pdf_option(&dir, "report2.pdf")];
    let mut denied = ScriptedPhone::new(Answer::Fail(MockLinkError::Admission(
        AdmissionError::ProfileNotGranted,
    )));
    let failure = sign_with_link(&mut denied, documents).expect_err("ungranted must fail");
    assert!(matches!(
        failure.kind,
        SignErrorKind::Phone(PhoneRefusal::NotGranted)
    ));
    assert!(matches!(
        failure.cause.as_deref(),
        Some(MockLinkError::Admission(AdmissionError::ProfileNotGranted))
    ));
}

#[test]
fn rapp_errors_classify_onto_phone_refusals() {
    for (result_error, expected) in [
        (ResultError::UserCancelled, PhoneRefusal::Declined),
        (ResultError::OperationExpired, PhoneRefusal::Expired),
        (ResultError::CardError, PhoneRefusal::CardUnavailable),
        (ResultError::RetryFloor, PhoneRefusal::RetryFloor),
        (ResultError::Unauthorized, PhoneRefusal::NotGranted),
        (ResultError::UnsupportedParameter, PhoneRefusal::Unsupported),
        (ResultError::OperationFailed, PhoneRefusal::PhoneFailed),
        (ResultError::Busy, PhoneRefusal::PhoneFailed),
        (ResultError::DuplicateOperation, PhoneRefusal::PhoneFailed),
        (ResultError::InvalidLifetime, PhoneRefusal::PhoneFailed),
    ] {
        assert_eq!(refusal_of_result(result_error), expected);
        assert_eq!(
            refusal_of_outcome(&OperationOutcome::Rejected(result_error)),
            expected
        );
        assert_eq!(
            refusal_of_outcome(&OperationOutcome::Cancelled(result_error)),
            expected
        );
    }
    assert_eq!(
        refusal_of_outcome(&OperationOutcome::Lost),
        PhoneRefusal::Unreachable
    );
    assert_eq!(
        refusal_of_outcome(&OperationOutcome::Refused),
        PhoneRefusal::PhoneFailed
    );
    assert_eq!(
        refusal_of_admission(&AdmissionError::ProfileNotGranted),
        PhoneRefusal::NotGranted
    );
    assert_eq!(
        refusal_of_admission(&AdmissionError::SessionNotHealthy),
        PhoneRefusal::PhoneFailed
    );
}

#[test]
fn retry_floor_failure_reports_is_retry_floor_and_canonical_wording() {
    let floor = PhoneSignFailure::<&'static str> {
        kind: SignErrorKind::Phone(PhoneRefusal::RetryFloor),
        cause: None,
    };
    assert!(floor.is_retry_floor());
    assert_eq!(
        floor.format_message(|_| None),
        refusal_text(PhoneRefusal::RetryFloor)
    );

    let overridden = PhoneSignFailure::<&'static str> {
        kind: SignErrorKind::Phone(PhoneRefusal::CardUnavailable),
        cause: Some(Box::new("custom reader guidance")),
    };
    assert_eq!(
        overridden.format_message(|cause| Some((*cause).to_owned())),
        "custom reader guidance"
    );
}

#[test]
fn local_reader_outranks_paired_phone_and_requires_signing_grant() {
    let pair_id = PairId::from_array(PAIR_ID);
    assert_eq!(choose_source(true, Some(pair_id)), SigningSource::Reader);
    assert_eq!(
        choose_source(false, Some(pair_id)),
        SigningSource::Phone(pair_id)
    );
    assert_eq!(choose_source(false, None), SigningSource::Reader);

    let granted = pairing_record(vec![
        ProfileName::Authentication,
        ProfileName::DocumentSigning,
    ]);
    assert_eq!(granted.state(), PairingState::PairedDisconnected);
    assert!(signs_documents(&granted));
    assert_eq!(
        choose_source_from_record(false, Some(&granted)),
        SigningSource::Phone(pair_id)
    );
    assert_eq!(
        choose_source_from_record(true, Some(&granted)),
        SigningSource::Reader
    );

    let login_only = pairing_record(vec![ProfileName::Authentication]);
    assert!(!signs_documents(&login_only));
    assert_eq!(
        choose_source_from_record(false, Some(&login_only)),
        SigningSource::Reader
    );
}
