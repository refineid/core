// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

#[cfg(debug_assertions)]
use super::BaselineLevel;
use super::{
    Answer, BATCH_SIZE, DocumentRequest, Format, MaterialError, MaterialPath, PendingSignedName,
    PhoneSignOptions, PhoneSignatureCertificate, RemoteKeyProfile, RemoteSignatureAlgorithm,
    RemoteSigner as _, SHA256_LEN, SHA384_LEN, ScriptedPhone, SignErrorKind, SignOutput,
    SigningBuild, SigningDevice, TempDir, TestKey, TestResult, VERIFIED_ON, check, check_true, day,
    minimal_pdf, one, outputs, pdf_batch, prepare_document, request, require_nothing_written,
    require_verified, sign_on_phone, signed_files, unreachable_lta,
};

#[test]
fn each_format_is_signed_by_the_phone_and_verifies() -> TestResult {
    let dir = TempDir::new("phone-formats")?;
    for (index, format) in [
        Format::Pades,
        Format::Cades,
        Format::CadesDetached,
        Format::AsicECades,
        Format::AsicEXades,
    ]
    .into_iter()
    .enumerate()
    {
        let (name, content) = if format == Format::Pades {
            (format!("document-{index}.pdf"), minimal_pdf())
        } else {
            (format!("document-{index}.txt"), b"agreed terms".to_vec())
        };
        let mut phone = ScriptedPhone::p384(Answer::Sign);
        let document = one(&dir, format, &name, &content, index)?;
        let output = document.output.path(None);
        let reports = sign_on_phone(&mut phone, vec![document])?;
        check(&phone.batches.len(), &1, "one call to the phone")?;
        let Some(batch) = phone.batches.first() else {
            return Err("no batch".into());
        };
        let (shown, listed) = if format.is_single_file() {
            (name.clone(), None)
        } else {
            (format!("signed-{name}"), Some(vec![name.clone()]))
        };
        check(
            &batch.names,
            &vec![shown],
            "the phone shows the file, or the package's own name",
        )?;
        check(
            &batch.contained_files,
            &vec![listed],
            "a package lists the file it holds",
        )?;
        check(&batch.key_profile, &RemoteKeyProfile::EcdsaP384, "profile")?;
        check(
            &batch.algorithm,
            &RemoteSignatureAlgorithm::EcdsaSha384,
            "algorithm",
        )?;
        check(
            &batch.digests.iter().map(Vec::len).collect::<Vec<_>>(),
            &vec![SHA384_LEN],
            "a SHA-384 digest",
        )?;
        let [Ok(report)] = reports.as_slice() else {
            return Err(format!("{format:?}: one finished document expected").into());
        };
        check(&report.device, &SigningDevice::PairedPhone, "device")?;
        check(&report.signature_path, &output, "written where asked")?;
        check_true(report.local_verify.is_ok(), "verified before finishing")?;
        if format != Format::CadesDetached {
            require_verified(&output)?;
        }
    }
    Ok(())
}

#[test]
fn an_rsa_phone_is_asked_for_pkcs1_over_sha256() -> TestResult {
    let dir = TempDir::new("phone-rsa")?;
    let mut phone = ScriptedPhone::qualified(TestKey::rsa_2048(), Answer::Sign);
    let document = one(&dir, Format::Pades, "contract.pdf", &minimal_pdf(), 0)?;
    let output = document.output.path(None);
    sign_on_phone(&mut phone, vec![document])?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let Some(batch) = phone.batches.first() else {
        return Err("no batch".into());
    };
    check(&batch.key_profile, &RemoteKeyProfile::Rsa2048, "profile")?;
    check(
        &batch.algorithm,
        &RemoteSignatureAlgorithm::RsaPkcs1Sha256,
        "algorithm",
    )?;
    check(
        &batch.digests.iter().map(Vec::len).collect::<Vec<_>>(),
        &vec![SHA256_LEN],
        "a SHA-256 digest; the card adds the DigestInfo",
    )?;
    require_verified(&output)
}

#[test]
fn a_batch_of_pdfs_is_one_call_in_order() -> TestResult {
    let dir = TempDir::new("phone-batch")?;
    let documents = pdf_batch(&dir)?;
    let expected = outputs(&documents);
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    let reports = sign_on_phone(&mut phone, documents)?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    check(&phone.batches.len(), &1, "one call: one consent, one PIN 2")?;
    let Some(batch) = phone.batches.first() else {
        return Err("no batch".into());
    };
    let names: Vec<String> = (0..BATCH_SIZE)
        .map(|index| format!("invoice-{index}.pdf"))
        .collect();
    check(&batch.names, &names, "names in signing order")?;
    check(
        &reports
            .iter()
            .map(|report| report.signature_path.clone())
            .collect::<Vec<_>>(),
        &expected,
        "reports in signing order",
    )?;
    for output in &expected {
        require_verified(output)?;
    }
    Ok(())
}

#[test]
fn a_package_is_named_by_its_container_and_lists_every_file_in_order() -> TestResult {
    let dir = TempDir::new("phone-package")?;
    let second = dir.write("annex.txt", b"annex")?;
    let mut document = one(&dir, Format::AsicEXades, "letter.txt", b"letter", 0)?;
    document.document.additional_inputs.push(second);
    let output = document.output.path(None);
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    sign_on_phone(&mut phone, vec![document])?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let Some(batch) = phone.batches.first() else {
        return Err("no batch".into());
    };
    check(
        &batch.names,
        &vec!["signed-letter.txt".to_owned()],
        "the container's own name",
    )?;
    check(
        &batch.contained_files,
        &vec![Some(vec!["letter.txt".to_owned(), "annex.txt".to_owned()])],
        "every file the package holds, in container order",
    )?;
    check(&batch.digests.len(), &1, "one digest for the package")?;
    require_verified(&output)
}

#[test]
fn a_package_lists_the_planned_entries_not_the_inputs() -> TestResult {
    let dir = TempDir::new("phone-package-planned")?;
    let inbox = dir.path().join("inbox");
    std::fs::create_dir(&inbox)?;
    let first = inbox.join("letter.txt");
    std::fs::write(&first, b"letter")?;
    let second = dir.write("annex.txt", b"annex")?;
    let options = || {
        let mut document = request(Format::AsicECades, 0);
        document.additional_inputs.push(second.clone());
        PhoneSignOptions {
            output: SignOutput::At(dir.path().join("dossier.asice")),
            input: first.clone(),
            document,
        }
    };
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    let certificate = PhoneSignatureCertificate::from_phone(
        phone.signature_certificate().map_err(|_| "certificate")?,
    )?;
    let prepared = prepare_document(options(), &certificate)?;
    let planned: Vec<String> = prepared
        .plan
        .data_object_names()
        .into_iter()
        .map(str::to_owned)
        .collect();
    check(
        &planned,
        &vec!["letter.txt".to_owned(), "annex.txt".to_owned()],
        "the plan's entries are file names, in container order",
    )?;
    sign_on_phone(&mut phone, vec![options()])?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let Some(batch) = phone.batches.first() else {
        return Err("no batch".into());
    };
    check(
        &batch.contained_files,
        &vec![Some(planned)],
        "the phone lists exactly the planned entries",
    )?;
    check(
        &batch.names,
        &vec!["dossier.asice".to_owned()],
        "the container's own name",
    )
}

#[test]
fn a_package_under_the_default_name_is_shown_without_its_time() -> TestResult {
    let dir = TempDir::new("phone-package-default-name")?;
    let first = dir.write("letter.txt", b"letter")?;
    let second = dir.write("annex.txt", b"annex")?;
    let mut document = request(Format::AsicEXades, 0);
    document.additional_inputs.push(second.clone());
    let options = PhoneSignOptions {
        output: SignOutput::SignedName(PendingSignedName::new(
            vec![first.clone(), second],
            Format::AsicEXades,
            day(VERIFIED_ON),
        )),
        input: first,
        document,
    };
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    let reports = sign_on_phone(&mut phone, vec![options])?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let Some(batch) = phone.batches.first() else {
        return Err("no batch".into());
    };
    check(
        &batch.names,
        &vec!["portfolio-signed.asice".to_owned()],
        "the default name without the best-signature-time",
    )?;
    let Some(report) = reports.first() else {
        return Err("no report".into());
    };
    let written = report
        .signature_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    check_true(
        written.starts_with("portfolio-signed-") && written.ends_with(".asice"),
        "the written name is the shown name with its time",
    )
}

#[test]
fn a_release_build_refuses_before_the_phone_asks_for_pin_2() -> TestResult {
    let dir = TempDir::new("phone-release-unreachable")?;
    let mut document = one(&dir, Format::Pades, "contract.pdf", &minimal_pdf(), 0)?;
    document.document = unreachable_lta(SigningBuild::Release);
    let output = document.output.path(None);
    let refused = sign_on_phone(&mut ScriptedPhone::p384(Answer::Sign), vec![document]);
    check_true(
        matches!(
            refused,
            Err(SignErrorKind::Material {
                path: MaterialPath::Signer,
                error: MaterialError::NoIssuer(_),
            })
        ),
        "refused for the signer path",
    )?;
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    let mut again = one(&dir, Format::Pades, "contract.pdf", &minimal_pdf(), 0)?;
    again.document = unreachable_lta(SigningBuild::Release);
    let _refused = sign_on_phone(&mut phone, vec![again]);
    check_true(
        phone.batches.is_empty(),
        "the phone was never asked to sign",
    )?;
    check_true(!output.exists(), "nothing saved")?;
    check(&signed_files(&dir)?, &0, "no file under any name")
}

#[test]
fn a_release_build_writes_nothing_when_the_level_is_lost_after_signing() -> TestResult {
    let dir = TempDir::new("phone-release-after-signing")?;
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    let mut document = one(&dir, Format::Pades, "contract.pdf", &minimal_pdf(), 0)?;
    document.document = DocumentRequest {
        // The signer's own certificate as its anchor: the path is
        // complete before signing, and the level is lost only when
        // no timestamp authority answers afterwards.
        signer_anchors: vec![phone.certificate.clone()],
        ..unreachable_lta(SigningBuild::Release)
    };
    let reports = sign_on_phone(&mut phone, vec![document])?;
    check(&phone.batches.len(), &1, "the phone signed")?;
    check_true(
        matches!(reports.as_slice(), [Err(SignErrorKind::Timestamp(_))]),
        "refused for the lost timestamp",
    )?;
    check(&signed_files(&dir)?, &0, "no file under any name")
}

#[test]
fn a_release_build_writes_nothing_of_any_format_when_the_level_is_lost_after_signing() -> TestResult
{
    for format in [
        Format::AsicEXades,
        Format::AsicECades,
        Format::Cades,
        Format::CadesDetached,
    ] {
        let dir = TempDir::new("phone-release-format-after-signing")?;
        let mut phone = ScriptedPhone::p384(Answer::Sign);
        let mut document = one(&dir, format, "note.txt", b"a note", 0)?;
        document.document = DocumentRequest {
            signer_anchors: vec![phone.certificate.clone()],
            ..unreachable_lta(SigningBuild::Release)
        };
        document.document.format = format;
        let reports = sign_on_phone(&mut phone, vec![document])?;
        check(&phone.batches.len(), &1, "the phone signed")?;
        check_true(
            matches!(reports.as_slice(), [Err(SignErrorKind::Timestamp(_))]),
            "refused for the lost timestamps",
        )?;
        check(&signed_files(&dir)?, &0, "no file under any name")?;
    }
    Ok(())
}

#[cfg(debug_assertions)]
#[test]
fn a_development_build_saves_the_level_it_reached_under_a_marked_name() -> TestResult {
    let dir = TempDir::new("phone-development-unreachable")?;
    let mut document = one(&dir, Format::Pades, "contract.pdf", &minimal_pdf(), 0)?;
    document.document = unreachable_lta(SigningBuild::Development);
    let unmarked = document.output.path(None);
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    let reports = sign_on_phone(&mut phone, vec![document])?;
    let [Ok(report)] = reports.as_slice() else {
        return Err("one saved document expected".into());
    };
    let below = report
        .below_requested_level
        .as_ref()
        .ok_or("the report says the level is below the request")?;
    check(&below.requested, &BaselineLevel::Lta, "requested")?;
    check(
        &below.reached,
        &BaselineLevel::B,
        "no authority answered, so not even B-T",
    )?;
    check_true(!below.reasons.is_empty(), "the reasons are given")?;
    check(
        &report.signature_path,
        &dir.path().join("signed-contract-dev-B-B.pdf"),
        "the name says development build and level",
    )?;
    check_true(!unmarked.exists(), "nothing under the release name")?;
    check(&report.timestamps, &0, "no timestamp")?;
    require_verified(&report.signature_path)
}

#[test]
fn a_package_of_one_file_still_lists_its_file() -> TestResult {
    let dir = TempDir::new("phone-package-of-one")?;
    let document = one(&dir, Format::AsicECades, "letter.txt", b"letter", 0)?;
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    sign_on_phone(&mut phone, vec![document])?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let Some(batch) = phone.batches.first() else {
        return Err("no batch".into());
    };
    check(
        &batch.contained_files,
        &vec![Some(vec!["letter.txt".to_owned()])],
        "the one file",
    )
}

#[test]
fn a_single_document_lists_no_files() -> TestResult {
    let dir = TempDir::new("phone-single")?;
    let document = one(&dir, Format::Pades, "letter.pdf", &minimal_pdf(), 0)?;
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    sign_on_phone(&mut phone, vec![document])?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let Some(batch) = phone.batches.first() else {
        return Err("no batch".into());
    };
    check(
        &batch.names,
        &vec!["letter.pdf".to_owned()],
        "the file's name",
    )?;
    check(&batch.contained_files, &vec![None], "no files listed")
}

#[test]
fn a_package_never_joins_a_batch() -> TestResult {
    let dir = TempDir::new("phone-package-in-batch")?;
    let package = one(&dir, Format::AsicEXades, "letter.txt", b"letter", 0)?;
    let single = one(&dir, Format::Pades, "memo.pdf", &minimal_pdf(), 1)?;
    let outputs = [package.output.path(None), single.output.path(None)];
    let mut phone = ScriptedPhone::p384(Answer::Sign);
    check_true(
        matches!(
            sign_on_phone(&mut phone, vec![package, single]),
            Err(SignErrorKind::PackageInBatch)
        ),
        "the package is refused a place in the batch",
    )?;
    check_true(phone.batches.is_empty(), "nothing went to the phone")?;
    require_nothing_written(&outputs)
}
