// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{SignErrorKind, SignOutput, TestResult, check, check_true, pending_name};

#[test]
fn a_default_name_never_replaces_an_existing_file() -> TestResult {
    let dir = crate::test_util::TempDir::new("signed-name-taken")?;
    let output = SignOutput::SignedName(pending_name(dir.path())?);
    let taken = output.path(None);
    std::fs::write(&taken, b"earlier")?;
    let refused = output.write(None, None, b"signed");
    check_true(
        matches!(
            &refused,
            Err(SignErrorKind::SignatureWrite { path: err_path, source })
                if *err_path == taken && source.kind() == std::io::ErrorKind::AlreadyExists
        ),
        "refused",
    )?;
    check(
        &std::fs::read(&taken)?,
        &b"earlier".to_vec(),
        "left as it was",
    )
}

#[test]
fn a_default_name_is_written_when_free_and_a_given_path_is_replaced() -> TestResult {
    let dir = crate::test_util::TempDir::new("signed-name-free")?;
    let output = SignOutput::SignedName(pending_name(dir.path())?);
    let written = output.write(None, None, b"signed")?;
    check(&written, &output.path(None), "the default name")?;
    check(&std::fs::read(&written)?, &b"signed".to_vec(), "written")?;
    let given = SignOutput::At(written.clone());
    check(
        &given.write(None, None, b"again")?,
        &written,
        "the given path",
    )?;
    check(&std::fs::read(&written)?, &b"again".to_vec(), "replaced")
}
