// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Compile-fail contracts for CMS and X.509 digest verification boundaries.

#[cfg(not(miri))]
#[test]
fn digest_verifiers_reject_raw_and_mismatched_digests() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/no_*.rs");
}
