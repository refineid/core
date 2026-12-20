// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Compile-fail contracts for digest nominal boundaries.

#[cfg(not(miri))]
#[test]
fn digest_boundaries_reject_misuse() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/no_*.rs");
}
