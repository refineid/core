// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Compile-fail contracts for sensitive public types.

// trybuild compiles the fixtures by running cargo, a process Miri cannot
// start, so the interpreter builds this file without the test.
#[cfg(all(not(miri), feature = "pcsc"))]
#[test]
fn sensitive_values_have_no_public_raw_access() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/no_raw_*.rs");
}
