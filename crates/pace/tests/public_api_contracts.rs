// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Compile-fail contracts for sensitive public types and for the
//! operations only a channel opened with the matching password offers.

// trybuild compiles the fixtures by running cargo, a process Miri cannot
// start, so the interpreter builds this file without the test.
#[cfg(not(miri))]
#[test]
fn sensitive_values_and_channel_proofs_have_no_public_path() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/no_*.rs");
}
