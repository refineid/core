// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Compile-fail contracts for remote signature requests.

#[cfg(not(miri))]
#[test]
fn signature_request_rejects_raw_and_mismatched_digests() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/no_*.rs");
}
