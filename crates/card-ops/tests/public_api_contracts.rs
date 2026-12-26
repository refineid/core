// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Compile-fail contracts for transport-agnostic document discovery borders.

// trybuild compiles the fixtures by running cargo, a process Miri cannot
// start, so the interpreter builds this file without the test.
#[cfg(not(miri))]
#[test]
fn issuer_path_discovery_rejects_raw_file_ids_and_raw_leaf_bytes() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/no_*.rs");
}

#[cfg(all(not(miri), feature = "pcsc"))]
#[test]
fn bound_activation_rejects_retargeting() {
    trybuild::TestCases::new().compile_fail("tests/ui/pcsc_no_*.rs");
}
