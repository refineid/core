// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Compile-fail contracts for the signing keys.

// trybuild compiles the fixtures by running cargo, a process Miri cannot
// start, so the interpreter builds this file without the test.
#[cfg(not(miri))]
#[test]
fn the_qualified_key_exists_only_through_its_unlock() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/no_*.rs");
}
