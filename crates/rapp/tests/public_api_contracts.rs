// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Compile-fail contracts for the pairing record's public surface.

// trybuild compiles the fixtures by running cargo, a process Miri cannot
// start, so the interpreter builds this file without the test.
#[cfg(not(miri))]
#[test]
fn idle_expiry_is_decided_only_by_the_sweep() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/no_idle_check_*.rs");
}
