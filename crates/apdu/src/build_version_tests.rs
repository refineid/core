// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_build_number::BuildNumber;

use super::BUILD_VERSION;

#[test]
fn build_version_is_the_crate_version_and_a_build_number() {
    let build = BUILD_VERSION
        .strip_prefix(env!("CARGO_PKG_VERSION"))
        .and_then(|rest| rest.strip_prefix('.'));
    assert!(
        build.and_then(|raw| BuildNumber::parse(raw).ok()).is_some(),
        "build version {BUILD_VERSION} must be the crate version, a dot and a build number"
    );
}
