// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Sets `REFINEID_BUILD_NUMBER`, the build number `B` of the project
//! version `YY.M.D.B`: the override of the same name when set, else the
//! UTC time of day of this build.

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use refineid_build_number::{build_number, is_build_number};

const BUILD_NUMBER_ENV: &str = "REFINEID_BUILD_NUMBER";
/// A path that never exists. Cargo reruns a build script on every
/// build while a `rerun-if-changed` path is missing, so the build
/// number is the time of the latest build.
const ALWAYS_RERUN: &str = "refineid-build-number-always-rerun";

fn main() -> ExitCode {
    println!("cargo:rerun-if-env-changed={BUILD_NUMBER_ENV}");
    let build = match std::env::var(BUILD_NUMBER_ENV) {
        Ok(build) if is_build_number(&build) => build,
        Ok(build) => {
            eprintln!("error: {BUILD_NUMBER_ENV}={build:?} is not hour * 100 + minute");
            return ExitCode::FAILURE;
        }
        Err(_) => {
            println!("cargo:rerun-if-changed={ALWAYS_RERUN}");
            match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(elapsed) => build_number(elapsed.as_secs()).to_string(),
                Err(_) => {
                    eprintln!("error: system clock is before 1970");
                    return ExitCode::FAILURE;
                }
            }
        }
    };
    println!("cargo:rustc-env={BUILD_NUMBER_ENV}={build}");
    ExitCode::SUCCESS
}
