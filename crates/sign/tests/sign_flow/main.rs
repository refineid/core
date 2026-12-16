// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Scripted-transport tests for the signing choreography.
//!
//! The scripted expectations are assembled from the crate's own typed
//! command builders, so the test pins the *choreography* - which commands
//! the chain issues and in what order - while the exact byte layout of
//! each command is pinned by the command builders' unit tests.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

mod citizen;
mod estonian;
mod harness;
mod organizational;
mod session;
