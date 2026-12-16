// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Isolated synthetic review probes. Assertions describe required behavior.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

mod codec_and_daemon;
mod common;
mod engine;
mod secure;
mod transport;
